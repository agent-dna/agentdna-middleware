package test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"
	"agentdna-ratelimit-auth/router"
	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

// Seeded people for the observability ?email= tests.
const (
	oeOrg      = "obs-email-org"
	oePassword = "pw-obs-email"
	oeAdmin    = "oe-admin@test.local"
	oeNoah     = "oe-noah+obs@test.local" // one account holding oe-noah-1 and oe-noah-2
	oeMiaOld   = "OE-Mia@test.local"      // oe-mia-1, registered first...
	oeMia      = "oe-mia@test.local"      // ...and the same address again in other case: oe-mia-2
	oeZed      = "oe-zed@test.local"      // oe-zed-1
	oePat      = "oe-pat@test.local"      // holds oe-pat-1, but her session DID is a placeholder
	oeBob      = "oe-bob@test.local"      // no DID yet

	oeAgentX = "oe-agent-x"
	oeAgentY = "oe-agent-y"
	oeAgentZ = "oe-agent-z"
	oeApp1   = "oe-app-1"
	oeApp2   = "oe-app-2"
)

// oeBase is when the seeded interactions happen, relative to which each hop
// is some minutes earlier. Fixed, so responses are the same on every run;
// requests use range=all to reach it.
var oeBase = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// seedObsEmail loads the people above and their intents, removing them again
// when the test ends:
//
//	oe-i-n1  oe-noah-1 -> X -> app-1
//	oe-i-n2  oe-noah-2 -> X (flagged) -> Y -> app-2 (elevated)
//	oe-i-m1  oe-mia-1  -> X -> Z -> app-1   (X used only through oe-mia-1)
//	oe-i-m2  oe-mia-2  -> Z -> app-2
//	oe-i-z1  oe-zed-1  -> X
//	oe-i-p1  oe-pat-1  -> X
func seedObsEmail(t *testing.T, raw *sql.DB) {
	t.Helper()
	cleanup := func() {
		raw.Exec(`DELETE FROM sessions WHERE account_id IN ($1, $2, $3, $4, $5, $6, $7)`, oeAdmin, oeNoah, oeMiaOld, oeMia, oeZed, oePat, oeBob)
		raw.Exec(`DELETE FROM new_admins WHERE organization_id = $1`, oeOrg)
		raw.Exec(`DELETE FROM new_org_users WHERE organization_id = $1`, oeOrg) // and their user_dids
		raw.Exec(`DELETE FROM new_agents WHERE organization_id = $1`, oeOrg)
		raw.Exec(`DELETE FROM new_tools WHERE organization_id = $1`, oeOrg)
		raw.Exec(`DELETE FROM new_interactions WHERE organization_id = $1`, oeOrg)
		raw.Exec(`DELETE FROM new_intents WHERE organization_id = $1`, oeOrg)
		raw.Exec(`DELETE FROM threats WHERE id LIKE 'oe-threat-%'`)
	}
	cleanup()
	t.Cleanup(cleanup)

	hash, err := bcrypt.GenerateFromPassword([]byte(oePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	exec(`INSERT INTO new_org_users (email, organization_id, did, name, api_key, password, created_at) VALUES
		($1, $8, 'oe-admin-did', 'Admin', 'oe-key-admin', $9, $10::timestamptz - INTERVAL '10 days'),
		($2, $8, 'oe-noah-2',    'Noah',  'oe-key-noah',  $9, $10::timestamptz - INTERVAL '9 days'),
		($3, $8, 'oe-mia-1',     'Mia',   'oe-key-mia-1', $9, $10::timestamptz - INTERVAL '8 days'),
		($4, $8, 'oe-mia-2',     'Mia',   'oe-key-mia-2', $9, $10::timestamptz - INTERVAL '7 days'),
		($5, $8, 'oe-zed-1',     'Zed',   'oe-key-zed',   $9, $10::timestamptz - INTERVAL '6 days'),
		($6, $8, 'none',         'Pat',   'oe-key-pat',   $9, $10::timestamptz - INTERVAL '5 days'),
		($7, $8, 'none',         'Bob',   'oe-key-bob',   $9, $10::timestamptz - INTERVAL '4 days')`,
		oeAdmin, oeNoah, oeMiaOld, oeMia, oeZed, oePat, oeBob, oeOrg, string(hash), oeBase)
	exec(`INSERT INTO user_dids (email, dids) VALUES
		($1, ARRAY['oe-admin-did']), ($2, ARRAY['oe-noah-1', 'oe-noah-2']),
		($3, ARRAY['oe-mia-1']), ($4, ARRAY['oe-mia-2']), ($5, ARRAY['oe-zed-1']), ($6, ARRAY['oe-pat-1'])`,
		oeAdmin, oeNoah, oeMiaOld, oeMia, oeZed, oePat)
	// An org user whose email is also in new_admins is an admin.
	exec(`INSERT INTO new_admins (did, organization_id, api_key, email) VALUES ('oe-admin-row', $1, 'oe-admin-row-key', $2)`, oeOrg, oeAdmin)
	exec(`INSERT INTO new_agents (did, name, organization_id) VALUES ($1, 'X', $4), ($2, 'Y', $4), ($3, 'Z', $4)`, oeAgentX, oeAgentY, oeAgentZ, oeOrg)
	exec(`INSERT INTO new_tools (key_hash, name, organization_id) VALUES ($1, 'App 1', $3), ($2, 'App 2', $3)`, oeApp1, oeApp2, oeOrg)
	exec(`INSERT INTO threat_codes (code, title) VALUES (1001, 'flagged'), (9103, 'elevated') ON CONFLICT (code) DO NOTHING`)
	exec(`INSERT INTO threats (id, intent_id, interaction_id, threat_code) VALUES
		('oe-threat-flag', 'oe-i-n2', 'oe-block', 1001), ('oe-threat-elev', 'oe-i-n2', 'oe-block', 9103)`)

	hops := []struct {
		intent, from, to string
		minsAgo          int
		threatID         string
	}{
		{"oe-i-n1", "oe-noah-1", oeAgentX, 60, ""},
		{"oe-i-n1", oeAgentX, oeApp1, 59, ""},
		{"oe-i-n2", "oe-noah-2", oeAgentX, 50, "oe-threat-flag"},
		{"oe-i-n2", oeAgentX, oeAgentY, 49, ""},
		{"oe-i-n2", oeAgentY, oeApp2, 48, "oe-threat-elev"},
		{"oe-i-m1", "oe-mia-1", oeAgentX, 40, ""},
		{"oe-i-m1", oeAgentX, oeAgentZ, 39, ""},
		{"oe-i-m1", oeAgentZ, oeApp1, 38, ""},
		{"oe-i-m2", "oe-mia-2", oeAgentZ, 30, ""},
		{"oe-i-m2", oeAgentZ, oeApp2, 29, ""},
		{"oe-i-z1", "oe-zed-1", oeAgentX, 20, ""},
		{"oe-i-p1", "oe-pat-1", oeAgentX, 10, ""},
	}
	started := map[string]bool{}
	for i, h := range hops {
		at := oeBase.Add(-time.Duration(h.minsAgo) * time.Minute)
		if !started[h.intent] {
			started[h.intent] = true
			exec(`INSERT INTO new_intents (intent_id, initiator_did, organization_id, started_at) VALUES ($1, $2, $3, $4)`,
				h.intent, h.from, oeOrg, at)
		}
		threat := 0
		if h.threatID != "" {
			threat = 1
		}
		exec(`INSERT INTO new_interactions (interaction_id, intent_id, initiator_did, interacted_to_did, organization_id, time, threat, threat_id, message, tool_keys)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $4 LIKE 'oe-app-%' THEN ARRAY[$4] ELSE '{}' END)`,
			fmt.Sprintf("oe-ix-%02d", i), h.intent, h.from, h.to, oeOrg, at, threat, h.threatID, "message of "+h.intent)
	}
}

// obsEmailEnv is a running middleware over the seeded data.
type obsEmailEnv struct {
	t   *testing.T
	srv *httptest.Server
}

func newObsEmailEnv(t *testing.T) *obsEmailEnv {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	gin.SetMode(gin.TestMode)
	d := db.New(dsn)
	t.Cleanup(func() { d.Close() })
	seedObsEmail(t, openConn(t, dsn))

	backend, _ := url.Parse("http://127.0.0.1:1")
	h := handler.New(d, backend, handler.SessionConfig{}, oeOrg, "http://127.0.0.1:1", "", "", "")
	r := gin.New()
	router.Register(r, h)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return &obsEmailEnv{t: t, srv: srv}
}

func (e *obsEmailEnv) login(email string) *http.Client {
	e.t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	body, _ := json.Marshal(map[string]string{"email": email, "password": oePassword})
	resp, err := c.Post(e.srv.URL+"/dashboard/v1/login", "application/json", strings.NewReader(string(body)))
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("login %s: %d", email, resp.StatusCode)
	}
	return c
}

// get calls GET /dashboard/v1<path>?<query>&range=all and decodes the reply's
// data into out (when not nil), returning the status code, message and the
// data's top-level keys.
func (e *obsEmailEnv) get(c *http.Client, path, query string, out any) (int, string, map[string]json.RawMessage) {
	e.t.Helper()
	q, err := url.ParseQuery(query)
	if err != nil {
		e.t.Fatal(err)
	}
	q.Set("range", "all")
	resp, err := c.Get(e.srv.URL + "/dashboard/v1" + path + "?" + q.Encode())
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var reply struct {
		Status  bool            `json:"status"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&reply); err != nil {
		e.t.Fatalf("GET %s?%s: %v", path, query, err)
	}
	if reply.Status != (resp.StatusCode == http.StatusOK) {
		e.t.Errorf("GET %s?%s: status %v with code %d", path, query, reply.Status, resp.StatusCode)
	}
	keys := map[string]json.RawMessage{}
	if len(reply.Data) > 0 {
		json.Unmarshal(reply.Data, &keys)
		if out != nil {
			if err := json.Unmarshal(reply.Data, out); err != nil {
				e.t.Fatalf("GET %s?%s: %v", path, query, err)
			}
		}
	}
	return resp.StatusCode, reply.Message, keys
}

// mustGet is get that fails the test on anything but 200.
func (e *obsEmailEnv) mustGet(c *http.Client, path, query string, out any) map[string]json.RawMessage {
	e.t.Helper()
	code, msg, keys := e.get(c, path, query, out)
	if code != http.StatusOK {
		e.t.Fatalf("GET %s?%s = %d %q", path, query, code, msg)
	}
	return keys
}

type oeEdge struct {
	From     string   `json:"from"`
	To       string   `json:"to"`
	Count    int      `json:"count"`
	Allowed  int      `json:"allowed"`
	Elevated int      `json:"elevated"`
	Flagged  int      `json:"flagged"`
	Outcome  string   `json:"outcome"`
	LastAt   string   `json:"lastAt"`
	Policies []string `json:"policies"`
}

type oeUserFlow struct {
	UserDID        string   `json:"userDID"`
	Email          string   `json:"email"`
	UserDIDs       []string `json:"userDIDs"`
	AgentEdges     []oeEdge `json:"agentEdges"`
	AgentAppEdges  []oeEdge `json:"agentAppEdges"`
	InvolvedAgents []struct {
		AgentDID     string `json:"agentDID"`
		Count        int    `json:"count"`
		IntentsCount int    `json:"intentsCount"`
		Outcome      string `json:"outcome"`
	} `json:"involvedAgents"`
}

type oeAgentFlow struct {
	UserDID  string   `json:"userDID"`
	Email    string   `json:"email"`
	UserDIDs []string `json:"userDIDs"`
	Peers    []struct {
		AgentDID     string `json:"agentDID"`
		IntentsCount int    `json:"intentsCount"`
		Count        int    `json:"count"`
	} `json:"peers"`
	Apps []struct {
		AppDID       string `json:"appDID"`
		IntentsCount int    `json:"intentsCount"`
		Count        int    `json:"count"`
	} `json:"apps"`
}

type oeIntents struct {
	Email       string   `json:"email"`
	UserDIDs    []string `json:"userDIDs"`
	IntentsList []struct {
		IntentID string `json:"intentID"`
		LastAt   string `json:"lastAt"`
	} `json:"intentsList"`
	Total      int `json:"total"`
	TotalPages int `json:"totalPages"`
}

type oePaths struct {
	PathsList []struct {
		User   map[string]any       `json:"user"`
		Agent  struct{ DID string } `json:"agent"`
		Intent struct{ ID string }  `json:"intent"`
	} `json:"pathsList"`
	Total int `json:"total"`
}

// mergeEdges merges gate edges by their key the way an email response
// should: counts summed, the worst outcome, the latest lastAt and the
// policies combined.
func mergeEdges(key func(oeEdge) string, lists ...[]oeEdge) map[string]oeEdge {
	rank := map[string]int{"allowed": 0, "elevated": 1, "flagged": 2}
	out := map[string]oeEdge{}
	for _, list := range lists {
		for _, e := range list {
			k := key(e)
			m, ok := out[k]
			if !ok {
				m = oeEdge{To: e.To, Outcome: "allowed"}
			}
			m.Count += e.Count
			m.Allowed += e.Allowed
			m.Elevated += e.Elevated
			m.Flagged += e.Flagged
			if rank[e.Outcome] > rank[m.Outcome] {
				m.Outcome = e.Outcome
			}
			if e.LastAt > m.LastAt {
				m.LastAt = e.LastAt
			}
			for _, p := range e.Policies {
				if !containsStr(m.Policies, p) {
					m.Policies = append(m.Policies, p)
				}
			}
			out[k] = m
		}
	}
	for k, m := range out {
		sort.Strings(m.Policies)
		out[k] = m
	}
	return out
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func byTo(e oeEdge) string     { return e.To }
func byFromTo(e oeEdge) string { return e.From + " -> " + e.To }
func intentIDs(r oeIntents) []string {
	ids := make([]string, 0, len(r.IntentsList))
	for _, i := range r.IntentsList {
		ids = append(ids, i.IntentID)
	}
	return ids
}

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/
//
// /observability-user-flow, -agent-flow, -intents and -paths take ?email= as
// well as ?userDID=, and then cover every DID registered under that email in
// the org. Calls with only ?userDID= are unchanged.
func TestObservabilityByEmail(t *testing.T) {
	e := newObsEmailEnv(t)
	asAdmin := e.login(oeAdmin)

	t.Run("user-flow merges one account's DIDs", func(t *testing.T) {
		var byDID, byEmail oeUserFlow
		keys := e.mustGet(asAdmin, "/observability-user-flow", "userDID=oe-noah-1", &byDID)
		if _, ok := keys["email"]; ok {
			t.Error("userDID only: response has email")
		}
		if _, ok := keys["userDIDs"]; ok {
			t.Error("userDID only: response has userDIDs")
		}
		// As before: the DID asked for, and one edge per DID.
		if byDID.UserDID != "oe-noah-1" || len(byDID.AgentEdges) != 2 {
			t.Errorf("userDID only: userDID %q, %d agentEdges, want oe-noah-1 and 2 (one per DID)", byDID.UserDID, len(byDID.AgentEdges))
		}

		// The + arrives as %2B (url.Values encodes it so).
		e.mustGet(asAdmin, "/observability-user-flow", "email="+url.QueryEscape(oeNoah), &byEmail)
		if byEmail.Email != oeNoah || !reflect.DeepEqual(byEmail.UserDIDs, []string{"oe-noah-1", "oe-noah-2"}) {
			t.Errorf("email %q userDIDs %v", byEmail.Email, byEmail.UserDIDs)
		}
		if byEmail.UserDID != "oe-noah-2" {
			t.Errorf("userDID = %q, want the most recently active oe-noah-2", byEmail.UserDID)
		}
		if len(byEmail.AgentEdges) != 1 {
			t.Fatalf("agentEdges = %+v, want one edge for X", byEmail.AgentEdges)
		}
		got := byEmail.AgentEdges[0]
		if got.From != "oe-noah-2" || got.To != oeAgentX || got.Count != 2 || got.Allowed != 1 || got.Flagged != 1 ||
			got.Outcome != "flagged" || got.LastAt != oeBase.Add(-50*time.Minute).Format(time.RFC3339) ||
			len(got.Policies) != 1 || !strings.HasPrefix(got.Policies[0], "1001 · ") {
			t.Errorf("agentEdge = %+v", got)
		}
		want := mergeEdges(byTo, byDID.AgentEdges)
		if g := mergeEdges(byTo, byEmail.AgentEdges); !reflect.DeepEqual(g, want) {
			t.Errorf("email agentEdges = %+v, want the DIDs' edges merged: %+v", g, want)
		}
		if g, w := mergeEdges(byFromTo, byEmail.AgentAppEdges), mergeEdges(byFromTo, byDID.AgentAppEdges); !reflect.DeepEqual(g, w) {
			t.Errorf("agentAppEdges = %+v, want %+v", g, w)
		}
		for _, a := range byEmail.InvolvedAgents {
			if a.AgentDID == oeAgentX && a.IntentsCount != 2 {
				t.Errorf("X intentsCount = %d, want 2", a.IntentsCount)
			}
		}
	})

	t.Run("email matches other cases and accounts", func(t *testing.T) {
		var old, newer, byEmail oeUserFlow
		e.mustGet(asAdmin, "/observability-user-flow", "userDID=oe-mia-1", &old)
		e.mustGet(asAdmin, "/observability-user-flow", "userDID=oe-mia-2", &newer)
		// Trimmed and matched without regard to case; no exact match, so the
		// oldest account's email as stored.
		e.mustGet(asAdmin, "/observability-user-flow", "email="+url.QueryEscape("  OE-MIA@TEST.LOCAL "), &byEmail)
		if byEmail.Email != oeMiaOld || !reflect.DeepEqual(byEmail.UserDIDs, []string{"oe-mia-1", "oe-mia-2"}) || byEmail.UserDID != "oe-mia-2" {
			t.Errorf("email %q userDIDs %v userDID %q", byEmail.Email, byEmail.UserDIDs, byEmail.UserDID)
		}
		if g, w := mergeEdges(byTo, byEmail.AgentEdges), mergeEdges(byTo, old.AgentEdges, newer.AgentEdges); !reflect.DeepEqual(g, w) {
			t.Errorf("agentEdges = %+v, want both DIDs' combined: %+v", g, w)
		}
		for _, edge := range byEmail.AgentEdges {
			if edge.From != byEmail.UserDID {
				t.Errorf("edge %s -> %s is from %s, want userDID %s", edge.From, edge.To, edge.From, byEmail.UserDID)
			}
		}
		if g, w := mergeEdges(byFromTo, byEmail.AgentAppEdges), mergeEdges(byFromTo, old.AgentAppEdges, newer.AgentAppEdges); !reflect.DeepEqual(g, w) {
			t.Errorf("agentAppEdges = %+v, want %+v", g, w)
		}

		// An exact match is the email returned.
		e.mustGet(asAdmin, "/observability-user-flow", "email="+url.QueryEscape(oeMia), &byEmail)
		if byEmail.Email != oeMia {
			t.Errorf("email = %q, want %q", byEmail.Email, oeMia)
		}
	})

	t.Run("agent-flow and intents reach an agent used through another DID", func(t *testing.T) {
		// X was used only through oe-mia-1; the dashboard has oe-mia-2.
		var byDID, byEmail oeAgentFlow
		e.mustGet(asAdmin, "/observability-agent-flow", "userDID=oe-mia-2&agentDID="+oeAgentX, &byDID)
		if len(byDID.Peers) != 0 || len(byDID.Apps) != 0 {
			t.Errorf("userDID only: peers %+v apps %+v, want none", byDID.Peers, byDID.Apps)
		}
		keys := e.mustGet(asAdmin, "/observability-agent-flow", "email="+url.QueryEscape(oeMia)+"&agentDID="+oeAgentX, &byEmail)
		if len(byEmail.Peers) != 1 || byEmail.Peers[0].AgentDID != oeAgentZ || byEmail.Peers[0].Count != 1 {
			t.Errorf("peers = %+v, want Z", byEmail.Peers)
		}
		if len(byEmail.Apps) != 1 || byEmail.Apps[0].AppDID != oeApp1 {
			t.Errorf("apps = %+v, want app-1", byEmail.Apps)
		}
		if byEmail.UserDID != "oe-mia-2" || len(byEmail.UserDIDs) != 2 || byEmail.Email != oeMia {
			t.Errorf("userDID %q userDIDs %v email %q", byEmail.UserDID, byEmail.UserDIDs, byEmail.Email)
		}
		if _, ok := keys["agentDID"]; !ok {
			t.Error("agentDID missing")
		}

		var intents oeIntents
		e.mustGet(asAdmin, "/observability-intents", "email="+url.QueryEscape(oeMia)+"&agentDID="+oeAgentX, &intents)
		if !reflect.DeepEqual(intentIDs(intents), []string{"oe-i-m1"}) || intents.Total != 1 || intents.Email != oeMia || len(intents.UserDIDs) != 2 {
			t.Errorf("intents = %v total %d email %q userDIDs %v", intentIDs(intents), intents.Total, intents.Email, intents.UserDIDs)
		}

		// Through Z: each DID's intents, combined, newest first.
		var old, newer oeIntents
		e.mustGet(asAdmin, "/observability-intents", "userDID=oe-mia-1&agentDID="+oeAgentZ, &old)
		keys = e.mustGet(asAdmin, "/observability-intents", "userDID=oe-mia-2&agentDID="+oeAgentZ, &newer)
		if _, ok := keys["email"]; ok {
			t.Error("userDID only: intents response has email")
		}
		e.mustGet(asAdmin, "/observability-intents", "email="+url.QueryEscape(oeMia)+"&agentDID="+oeAgentZ+"&pageSize=1", &intents)
		if g, w := intentIDs(intents), []string{"oe-i-m2"}; !reflect.DeepEqual(g, w) || intents.Total != old.Total+newer.Total || intents.TotalPages != 2 {
			t.Errorf("page 1 = %v total %d pages %d, want %v of %d over 2 pages", g, intents.Total, intents.TotalPages, w, old.Total+newer.Total)
		}
	})

	t.Run("paths keep each row's DID and add its email", func(t *testing.T) {
		// Rows go by the agent each DID messaged: X from oe-mia-1, Z from oe-mia-2.
		var paths oePaths
		e.mustGet(asAdmin, "/observability-paths", "email="+url.QueryEscape(oeMia), &paths)
		got := map[string]string{}
		for _, p := range paths.PathsList {
			got[p.Agent.DID] = fmt.Sprint(p.User["did"], " ", p.User["email"])
		}
		want := map[string]string{oeAgentX: "oe-mia-1 " + oeMiaOld, oeAgentZ: "oe-mia-2 " + oeMia}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("paths agent -> user = %v, want %v", got, want)
		}

		// Per intent once an agent is picked too. (Fresh variables: decoding
		// into old ones would keep their maps' keys.)
		var viaX oePaths
		e.mustGet(asAdmin, "/observability-paths", "email="+url.QueryEscape(oeMia)+"&agentDID="+oeAgentX, &viaX)
		if len(viaX.PathsList) != 1 || viaX.PathsList[0].Intent.ID != "oe-i-m1" || viaX.PathsList[0].User["did"] != "oe-mia-1" {
			t.Errorf("paths via X = %+v, want oe-i-m1 from oe-mia-1", viaX.PathsList)
		}

		var byDID oePaths
		e.mustGet(asAdmin, "/observability-paths", "userDID=oe-mia-2", &byDID)
		if len(byDID.PathsList) == 0 {
			t.Error("userDID only: no paths")
		}
		for _, p := range byDID.PathsList {
			if _, ok := p.User["email"]; ok {
				t.Errorf("userDID only: path user has email: %v", p.User)
			}
		}
	})

	t.Run("email wins over userDID", func(t *testing.T) {
		var flow oeUserFlow
		e.mustGet(asAdmin, "/observability-user-flow", "userDID=oe-zed-1&email="+url.QueryEscape(oeNoah), &flow)
		if flow.Email != oeNoah || flow.UserDID != "oe-noah-2" {
			t.Errorf("email %q userDID %q, want Noah's", flow.Email, flow.UserDID)
		}
		// A non-admin sending their own email with someone else's DID is fine.
		e.mustGet(e.login(oeNoah), "/observability-user-flow", "userDID=oe-zed-1&email="+url.QueryEscape(oeNoah), &flow)
	})

	t.Run("access", func(t *testing.T) {
		asNoah, asMia := e.login(oeNoah), e.login(oeMia)
		for _, tc := range []struct {
			name   string
			client *http.Client
			path   string
			query  string
			want   int
			msg    string
		}{
			{"own email", asNoah, "/observability-user-flow", "email=" + url.QueryEscape(oeNoah), 200, ""},
			{"own email, other case", asNoah, "/observability-user-flow", "email=" + url.QueryEscape(strings.ToUpper(oeNoah)), 200, ""},
			{"another user's email", asNoah, "/observability-user-flow", "email=" + oeZed, 403, "forbidden"},
			{"another user's email", asNoah, "/observability-agent-flow", "agentDID=" + oeAgentX + "&email=" + oeZed, 403, "forbidden"},
			{"another user's email", asNoah, "/observability-intents", "agentDID=" + oeAgentX + "&email=" + oeZed, 403, "forbidden"},
			{"another user's email", asNoah, "/observability-paths", "email=" + oeZed, 403, "forbidden"},
			{"another user's DID", asNoah, "/observability-user-flow", "userDID=oe-zed-1", 403, "forbidden"},
			{"unknown email", asAdmin, "/observability-user-flow", "email=nobody%40test.local", 404, "user not found"},
			{"unknown email", asAdmin, "/observability-agent-flow", "agentDID=" + oeAgentX + "&email=nobody%40test.local", 404, "user not found"},
			{"unknown email", asAdmin, "/observability-intents", "agentDID=" + oeAgentX + "&email=nobody%40test.local", 404, "user not found"},
			{"unknown email", asAdmin, "/observability-paths", "email=nobody%40test.local", 404, "user not found"},
			{"email with no DIDs", asAdmin, "/observability-user-flow", "email=" + oeBob, 404, "user not found"},
			{"no user", asAdmin, "/observability-user-flow", "", 400, ""},
			{"no user", asAdmin, "/observability-agent-flow", "agentDID=" + oeAgentX, 400, ""},
			{"no user", asAdmin, "/observability-intents", "agentDID=" + oeAgentX, 400, ""},
			{"no agent", asAdmin, "/observability-agent-flow", "email=" + oeZed, 400, ""},
			{"no user is fine on paths", asAdmin, "/observability-paths", "", 200, ""},
		} {
			code, msg, _ := e.get(tc.client, tc.path, tc.query, nil)
			if code != tc.want || (tc.msg != "" && msg != tc.msg) {
				t.Errorf("%s: GET %s?%s = %d %q, want %d %q", tc.name, tc.path, tc.query, code, msg, tc.want, tc.msg)
			}
		}

		// A non-admin gets only their own account's DIDs, even when another
		// account holds the same address in other case: that may be
		// someone else.
		var flow oeUserFlow
		e.mustGet(asMia, "/observability-user-flow", "email="+url.QueryEscape(oeMiaOld), &flow)
		if flow.Email != oeMia || !reflect.DeepEqual(flow.UserDIDs, []string{"oe-mia-2"}) {
			t.Errorf("non-admin Mia: email %q userDIDs %v, want only her own account", flow.Email, flow.UserDIDs)
		}
		var users struct {
			UsersList []struct{ UserDID string } `json:"usersList"`
		}
		e.mustGet(asMia, "/observability-users", "", &users)
		for _, u := range users.UsersList {
			if u.UserDID == "oe-mia-1" {
				t.Error("non-admin Mia sees the other account's oe-mia-1")
			}
		}
	})

	t.Run("a non-admin's default scope covers all their DIDs", func(t *testing.T) {
		// Pat's session DID is a placeholder; her DID is on her account.
		var users struct {
			UsersList []struct{ UserDID string } `json:"usersList"`
		}
		e.mustGet(e.login(oePat), "/observability-users", "", &users)
		if len(users.UsersList) != 1 || users.UsersList[0].UserDID != "oe-pat-1" {
			t.Errorf("Pat's users = %+v, want oe-pat-1", users.UsersList)
		}
	})
}
