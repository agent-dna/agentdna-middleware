package test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"
)

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/

// fetch calls GET /dashboard/v1<pathAndQuery> exactly as given (env.get adds
// range=all) and decodes data into out when it is not nil.
func (e *obsEmailEnv) fetch(c *http.Client, pathAndQuery string, out any) (int, string, map[string]json.RawMessage) {
	e.t.Helper()
	resp, err := c.Get(e.srv.URL + "/dashboard/v1" + pathAndQuery)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var reply struct {
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&reply); err != nil {
		e.t.Fatalf("GET %s: %v", pathAndQuery, err)
	}
	keys := map[string]json.RawMessage{}
	if len(reply.Data) > 0 {
		json.Unmarshal(reply.Data, &keys)
		if out != nil {
			if err := json.Unmarshal(reply.Data, out); err != nil {
				e.t.Fatalf("GET %s: %v", pathAndQuery, err)
			}
		}
	}
	return resp.StatusCode, reply.Message, keys
}

func (e *obsEmailEnv) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := openConn(e.t, os.Getenv("TEST_DATABASE_URL")).Exec(q, args...); err != nil {
		e.t.Fatalf("%v\n%s", err, q)
	}
}

// adminClient is a client logged in as the new_admins row did.
func (e *obsEmailEnv) adminClient(did string) *http.Client {
	e.t.Helper()
	d := db.New(os.Getenv("TEST_DATABASE_URL"))
	defer d.Close()
	token := "token-of-" + did
	sum := sha256.Sum256([]byte(token))
	if err := d.CreateSession(hex.EncodeToString(sum[:]), db.SessionAccountAdmin, did, "", "", time.Now().Add(time.Hour)); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { e.exec(`DELETE FROM sessions WHERE account_id = $1`, did) })
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(e.srv.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: handler.SessionCookieName, Value: token, Path: "/"}})
	return &http.Client{Jar: jar}
}

// addIntent stores an intent of one user -> agent -> app-1 call at a time.
func (e *obsEmailEnv) addIntent(id, from string, at time.Time) {
	e.t.Helper()
	e.exec(`INSERT INTO new_intents (intent_id, initiator_did, organization_id, started_at) VALUES ($1, $2, $3, $4)`, id, from, oeOrg, at)
	e.exec(`INSERT INTO new_interactions (interaction_id, intent_id, initiator_did, interacted_to_did, organization_id, time, message, tool_keys) VALUES
		($1::text || '-1', $1, $2, $3, $5, $6, 'hi', '{}'), ($1::text || '-2', $1, $3, $4, $5, $6, 'hi', ARRAY[$4])`,
		id, from, oeAgentX, oeApp1, oeOrg, at)
}

// obsPaths is every observability endpoint with the parameters it requires.
var obsPaths = []string{
	"/observability-summary?",
	"/observability-graph?",
	"/observability-users?",
	"/observability-user-flow?userDID=oe-zed-1&",
	"/observability-agent-flow?userDID=oe-zed-1&agentDID=" + oeAgentX + "&",
	"/observability-app-flow?appDID=" + oeApp1 + "&agentDID=" + oeAgentX + "&",
	"/observability-intents?userDID=oe-zed-1&agentDID=" + oeAgentX + "&",
	"/observability-paths?",
}

var badPeriods = map[string]string{
	"range=1h":                               "range must be 24h, 7d, 30d or all",
	"from=2026-12-01&to=nope":                "from and to are both required, as YYYY-MM-DD",
	"from=2026-12-01":                        "from and to are both required, as YYYY-MM-DD",
	"to=2026-12-01":                          "from and to are both required, as YYYY-MM-DD",
	"from=2026-12-02&to=2026-12-01":          "from must not be after to",
	"from=2026-01-01&to=2026-04-01":          "the range can be at most 90 days",
	"range=7d&from=2026-12-01&to=2026-12-02": "use either range or from and to, not both",
}

// seedEdges puts one intent on each side of both edges of 10-12 Dec 2026.
func seedEdges(e *obsEmailEnv) {
	e.addIntent("oe-e-before", "oe-zed-1", time.Date(2026, 12, 9, 23, 59, 59, 0, time.UTC))
	e.addIntent("oe-e-first", "oe-zed-1", time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	e.addIntent("oe-e-last", "oe-zed-1", time.Date(2026, 12, 12, 23, 59, 59, 0, time.UTC))
	e.addIntent("oe-e-after", "oe-zed-1", time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC))
}

func TestObservabilityDates(t *testing.T) {
	e := newObsEmailEnv(t)
	seedEdges(e)
	admin := e.login(oeAdmin)

	for _, path := range obsPaths {
		// 10-12 Dec has data; 1-2 Jan 2020 has none.
		for _, dates := range [][2]string{{"2026-12-10", "2026-12-12"}, {"2020-01-01", "2020-01-02"}} {
			code, msg, data := e.fetch(admin, path+"from="+dates[0]+"&to="+dates[1], nil)
			if code != 200 || string(data["from"]) != `"`+dates[0]+`"` || string(data["to"]) != `"`+dates[1]+`"` {
				t.Errorf("%s %v = %d %q, from=%s to=%s", path, dates, code, msg, data["from"], data["to"])
			}
		}
		for _, q := range []string{"range=all", "range=30d", ""} {
			code, msg, data := e.fetch(admin, path+q, nil)
			if code != 200 || data["from"] != nil || data["to"] != nil {
				t.Errorf("%s%s = %d %q, from=%s to=%s; want 200 without dates", path, q, code, msg, data["from"], data["to"])
			}
		}
		for q, want := range badPeriods {
			if code, msg, _ := e.fetch(admin, path+q, nil); code != 400 || msg != want {
				t.Errorf("%s%s = %d %q, want 400 %q", path, q, code, msg, want)
			}
		}
	}

	// Both edge days are included in full, and nothing outside them. As a
	// user too: their scope is a second parameter of the same query.
	for name, c := range map[string]*http.Client{"admin": admin, "zed": e.login(oeZed)} {
		var got oeIntents
		e.fetch(c, "/observability-intents?userDID=oe-zed-1&agentDID="+oeAgentX+"&from=2026-12-10&to=2026-12-12", &got)
		if ids := sorted(intentIDs(got)); !reflect.DeepEqual(ids, []string{"oe-e-first", "oe-e-last"}) {
			t.Errorf("%s: 10-12 Dec has %v", name, ids)
		}
		e.fetch(c, "/observability-intents?userDID=oe-zed-1&agentDID="+oeAgentX+"&range=all", &got)
		if got.Total != 5 {
			t.Errorf("%s: range=all has %d intents, want 5", name, got.Total)
		}
	}
	var sum struct {
		Range            string `json:"range"`
		ToolInteractions int    `json:"toolInteractions"`
	}
	e.fetch(admin, "/observability-summary?from=2026-12-10&to=2026-12-12", &sum)
	if sum.Range != "custom" || sum.ToolInteractions != 2 {
		t.Errorf("summary = %+v, want custom with 2 app calls", sum)
	}
}

func sorted(s []string) []string { sort.Strings(s); return s }

type oeIntentList struct {
	IntentsList []struct {
		IntentID string `json:"intentID"`
	} `json:"intentsList"`
	Total      int            `json:"total"`
	PageSize   int            `json:"pageSize"`
	TotalPages int            `json:"totalPages"`
	Counts     map[string]int `json:"counts"`
}

func (l oeIntentList) ids() []string {
	ids := []string{}
	for _, i := range l.IntentsList {
		ids = append(ids, i.IntentID)
	}
	return ids
}

func TestIntentListDates(t *testing.T) {
	e := newObsEmailEnv(t)
	seedEdges(e)
	for name, c := range map[string]*http.Client{"admin": e.login(oeAdmin), "zed": e.login(oeZed)} {
		var page oeIntentList
		_, _, data := e.fetch(c, "/intent-list?from=2026-12-10&to=2026-12-12&pageSize=1&page=2", &page)
		// Newest first, so page 2 of 1 is the first day's.
		if !reflect.DeepEqual(page.ids(), []string{"oe-e-first"}) || page.Total != 2 || page.TotalPages != 2 || page.Counts["all"] != 2 || page.Counts["safe"] != 2 {
			t.Errorf("%s: %+v", name, page)
		}
		if string(data["from"]) != `"2026-12-10"` || string(data["to"]) != `"2026-12-12"` {
			t.Errorf("%s: from=%s to=%s", name, data["from"], data["to"])
		}
		var none, all oeIntentList
		e.fetch(c, "/intent-list", &none)
		e.fetch(c, "/intent-list?range=all", &all)
		want := map[string]int{"admin": 10, "zed": 5}[name]
		if none.Total != want || all.Total != want {
			t.Errorf("%s: no dates %d, range=all %d, want %d", name, none.Total, all.Total, want)
		}
		for q, want := range badPeriods {
			if code, msg, _ := e.fetch(c, "/intent-list?"+q, nil); code != 400 || msg != want {
				t.Errorf("intent-list?%s = %d %q, want 400 %q", q, code, msg, want)
			}
		}
	}
}

func TestListPageSize(t *testing.T) {
	e := newObsEmailEnv(t)
	for i := range 12 {
		e.addIntent(fmt.Sprintf("oe-ps-%02d", i), "oe-admin-did", oeBase) // all at the same time
		e.exec(`INSERT INTO new_org_users (email, organization_id, did) VALUES ($1, $2, 'none')`, fmt.Sprintf("oe-ps-%02d@test.local", i), oeOrg)
	}
	admin := e.login(oeAdmin)
	for path, total := range map[string]int{
		"/intent-list?":  18,
		"/users-list?":   19,
		"/user-intents?": 12,
		"/agent-intents?agentDID=" + oeAgentX + "&": 15, // X calls on in n1, n2, m1 and these 12
	} {
		for query, size := range map[string]int{"": 10, "pageSize=5": 5, "pageSize=100": 100, "pageSize=500": 100, "pageSize=0": 10, "pageSize=x": 10} {
			seen := map[string]bool{}
			pages := (total + size - 1) / size
			for p := 1; p <= pages; p++ {
				var got struct {
					Total, PageSize, TotalPages int
					IntentsList                 []struct{ IntentID string }
					UsersList                   []struct{ Email string }
				}
				e.fetch(admin, fmt.Sprintf("%s%s&page=%d", path, query, p), &got)
				if got.Total != total || got.PageSize != size || got.TotalPages != pages {
					t.Errorf("%s%s page %d = total %d size %d pages %d, want %d %d %d", path, query, p, got.Total, got.PageSize, got.TotalPages, total, size, pages)
				}
				for _, i := range got.IntentsList {
					seen[i.IntentID] = true
				}
				for _, u := range got.UsersList {
					seen[u.Email] = true
				}
			}
			if len(seen) != total { // a row on two pages means another is on none
				t.Errorf("%s%s: %d different rows over %d pages, want %d", path, query, len(seen), pages, total)
			}
		}
	}
}

// Rows that tie on the main sort key must still each show up on one page.
func TestListPageSizeTies(t *testing.T) {
	e := newObsEmailEnv(t)
	clean := func() { e.exec(`DELETE FROM new_requests WHERE organization_id = $1`, oeOrg) }
	clean()
	t.Cleanup(clean)
	for i := range 12 {
		id := fmt.Sprintf("oe-tie-%02d", i)
		e.addIntent(id, "oe-zed-1", oeBase)
		e.exec(`INSERT INTO new_agents (did, name, organization_id) VALUES ($1, $1, $2)`, id, oeOrg)
		e.exec(`INSERT INTO new_tools (key_hash, name, organization_id) VALUES ($1, $1, $2)`, id, oeOrg)
		e.exec(`INSERT INTO new_requests (request_id, request_type, policy, creator_did, organization_id, status, created_at)
			VALUES ($1, 'deploy_agent', '', 'oe-zed-1', $2, 'pending', $3)`, id, oeOrg, oeBase)
	}
	e.exec(`UPDATE new_interactions SET threat = 1, time = $1 WHERE intent_id LIKE 'oe-tie-%'`, oeBase)

	type client struct {
		name string
		*http.Client
	}
	admin, zed := client{"admin", e.login(oeAdmin)}, client{"zed", e.login(oeZed)}
	for _, tc := range []struct {
		client
		path, list, id string
		min            int
	}{
		{admin, "/threats-list", "threatsList", "interactionID", 12},
		{zed, "/threats-list", "threatsList", "interactionID", 12},
		{admin, "/agents-list", "agentsList", "agentID", 15},
		{zed, "/agents-list", "agentsList", "agentID", 1},
		{admin, "/tools-list", "toolsList", "keyHash", 14},
		{admin, "/agents-creation-requests-list", "requestsList", "requestID", 12},
		{zed, "/agents-creation-requests-list", "requestsList", "requestID", 12},
	} {
		for query, size := range map[string]int{"": 10, "pageSize=5": 5, "pageSize=100": 100, "pageSize=500": 100, "pageSize=0": 10, "pageSize=x": 10} {
			name := fmt.Sprintf("%s %s?%s", tc.name, tc.path, query)
			seen := map[string]bool{}
			for p, pages := 1, 1; p <= pages; p++ {
				var got struct{ Total, PageSize, TotalPages int }
				_, _, data := e.fetch(tc.Client, fmt.Sprintf("%s?%s&page=%d", tc.path, query, p), &got)
				if pages = (got.Total + size - 1) / size; got.Total < tc.min || got.PageSize != size || got.TotalPages != pages {
					t.Fatalf("%s page %d = %+v, want total >= %d, size %d, pages %d", name, p, got, tc.min, size, pages)
				}
				var rows []map[string]any
				if err := json.Unmarshal(data[tc.list], &rows); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if want := min(size, got.Total-(p-1)*size); len(rows) != want {
					t.Errorf("%s page %d has %d rows, want %d", name, p, len(rows), want)
				}
				for _, r := range rows {
					id := fmt.Sprint(r[tc.id])
					if seen[id] {
						t.Errorf("%s: %s is on two pages", name, id)
					}
					seen[id] = true
				}
			}
		}
	}
}

func TestThreatsListIsOrgScoped(t *testing.T) {
	e := newObsEmailEnv(t)
	clean := func() { e.exec(`DELETE FROM new_interactions WHERE interaction_id = 'oe-other-org-threat'`) }
	clean()
	t.Cleanup(clean)
	e.addIntent("oe-own", "oe-zed-1", oeBase)
	e.exec(`UPDATE new_interactions SET threat = 1 WHERE intent_id = 'oe-own'`)

	admin := e.login(oeAdmin)
	type list struct {
		Total       int
		ThreatsList []struct{ InteractionID string }
	}
	var before, after list
	e.fetch(admin, "/threats-list?pageSize=100", &before)
	e.exec(`INSERT INTO new_interactions (interaction_id, intent_id, organization_id, threat) VALUES ('oe-other-org-threat', 'oe-other-intent', 'oe-other-org', 1)`)
	e.fetch(admin, "/threats-list?pageSize=100", &after)
	if len(before.ThreatsList) == 0 || !reflect.DeepEqual(before, after) {
		t.Errorf("another org's threat changed the list:\nbefore %+v\nafter  %+v", before, after)
	}
}

func TestPlaceholderIDsAreEmpty(t *testing.T) {
	e := newObsEmailEnv(t)
	e.exec(`UPDATE new_org_users SET did = 'default-id' WHERE email = $1`, oePat)
	e.exec(`INSERT INTO new_admins (did, organization_id) VALUES ('default-id', $1)`, oeOrg)
	e.addIntent("oe-ph-1", "default-id", oeBase)
	admin := e.login(oeAdmin)

	var list struct {
		UsersList []struct{ UserID, Email string }
	}
	e.fetch(admin, "/users-list?pageSize=100", &list)
	ids := map[string]string{}
	for _, u := range list.UsersList {
		ids[u.Email] = u.UserID
	}
	if ids[oePat] != "" || ids[oeBob] != "" || ids[oeZed] != "oe-zed-1" {
		t.Errorf("users-list IDs: %v", ids)
	}
	for _, email := range []string{oePat, oeBob} {
		var info struct{ User struct{ UserID string } }
		if code, msg, _ := e.fetch(admin, "/user-info?email="+url.QueryEscape(email), &info); code != 200 || info.User.UserID != "" {
			t.Errorf("user-info %s = %d %q, userID %q", email, code, msg, info.User.UserID)
		}
	}
	var obs struct{ UsersList []struct{ UserDID string } }
	e.fetch(admin, "/observability-users?range=all&pageSize=1000", &obs)
	for _, u := range obs.UsersList {
		if db.IsPlaceholderDID(u.UserDID) {
			t.Errorf("observability-users has userDID %q", u.UserDID)
		}
	}
}

func TestAdminsInObservability(t *testing.T) {
	e := newObsEmailEnv(t)
	const ada = "oe-ada@test.local"
	e.exec(`INSERT INTO new_admins (did, organization_id, name, email) VALUES
		('oe-ada-1', $1, 'ada', $2), ('oe-ada-2', $1, 'ada', '')`, oeOrg, ada)
	e.exec(`INSERT INTO new_admins (did, organization_id, name) VALUES ('oe-other-admin', $1, 'eve')`, oeOrg+"-other")
	t.Cleanup(func() { e.exec(`DELETE FROM new_admins WHERE did = 'oe-other-admin'`) })
	e.addIntent("oe-ad-1", "oe-ada-1", oeBase)
	e.addIntent("oe-ad-2", "oe-ada-2", oeBase)
	e.addIntent("oe-ad-3", "oe-other-admin", oeBase)
	admin := e.login(oeAdmin)

	var obs struct {
		UsersList []struct{ UserDID, UserName string }
	}
	e.fetch(admin, "/observability-users?range=all&pageSize=1000", &obs)
	names := map[string]string{}
	for _, u := range obs.UsersList {
		names[u.UserDID] = u.UserName
	}
	if names["oe-ada-1"] != "ada" || names["oe-ada-2"] != "ada" || names["oe-zed-1"] != "Zed" {
		t.Errorf("observability-users: %v", names)
	}
	if _, ok := names["oe-other-admin"]; ok {
		t.Error("another org's admin is listed")
	}
	// The dashboard opens a listed person by DID or email.
	for query, want := range map[string]int{"userDID=oe-ada-1": 1, "email=OE-Ada@test.local": 2} {
		var flow oeUserFlow
		code, msg, _ := e.fetch(admin, "/observability-user-flow?range=all&"+query, &flow)
		if code != 200 || len(flow.AgentEdges) != 1 || flow.AgentEdges[0].Count != want {
			t.Errorf("user-flow %s = %d %q %+v, want %d calls", query, code, msg, flow.AgentEdges, want)
		}
	}

	var list struct {
		UsersList []struct{ UserID string }
		Total     int
	}
	e.fetch(admin, "/users-list?pageSize=100", &list)
	if list.Total != 7 || len(list.UsersList) != 7 {
		t.Errorf("users-list has %d of %d, want the 7 org users", len(list.UsersList), list.Total)
	}
}

func TestAdminInfoAccess(t *testing.T) {
	e := newObsEmailEnv(t)
	const other = oeOrg + "-other"
	// Eve shares ada's username in another org, so user_did_set joins them.
	e.exec(`INSERT INTO new_admins (did, organization_id, name) VALUES
		('oe-ai-ada', $1, 'oe-ai-ada'), ('oe-ai-eve', $2, 'oe-ai-ada'), ('oe-ai-unset', NULL, 'oe-ai-unset')`, oeOrg, other)
	cleanup := func() {
		e.exec(`DELETE FROM new_admins WHERE did LIKE 'oe-ai-%'`)
		e.exec(`DELETE FROM new_agents WHERE organization_id = $1`, other)
		e.exec(`DELETE FROM new_intents WHERE organization_id = $1`, other)
		e.exec(`DELETE FROM new_interactions WHERE organization_id = $1`, other)
		e.exec(`DELETE FROM auth_evidence WHERE request_id LIKE 'oe-ai-%'`)
	}
	t.Cleanup(cleanup)
	e.addIntent("oe-ai-here", "oe-ai-ada", oeBase)
	e.addIntent("oe-ai-there", "oe-ai-ada", oeBase)
	e.exec(`UPDATE new_intents SET organization_id = $1 WHERE intent_id = 'oe-ai-there'`, other)
	e.exec(`UPDATE new_interactions SET organization_id = $1, threat = 1 WHERE intent_id = 'oe-ai-there'`, other)
	e.exec(`UPDATE new_interactions SET signature = interaction_id WHERE intent_id LIKE 'oe-ai-%'`)
	e.exec(`UPDATE new_interactions SET tool_keys = ARRAY[$1] WHERE interaction_id = 'oe-ai-there-2'`, oeApp2)
	e.exec(`INSERT INTO new_agents (did, name, organization_id, deployer_did) VALUES
		('oe-ai-agent-here', 'Here', $1, 'oe-ai-ada'), ('oe-ai-agent-there', 'There', $2, 'oe-ai-ada')`, oeOrg, other)
	e.exec(`INSERT INTO auth_evidence (request_id, source, credential_id) VALUES
		('oe-ai-here-1', 'client_out', 'oe-ai-cred-here'), ('oe-ai-there-1', 'client_out', 'oe-ai-cred-there')`)

	ada, eve, unset := e.adminClient("oe-ai-ada"), e.adminClient("oe-ai-eve"), e.adminClient("oe-ai-unset")
	for _, c := range []struct {
		name   string
		client *http.Client
		did    string
		want   int
	}{
		{"a user, an admin of the org", e.login(oeZed), "oe-ai-ada", 403},
		{"a user, an unknown admin", e.login(oeZed), "oe-ai-nobody", 403},
		{"an admin, themselves", ada, "oe-ai-ada", 200},
		{"an admin, another of the org", ada, "oe-admin-row", 200},
		{"an org user who is an admin, their admin row", e.login(oeAdmin), "oe-admin-row", 200},
		{"an admin, another org's", ada, "oe-ai-eve", 403},
		{"an admin, one with no org", ada, "oe-ai-unset", 403},
		{"an admin with no org, themselves", unset, "oe-ai-unset", 200},
		{"another org's admin, themselves", eve, "oe-ai-eve", 200},
		{"an admin, an unknown one", ada, "oe-ai-nobody", 404},
	} {
		if code, msg, _ := e.fetch(c.client, "/admins/"+c.did, nil); code != c.want {
			t.Errorf("%s: %d %q, want %d", c.name, code, msg, c.want)
		}
	}

	var info struct {
		User struct {
			UserID                                                             string
			DIDs                                                               []string
			TotalInteractions, TotalThreats, TotalIntents, TotalAgentsDeployed int
		}
		Intents     oeIntentList
		Threats     struct{ Total int }
		Agents      struct{ List []struct{ AgentDID string } }
		Apps        struct{ List []struct{ AppDID string } }
		Credentials json.RawMessage
	}
	e.fetch(ada, "/admins/oe-ai-ada", &info)
	u := info.User
	if u.UserID != "oe-ai-ada" || !reflect.DeepEqual(u.DIDs, []string{"oe-ai-ada"}) || u.TotalInteractions != 1 || u.TotalThreats != 0 || u.TotalIntents != 1 || u.TotalAgentsDeployed != 1 {
		t.Errorf("user covers another org: %+v", u)
	}
	if info.Intents.Total != 1 || info.Threats.Total != 0 ||
		len(info.Agents.List) != 1 || info.Agents.List[0].AgentDID != "oe-ai-agent-here" ||
		len(info.Apps.List) != 1 || info.Apps.List[0].AppDID != oeApp1 {
		t.Errorf("lists cover another org: %+v", info)
	}
	if creds := string(info.Credentials); !strings.Contains(creds, "oe-ai-cred-here") || strings.Contains(creds, "oe-ai-cred-there") {
		t.Errorf("credentials: %s", creds)
	}

	// The unscoped form still covers every org.
	d := db.New(os.Getenv("TEST_DATABASE_URL"))
	defer d.Close()
	if n, err := d.CountCredentialsByUser(context.Background(), "oe-ai-ada", ""); err != nil || n != 2 {
		t.Errorf("credentials in every org = %d, %v, want 2", n, err)
	}
}
