package test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"testing"
	"time"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"
	"agentdna-ratelimit-auth/router"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

type (
	hrNamed struct{ DID, Name string }
	hrTool  struct{ KeyHash, Name string }
	hrApp   struct{ ID, Name string }
)

type hrReport struct {
	Start, End, PreviousStart time.Time
	Intents                   struct{ Total, WithIncident int }
	Agents, Tools, Apps       struct{ Total, Active, WithIncident int }
	Incidents                 struct {
		Total, PreviousTotal int
		ByCheck              map[string]struct{ Count, Previous int }
		TopErrors            []struct {
			Code            int
			Title, Severity string
			Count           int
		}
	}
	Timeline []struct {
		Start                    time.Time
		Grade, Cbac, Safe, Other int
	}
	LatestIncidents []struct {
		InteractionID, IntentID, Prompt string
		Code                            int
		Title, Severity                 string
		Time                            time.Time
		Agents                          []hrNamed
		Tools                           []hrTool
		Apps                            []hrApp
	}
	LatestCritical *struct {
		IntentID, Title, Message, FromName, ToName string
		Time                                       time.Time
		CriticalCount                              int
	}
}

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/
//
// /home-metrics?from=2026-12-01&to=2026-12-02: the previous period is
// 2026-11-29 to 11-30. User a started hr-i-a and hr-i-old, user b hr-i-b.
func TestHomeReport(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	gin.SetMode(gin.TestMode)
	d := db.New(dsn)
	defer d.Close()
	raw := openConn(t, dsn)
	const org, other = "home-report-org", "home-report-other"
	cleanup := func() {
		raw.Exec(`DELETE FROM sessions WHERE account_id LIKE 'hr-%'`)
		for _, table := range []string{"new_admins", "new_org_users", "new_agents", "new_tools", "new_interactions", "new_intents"} {
			raw.Exec(`DELETE FROM `+table+` WHERE organization_id IN ($1, $2)`, org, other)
		}
		raw.Exec(`DELETE FROM threats WHERE id LIKE 'hr-%'`)
		raw.Exec(`DELETE FROM auth_evidence WHERE request_id LIKE 'hr-%'`)
		raw.Exec(`DELETE FROM resource_accesses WHERE intent_id LIKE 'hr-%'`)
	}
	cleanup()
	defer cleanup()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(oePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"admin", "a", "b", "new"} {
		exec(`INSERT INTO new_org_users (email, organization_id, did, name, api_key, password) VALUES ($1, $2, $3, $4, $5, $6)`,
			"hr-"+u+"@test.local", org, "hr-u-"+u, "User "+u, "hr-key-"+u, string(hash))
		exec(`INSERT INTO user_dids (email, dids) VALUES ($1, ARRAY[$2])`, "hr-"+u+"@test.local", "hr-u-"+u)
	}
	exec(`INSERT INTO new_admins (did, organization_id, api_key, email) VALUES ('hr-admin-row', $1, 'hr-admin-key', 'hr-admin@test.local')`, org)
	exec(`INSERT INTO new_agents (did, name, organization_id, nft_id) VALUES
		('hr-ag-1', 'One', $1, ''), ('hr-ag-2', 'Two', $1, ''), ('hr-ag-idle', 'Idle', $1, ''), ('hr-ag-x', 'X', $2, '')`, org, other)
	exec(`INSERT INTO new_tools (key_hash, name, organization_id) VALUES
		('hr-tool-idle', 'Idle', $1), ('hr-tool-x', 'X', $2)`, org, other)

	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	intent := func(id, initiator, orgID, started string) {
		exec(`INSERT INTO new_intents (intent_id, initiator_did, organization_id, started_at) VALUES ($1, $2, $3, $4)`, id, initiator, orgID, at(started))
	}
	// hop stores an interaction; code -1 is no incident, 0 one without a threat row.
	hop := func(id, intentID, from, to, orgID, when string, code int) {
		threat, threatID := 0, ""
		if code >= 0 {
			threat = 1
		}
		if code > 0 {
			threatID = "hr-t-" + id
			exec(`INSERT INTO threats (id, intent_id, interaction_id, threat_code, message) VALUES ($1, $2, 'block', $3, $4)`, threatID, intentID, code, "why "+id)
		}
		exec(`INSERT INTO new_interactions (interaction_id, intent_id, initiator_did, initiator_name, interacted_to_did, interacted_to_name,
				organization_id, time, threat, threat_id, message, signature)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'hr-same-signature')`,
			id, intentID, from, "n:"+from, to, "n:"+to, orgID, at(when), threat, threatID, "msg "+id)
	}
	// call is a hop to a tool, which then calls the app at dest.
	call := func(id, intentID, agent, tool, dest, when string, code int) {
		hop(id, intentID, agent, "hr-server", org, when, code)
		sig := "hr-sig-" + id
		exec(`UPDATE new_interactions SET signature = $2 WHERE interaction_id = $1`, id, sig)
		if _, err := d.StoreAuthEvidence(&db.AuthEvidenceRecord{RequestID: sig, Source: "server_out", Destination: dest,
			ResName: "Tool " + tool, ResKeyHash: "hr-tool-" + tool}, org); err != nil {
			t.Fatal(err)
		}
		if err := d.SyncTools([]string{sig}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.RecordResourcesForRequest(sig); err != nil {
			t.Fatal(err)
		}
	}
	intent("hr-i-a", "hr-u-a", org, "2026-12-01T00:00:00Z") // exactly at start
	hop("a1", "hr-i-a", "hr-u-a", "hr-ag-1", org, "2026-12-01T00:00:00Z", 1001)
	call("a2", "hr-i-a", "hr-ag-1", "1", "GET https://one.hr.test/v1", "2026-12-01T10:00:00Z", 3103)
	call("a3", "hr-i-a", "hr-ag-1", "2", "https://two.hr.test/v1", "2026-12-01T10:00:01Z", -1)
	intent("hr-i-b", "hr-u-b", org, "2026-12-02T23:59:59Z")
	hop("b1", "hr-i-b", "hr-u-b", "hr-ag-1", org, "2026-12-02T23:59:58Z", 0)
	for i := range 14 { // two more than the per-list limit
		hop(fmt.Sprintf("b2%02d", i), "hr-i-b", "hr-ag-1", "hr-ag-2", org, fmt.Sprintf("2026-12-02T12:00:%02dZ", i), 2002)
	}
	hop("b3", "hr-i-b", "hr-server", "hr-ag-2", org, "2026-12-02T12:30:00Z", 9102)
	call("b4", "hr-i-b", "hr-ag-2", "1", "https://one.hr.test/v2", "2026-12-02T12:31:00Z", 9102)
	call("b-end", "hr-i-b", "hr-ag-1", "1", "https://three.hr.test/", "2026-12-03T00:00:00Z", 1001) // at end: outside
	intent("hr-i-late", "hr-u-b", org, "2026-12-03T00:00:00Z")
	intent("hr-i-old", "hr-u-a", org, "2026-11-29T00:00:00Z")
	hop("old1", "hr-i-old", "hr-u-a", "hr-ag-1", org, "2026-11-29T00:00:00Z", 3407)
	hop("old2", "hr-i-old", "hr-u-a", "hr-ag-1", org, "2026-11-28T23:59:59Z", 3407) // before the previous period
	intent("hr-i-x", "hr-u-x", other, "2026-12-01T05:00:00Z")
	hop("x1", "hr-i-x", "hr-ag-x", "hr-server", other, "2026-12-01T05:00:00Z", 1001)

	backend, _ := url.Parse("http://127.0.0.1:1")
	r := gin.New()
	router.Register(r, handler.New(d, backend, handler.SessionConfig{}, org, "http://127.0.0.1:1", "", "", ""))
	srv := httptest.NewServer(r)
	defer srv.Close()
	env := &obsEmailEnv{t: t, srv: srv}
	get := func(c *http.Client, query string) (int, []byte) {
		t.Helper()
		resp, err := c.Get(srv.URL + "/dashboard/v1/home-metrics" + query)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	report := func(c *http.Client, query string) *hrReport {
		t.Helper()
		code, body := get(c, query)
		if code != http.StatusOK {
			t.Fatalf("%s = %d %s", query, code, body)
		}
		var reply struct{ Data struct{ Report *hrReport } }
		if err := json.Unmarshal(body, &reply); err != nil || reply.Data.Report == nil {
			t.Fatalf("%s: %v %s", query, err, body)
		}
		rep := reply.Data.Report
		checks, slots := 0, 0
		for _, c := range rep.Incidents.ByCheck {
			checks += c.Count
		}
		for _, s := range rep.Timeline {
			slots += s.Grade + s.Cbac + s.Safe + s.Other
		}
		if checks != rep.Incidents.Total || slots != rep.Incidents.Total {
			t.Errorf("%s: checks add up to %d, timeline to %d, total %d", query, checks, slots, rep.Incidents.Total)
		}
		return rep
	}
	const days = "?from=2026-12-01&to=2026-12-02"
	admin, userA, userNew := env.login("hr-admin@test.local"), env.login("hr-a@test.local"), env.login("hr-new@test.local")

	t.Run("no range", func(t *testing.T) {
		_, plain := get(admin, "")
		_, ranged := get(admin, days)
		var a, b struct{ Data map[string]any }
		json.Unmarshal(plain, &a)
		json.Unmarshal(ranged, &b)
		if _, ok := a.Data["report"]; ok || len(a.Data) != 13 {
			t.Errorf("no range: %s", plain)
		}
		delete(b.Data, "report")
		if !reflect.DeepEqual(a.Data, b.Data) {
			t.Errorf("existing fields differ with a range:\n%v\n%v", a.Data, b.Data)
		}
		if code, _ := get(admin, "?range=90d"); code != http.StatusBadRequest {
			t.Errorf("range=90d = %d, want 400", code)
		}
	})

	t.Run("admin", func(t *testing.T) {
		rep := report(admin, days)
		if rep.Intents.Total != 2 || rep.Intents.WithIncident != 2 {
			t.Errorf("intents = %+v", rep.Intents)
		}
		if a := rep.Agents; a.Total != 3 || a.Active != 2 || a.WithIncident != 2 {
			t.Errorf("agents = %+v", a)
		}
		if a := rep.Tools; a.Total != 3 || a.Active != 2 || a.WithIncident != 1 {
			t.Errorf("tools = %+v", a)
		}
		if a := rep.Apps; a.Total != 3 || a.Active != 2 || a.WithIncident != 1 {
			t.Errorf("apps = %+v", a)
		}
		inc := rep.Incidents
		if inc.Total != 19 || inc.PreviousTotal != 1 {
			t.Errorf("incidents = %d, previous %d; want 19, 1", inc.Total, inc.PreviousTotal)
		}
		want := map[string]struct{ Count, Previous int }{"grade": {14, 0}, "cbac": {3, 1}, "safe": {1, 0}, "other": {1, 0}}
		if !reflect.DeepEqual(inc.ByCheck, want) {
			t.Errorf("byCheck = %v, want %v", inc.ByCheck, want)
		}
		// 2002 isn't in error_code.json. 0, 1001 and 3103 tie at 1: lowest code first.
		var top []string
		for _, e := range inc.TopErrors {
			top = append(top, fmt.Sprintf("%d %s %s %d", e.Code, e.Title, e.Severity, e.Count))
		}
		if want := []string{"2002 Unknown Error low 14", "9102 Unrecognized Response medium 2", "0 Unknown Error low 1", "1001 Whitelist Error critical 1"}; !reflect.DeepEqual(top, want) {
			t.Errorf("topErrors = %q, want %q", top, want)
		}
		if n := len(rep.Timeline); n != 2 || rep.Timeline[0].Safe != 1 || rep.Timeline[0].Cbac != 1 || rep.Timeline[1].Grade != 14 {
			t.Errorf("timeline = %+v", rep.Timeline)
		}
		// Newest 12: b1, b4, b3 and nine of 2002. Plus three more of 2002 (its
		// own newest 12) and a1 (1001). 3103 isn't a top error.
		seen := map[string]int{}
		for i, l := range rep.LatestIncidents {
			seen[l.InteractionID]++
			if i > 0 && l.Time.After(rep.LatestIncidents[i-1].Time) {
				t.Errorf("latestIncidents not newest first at %d", i)
			}
		}
		if len(rep.LatestIncidents) != 16 || len(seen) != 16 || seen["a1"] != 1 || seen["b202"] != 1 || seen["b201"] != 0 || seen["a2"] != 0 {
			t.Errorf("latestIncidents = %v", seen)
		}
		last := rep.LatestIncidents[15]
		if last.Prompt != "msg a1" || !reflect.DeepEqual(last.Agents, []hrNamed{{"hr-ag-1", "One"}}) ||
			!reflect.DeepEqual(last.Tools, []hrTool{{"hr-tool-1", "Tool 1"}, {"hr-tool-2", "Tool 2"}}) ||
			!reflect.DeepEqual(last.Apps, []hrApp{{"one.hr.test", "one.hr.test"}, {"two.hr.test", "two.hr.test"}}) {
			t.Errorf("incident a1 = %+v", last)
		}
		if c := rep.LatestCritical; c == nil || c.IntentID != "hr-i-a" || c.Title != "Whitelist Error" || c.Message != "why a1" ||
			c.FromName != "n:hr-u-a" || c.ToName != "n:hr-ag-1" || c.CriticalCount != 1 {
			t.Errorf("latestCritical = %+v", c)
		}
	})

	t.Run("one day is hourly", func(t *testing.T) {
		rep := report(admin, "?from=2026-12-01&to=2026-12-01")
		if len(rep.Timeline) != 24 || rep.Timeline[0].Safe != 1 || rep.Timeline[10].Cbac != 1 || !rep.Timeline[10].Start.Equal(at("2026-12-01T10:00:00Z")) {
			t.Errorf("timeline = %+v", rep.Timeline)
		}
	})

	t.Run("user sees only their own", func(t *testing.T) {
		rep := report(userA, days)
		if rep.Intents.Total != 1 || rep.Incidents.Total != 2 || rep.Incidents.PreviousTotal != 1 || len(rep.LatestIncidents) != 2 {
			t.Errorf("report = %+v", rep)
		}
		if a := rep.Agents; a.Total != 1 || a.Active != 1 || a.WithIncident != 1 {
			t.Errorf("agents = %+v", a)
		}
		if a := rep.Tools; a.Total != 2 || a.Active != 2 || a.WithIncident != 1 {
			t.Errorf("tools = %+v", a)
		}
		if a := rep.Apps; a.Total != 2 || a.Active != 2 || a.WithIncident != 1 {
			t.Errorf("apps = %+v", a)
		}
	})

	t.Run("empty is 0 and []", func(t *testing.T) {
		if rep := report(userNew, days); rep.Agents.Total != 0 || rep.Tools.Total != 0 || rep.Apps.Total != 0 || rep.LatestCritical != nil {
			t.Errorf("report = %+v", rep)
		}
		_, body := get(userNew, days)
		i := bytes.Index(body, []byte(`"report"`))
		if n := bytes.Count(body[i:], []byte("null")); n != 1 || !bytes.Contains(body, []byte(`"latestCritical":null`)) {
			t.Errorf("want null only for latestCritical: %s", body)
		}
	})
}
