package test

import (
	"os"
	"reflect"
	"sort"
	"testing"
	"time"

	"agentdna-ratelimit-auth/db"
)

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/
//
// A tool is registered from server_out evidence, whichever of the evidence and
// the signed chain arrives first. /tool-info's header counts each request once;
// its interactions tab lists every stored copy (see "Counting" in hopid.go).
func TestToolsFromEvidence(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	d := db.New(dsn)
	defer d.Close()
	conn := openConn(t, dsn)

	const org, other, key = "tetest-org", "tetest-other-org", "tetest-key"
	cleanup := func() {
		for _, table := range []string{"new_interactions", "new_intents", "new_tools", "new_agents", "auth_evidence"} {
			conn.Exec(`DELETE FROM `+table+` WHERE organization_id IN ($1, $2)`, org, other)
		}
		conn.Exec(`DELETE FROM threats WHERE id LIKE 'tetest-%'`)
	}
	cleanup()
	defer cleanup()

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	evidence := func(sig, source, name, keyHash string, mins int) {
		t.Helper()
		at := float64(base.Add(time.Duration(mins) * time.Minute).Unix())
		if _, err := d.StoreAuthEvidence(&db.AuthEvidenceRecord{RequestID: sig, Source: source, Destination: "https://te.test/" + name,
			ResName: name, ResKeyHash: keyHash, ObservedAt: &at}, org); err != nil {
			t.Fatal(err)
		}
	}
	hop := func(id, intent, orgID, sig string, mins, threat int, threatID string) {
		t.Helper()
		exec(`INSERT INTO new_interactions (interaction_id, initiator_did, interacted_to_did, intent_id, organization_id, signature, time, threat, threat_id)
			VALUES ($1, 'tetest-agent', 'tetest-server', $2, $3, $4, $5, $6, $7)`,
			id, intent, orgID, sig, base.Add(time.Duration(mins)*time.Minute), threat, threatID)
	}
	sync := func(sigs ...string) {
		t.Helper()
		if err := d.SyncTools(sigs); err != nil {
			t.Fatal(err)
		}
	}
	tool := func() *db.ToolRecord {
		t.Helper()
		r, err := d.GetTool(key, org)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	exec(`INSERT INTO new_agents (did, name, organization_id, nft_id) VALUES ('tetest-agent', 'Agent', $1, '')`, org)
	exec(`INSERT INTO threats (id, intent_id, interaction_id, threat_code) VALUES ('tetest-th', 'tetest-i2', 'b', 2001)`)

	// Incoming evidence names no tool.
	evidence("tetest-s1", "server_in", "Gateway", key, 0)
	sync("tetest-s1")
	if _, err := d.GetTool(key, org); err == nil {
		t.Fatal("server_in evidence registered a tool")
	}

	// Evidence first: registered with nothing counted, then the chain lands.
	evidence("tetest-s1", "server_out", "Gateway", key, 0)
	sync("tetest-s1")
	if r := tool(); r.Name != "Gateway" || r.TotalInteractions != 0 || r.LastInteractedAt != nil || r.Score() != 100 {
		t.Errorf("before the chain: %+v", r)
	}
	hop("tetest-i1-1.1", "tetest-i1", org, "tetest-s1", 1, 0, "")
	hop("tetest-i1-2.1", "tetest-i1", org, "tetest-s1", 1, 0, "") // a second txn's copy of the same request
	hop("tetest-ix-1.1", "tetest-ix", other, "tetest-s1", 9, 0, "")
	sync("tetest-s1")

	// Chain first, then evidence. Two incidents, one without a threat row. The
	// tool has a new name.
	hop("tetest-i2-1.1", "tetest-i2", org, "tetest-s2", 2, 1, "tetest-th")
	hop("tetest-i2-1.2", "tetest-i2", org, "tetest-s3", 3, 1, "")
	hop("tetest-i2-1.3", "tetest-i2", org, "tetest-s4", 4, 0, "") // no evidence: not the tool's
	sync("tetest-s2", "tetest-s3", "tetest-s4")
	evidence("tetest-s2", "server_out", "Gateway v2", key, 2)
	evidence("tetest-s3", "server_out", "Gateway v2", key, 3)

	last := base.Add(3 * time.Minute)
	want := &db.ToolRecord{KeyHash: key, Name: "Gateway v2", TotalInteractions: 3, Incidents: []int64{2001, 0},
		Intents: []string{"tetest-i1", "tetest-i2"}, LastInteractedAt: &last, AgentsList: []string{"tetest-agent"}}
	for range 2 { // again changes nothing
		sync("tetest-s2", "tetest-s3")
		got := tool()
		if got.LastInteractedAt != nil {
			utc := got.LastInteractedAt.UTC()
			got.LastInteractedAt = &utc
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("tool = %+v\nwant   %+v", got, want)
		}
	}

	total, err := d.CountInteractionsByTool(key, org)
	if err != nil {
		t.Fatal(err)
	}
	list, err := d.GetInteractionsByTool(key, org, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	var sigs []string
	for _, i := range list {
		sigs = append(sigs, i.Signature)
	}
	sort.Strings(sigs)
	if w := []string{"tetest-s1", "tetest-s1", "tetest-s2", "tetest-s3"}; total != 4 || !reflect.DeepEqual(sigs, w) {
		t.Errorf("interactions tab: total %d, list %v; want 4, %v", total, sigs, w)
	}
	if n, err := d.CountToolsByOrg(org); err != nil || n != 1 {
		t.Errorf("CountToolsByOrg = %d, %v; want 1", n, err)
	}
	if _, err := d.GetTool(key, other); err == nil {
		t.Error("another org can read the tool")
	}
	if r, err := d.GetTool("Gateway v2", org); err != nil || r.KeyHash != key {
		t.Errorf("by name: %+v, %v", r, err)
	}

	// Rolling back a txn takes its requests out of the totals.
	exec(`INSERT INTO new_intents (intent_id, initiator_did, organization_id, interaction_ids, started_at) VALUES
		('tetest-i2', 'tetest-user', $1, '["tetest-i2-1.1","tetest-i2-1.2","tetest-i2-1.3"]', NOW())`, org)
	if _, _, err := d.RollbackBranch("tetest-i2", []string{"tetest-i2-1.1", "tetest-i2-1.2", "tetest-i2-1.3"}); err != nil {
		t.Fatal(err)
	}
	if r := tool(); r.TotalInteractions != 1 || len(r.Incidents) != 0 || !reflect.DeepEqual(r.Intents, []string{"tetest-i1"}) {
		t.Errorf("after rollback: %+v", r)
	}
}
