package test

import (
	"os"
	"sort"
	"testing"

	"agentdna-ratelimit-auth/db"
)

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/
//
// /tool-info's header (totalInteractions) and its interactions tab (total,
// list) must count the same rows: both directions of the tool's traffic.
func TestToolInteractionsMatchHeaderTotal(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	d := db.New(dsn)
	defer d.Close()
	conn := openConn(t, dsn)

	const org, tool = "tiatest-org", "tiatest-tool"
	cleanup := func() {
		conn.Exec(`DELETE FROM new_interactions WHERE organization_id IN ($1, 'tiatest-other-org')`, org)
		conn.Exec(`DELETE FROM new_tools WHERE did = $1`, tool)
	}
	cleanup()
	defer cleanup()

	// tx-call: agent calls the tool. tx-resp: the tool responds (tool is the
	// initiator). tx-other: unrelated hop. tx-foreign: another org's call.
	for _, stmt := range []string{
		`INSERT INTO new_tools (did, name, organization_id) VALUES ('tiatest-tool', 'tiatest', $1)`,
		`INSERT INTO new_interactions (interaction_id, initiator_did, interacted_to_did, intent_id, organization_id, threat, time) VALUES
			('tx-call',  'tiatest-agent', 'tiatest-tool',  'tiatest-i1', $1, 0, NOW() - INTERVAL '2 minutes'),
			('tx-resp',  'tiatest-tool',  'tiatest-agent', 'tiatest-i1', $1, 0, NOW() - INTERVAL '1 minute'),
			('tx-other', 'tiatest-agent', 'tiatest-peer',  'tiatest-i1', $1, 0, NOW()),
			('tx-foreign', 'tiatest-agent', 'tiatest-tool', 'tiatest-i2', 'tiatest-other-org', 0, NOW())`,
	} {
		if _, err := conn.Exec(stmt, org); err != nil {
			t.Fatal(err)
		}
	}

	rec, err := d.GetToolByNameOrDID(tool, org)
	if err != nil {
		t.Fatal(err)
	}
	total, err := d.CountInteractionsByTool(tool, org)
	if err != nil {
		t.Fatal(err)
	}
	list, err := d.GetInteractionsByTool(tool, org, 10, 0)
	if err != nil {
		t.Fatal(err)
	}

	if rec.TotalInteractions != 2 || total != 2 || len(list) != 2 {
		t.Fatalf("header=%d tab total=%d list=%d; want 2, 2, 2", rec.TotalInteractions, total, len(list))
	}
	ids := []string{list[0].InteractionID, list[1].InteractionID}
	sort.Strings(ids)
	if ids[0] != "tx-call" || ids[1] != "tx-resp" {
		t.Errorf("list = %v, want [tx-call tx-resp]", ids)
	}
}
