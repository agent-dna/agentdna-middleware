package db

import (
	"os"
	"testing"
)

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./db/
//
// Starting on a database with the did-based new_tools replaces it, and fills
// the new table from the evidence already stored. A second start keeps it.
func TestOldToolsTableIsReplaced(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	d := New(dsn)
	defer d.Close()
	cleanup := func() {
		d.conn.Exec(`DELETE FROM auth_evidence WHERE request_id = 'oldtools-sig'`)
		d.conn.Exec(`DELETE FROM new_tools WHERE key_hash LIKE 'oldtools-%'`)
	}
	cleanup()
	defer cleanup()
	if _, err := d.StoreAuthEvidence(&AuthEvidenceRecord{RequestID: "oldtools-sig", Source: "server_out",
		Destination: "https://old.test", ResName: "Gateway", ResKeyHash: "oldtools-key"}, "oldtools-org"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DROP TABLE new_tools`,
		`CREATE TABLE new_tools (did TEXT PRIMARY KEY, name TEXT, organization_id TEXT, agents_list TEXT)`,
		`INSERT INTO new_tools VALUES ('oldtools-did', 'Old', 'oldtools-org', '[]')`,
	} {
		if _, err := d.conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}

	New(dsn).Close()
	if n, err := d.CountToolsByOrg("oldtools-org"); err != nil || n != 1 {
		t.Fatalf("tools after the first start = %d, %v; want only the one in the evidence", n, err)
	}
	if r, err := d.GetTool("oldtools-key", "oldtools-org"); err != nil || r.Name != "Gateway" {
		t.Fatalf("tool = %+v, %v", r, err)
	}

	if _, err := d.conn.Exec(`UPDATE new_tools SET name = 'kept' WHERE key_hash = 'oldtools-key'`); err != nil {
		t.Fatal(err)
	}
	New(dsn).Close()
	if r, err := d.GetTool("oldtools-key", "oldtools-org"); err != nil || r.Name != "kept" {
		t.Fatalf("after the second start: %+v, %v", r, err)
	}
}
