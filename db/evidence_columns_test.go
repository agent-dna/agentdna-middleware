package db

import (
	"os"
	"reflect"
	"testing"
)

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./db/
func TestAuthEvidenceNewColumns(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	d := New(dsn)
	defer d.Close()

	const org = "evcols-test-org"
	cleanup := func() {
		d.conn.Exec(`DELETE FROM auth_evidence WHERE organization_id = $1`, org)
		d.conn.Exec(`DELETE FROM new_interactions WHERE organization_id = $1`, org)
	}
	cleanup()
	defer cleanup()

	if _, err := d.conn.Exec(`INSERT INTO new_interactions (interaction_id, intent_id, organization_id, signature) VALUES
		('evcols-i1', 'evcols-intent', $1, 'evcols-sig1'),
		('evcols-i2', 'evcols-intent', $1, 'evcols-sig2')`, org); err != nil {
		t.Fatal(err)
	}

	checks := []AuthCheck{
		{CheckType: "grade", Status: "passed"},
		{CheckType: "cbac", Status: "failed"},
		{CheckType: "safelist", Status: "skipped", Message: "not safelisted: did:example:agent"},
	}
	full := &AuthEvidenceRecord{
		RequestID: "evcols-sig1", Source: "server_in", Destination: "did:adna:validation-service",
		AuthMethod: "bearer_jwt", AuthStatus: "unknown",
		IntentID: "evcols-intent", Checks: checks, ResName: "Support Gateway", ResKeyHash: "abc123",
	}
	// A record from an observer that sends none of the new fields.
	bare := &AuthEvidenceRecord{RequestID: "evcols-sig2", Source: "server_in", AuthMethod: "none"}
	for _, r := range []*AuthEvidenceRecord{full, bare} {
		if ok, err := d.StoreAuthEvidence(r, org); err != nil || !ok {
			t.Fatalf("store %s: inserted=%v err=%v", r.RequestID, ok, err)
		}
	}

	got, err := d.GetAuthEvidenceByIntent("evcols-intent")
	if err != nil {
		t.Fatal(err)
	}
	if len(got["evcols-sig1"]) != 1 || len(got["evcols-sig2"]) != 1 {
		t.Fatalf("want one record per request, got %d and %d", len(got["evcols-sig1"]), len(got["evcols-sig2"]))
	}
	g := got["evcols-sig1"][0]
	if g.IntentID != "evcols-intent" || g.ResName != "Support Gateway" || g.ResKeyHash != "abc123" {
		t.Errorf("full record: intent_id=%q res_name=%q res_key_hash=%q", g.IntentID, g.ResName, g.ResKeyHash)
	}
	if !reflect.DeepEqual(g.Checks, checks) {
		t.Errorf("checks = %+v, want %+v", g.Checks, checks)
	}
	b := got["evcols-sig2"][0]
	if b.IntentID != "" || b.ResName != "" || b.ResKeyHash != "" || len(b.Checks) != 0 {
		t.Errorf("bare record: intent_id=%q res_name=%q res_key_hash=%q checks=%+v", b.IntentID, b.ResName, b.ResKeyHash, b.Checks)
	}

	// Rows stored before the columns existed read as empty, not NULL.
	var nulls int
	d.conn.QueryRow(`SELECT COUNT(*) FROM auth_evidence
		WHERE intent_id IS NULL OR checks IS NULL OR res_name IS NULL OR res_key_hash IS NULL`).Scan(&nulls)
	if nulls != 0 {
		t.Errorf("%d auth_evidence rows have NULL in a new column", nulls)
	}
}

// The fields added with SDK PR #93 are stored and read back; a record without
// them reads as unknown. A second call to the same place is still ignored.
func TestAuthEvidenceTokenColumns(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	d := New(dsn)
	defer d.Close()
	const org = "evtok-test-org"
	cleanup := func() {
		d.conn.Exec(`DELETE FROM auth_evidence WHERE organization_id = $1`, org)
		d.conn.Exec(`DELETE FROM new_interactions WHERE organization_id = $1`, org)
	}
	cleanup()
	defer cleanup()
	if _, err := d.conn.Exec(`INSERT INTO new_interactions (interaction_id, intent_id, organization_id, signature)
		VALUES ('evtok-i1', 'evtok-intent', $1, 'evtok-sig')`, org); err != nil {
		t.Fatal(err)
	}

	at, later, exp, code := 100.0, 200.0, int64(1797843776), 401
	full := AuthEvidenceRecord{RequestID: "evtok-sig", Source: "client_out", Destination: "x", ObservedAt: &at,
		StatusCode: &code, SealedCredentialID: "sealed", Audience: []string{"a, b", "c"}, ExpiresAt: &exp, Scopes: []string{}, Roles: []string{"r"}}
	repeat := full
	repeat.ObservedAt = &later
	bare := AuthEvidenceRecord{RequestID: "evtok-sig", Source: "server_in"}
	for i, c := range []struct {
		r    AuthEvidenceRecord
		want bool
	}{{full, true}, {repeat, true}, {full, false}, {bare, true}, {bare, false}} {
		if ok, err := d.StoreAuthEvidence(&c.r, org); err != nil || ok != c.want {
			t.Fatalf("store %d: inserted=%v err=%v, want %v", i, ok, err, c.want)
		}
	}
	got, err := d.GetAuthEvidenceByIntent("evtok-intent")
	if err != nil {
		t.Fatal(err)
	}
	if len(got["evtok-sig"]) != 3 {
		t.Fatalf("got %d rows, want 3", len(got["evtok-sig"]))
	}
	if first, second := *got["evtok-sig"][0].ObservedAt, *got["evtok-sig"][1].ObservedAt; first != at || second != later {
		t.Errorf("want oldest first, got %v then %v", first, second)
	}
	for _, r := range got["evtok-sig"] {
		if r.Source == "server_in" {
			if r.StatusCode != nil || r.SealedCredentialID != "" || r.Audience != nil || r.ExpiresAt != nil || r.Scopes != nil || r.Roles != nil {
				t.Errorf("bare row should read as unknown: %+v", r)
			}
			continue
		}
		if *r.StatusCode != code || r.SealedCredentialID != "sealed" || *r.ExpiresAt != exp ||
			!reflect.DeepEqual(r.Audience, full.Audience) || r.Scopes == nil || len(r.Scopes) != 0 || !reflect.DeepEqual(r.Roles, full.Roles) {
			t.Errorf("new fields did not round-trip: %+v", r)
		}
	}
}

// A database made before every call was kept has the old key and rows under it.
// Starting on it changes the key and keeps the rows.
//
// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./db/
func TestKeepEveryCallUpgradesAnOldTable(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	const org = "evkey-test-org"
	d := New(dsn)
	for _, stmt := range []string{
		`DROP INDEX auth_evidence_call_idx`,
		`ALTER TABLE auth_evidence ADD CONSTRAINT auth_evidence_pkey PRIMARY KEY (request_id, source, destination)`,
		`INSERT INTO auth_evidence (request_id, source, destination, organization_id, observed_at) VALUES
			('evkey-timed', 'server_out', 'api.test', 'evkey-test-org', to_timestamp(100)),
			('evkey-untimed', 'server_out', 'api.test', 'evkey-test-org', NULL)`,
	} {
		if _, err := d.conn.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	d.Close()

	New(dsn).Close()
	d = New(dsn) // a second start changes nothing
	defer d.Close()
	defer d.conn.Exec(`DELETE FROM auth_evidence WHERE organization_id = $1`, org)

	later := 200.0
	again := &AuthEvidenceRecord{RequestID: "evkey-timed", Source: "server_out", Destination: "api.test", ObservedAt: &later}
	if stored, err := d.StoreAuthEvidence(again, org); err != nil || !stored {
		t.Fatalf("second call: stored=%v err=%v", stored, err)
	}
	var count int
	if err := d.conn.QueryRow(`SELECT COUNT(*) FROM auth_evidence WHERE organization_id = $1`, org).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Errorf("want the 2 old rows and the new call, got %d rows", count)
	}
}
