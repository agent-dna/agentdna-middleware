package test

import (
	"context"
	"os"
	"reflect"
	"testing"

	"agentdna-ratelimit-auth/db"
)

func TestParseIntentFilter(t *testing.T) {
	for raw, want := range map[string]db.IntentFilter{
		"": db.IntentFilterAll, "all": db.IntentFilterAll, " ALL ": db.IntentFilterAll,
		"threats": db.IntentFilterThreats, "Threats": db.IntentFilterThreats,
		"safe": db.IntentFilterSafe, "failed": db.IntentFilterFailed,
	} {
		if got, ok := db.ParseIntentFilter(raw); !ok || got != want {
			t.Errorf("ParseIntentFilter(%q) = %q, %v; want %q, true", raw, got, ok, want)
		}
	}
	if _, ok := db.ParseIntentFilter("incidents"); ok {
		t.Error(`ParseIntentFilter("incidents") accepted, want rejected`)
	}
}

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/
func TestIntentListFilter(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	d := db.New(dsn)
	defer d.Close()
	conn := openConn(t, dsn)
	ctx := context.Background()

	const org, user = "iftest-org", "iftest-user"
	cleanup := func() {
		conn.Exec(`DELETE FROM new_intents WHERE organization_id = $1`, org)
		conn.Exec(`DELETE FROM new_interactions WHERE organization_id = $1`, org)
	}
	cleanup()
	defer cleanup()

	// Newest first: i1 (1 incident), i2 (2 incidents), i3 (safe), i4 (no
	// interactions, safe), i5 (safe). The user started i1, i3 and i5.
	for _, stmt := range []string{
		`INSERT INTO new_intents (intent_id, initiator_did, organization_id, started_at) VALUES
			('iftest-i1', 'iftest-user',  $1, NOW() - INTERVAL '1 minute'),
			('iftest-i2', 'iftest-other', $1, NOW() - INTERVAL '2 minutes'),
			('iftest-i3', 'iftest-user',  $1, NOW() - INTERVAL '3 minutes'),
			('iftest-i4', 'iftest-other', $1, NOW() - INTERVAL '4 minutes'),
			('iftest-i5', 'iftest-user',  $1, NOW() - INTERVAL '5 minutes')`,
		`INSERT INTO new_interactions (interaction_id, initiator_did, intent_id, organization_id, threat) VALUES
			('iftest-x1', 'iftest-user',  'iftest-i1', $1, 1),
			('iftest-x2', 'iftest-user',  'iftest-i1', $1, 0),
			('iftest-x3', 'iftest-other', 'iftest-i2', $1, 1),
			('iftest-x4', 'iftest-other', 'iftest-i2', $1, 1),
			('iftest-x5', 'iftest-other', 'iftest-i2', $1, 0),
			('iftest-x6', 'iftest-user',  'iftest-i3', $1, 0),
			('iftest-x7', 'iftest-user',  'iftest-i5', $1, 0)`,
	} {
		if _, err := conn.Exec(stmt, org); err != nil {
			t.Fatal(err)
		}
	}

	ids := func(rs []*db.IntentRecord) []string {
		out := []string{}
		for _, r := range rs {
			out = append(out, r.IntentID)
		}
		return out
	}

	// Admin: the whole org.
	c, err := d.IntentCountsByOrg(ctx, org, db.TimeWindow{})
	if err != nil {
		t.Fatal(err)
	}
	if want := (db.IntentCounts{All: 5, WithIncidents: 2, Incidents: 3}); c != want {
		t.Errorf("org counts = %+v, want %+v", c, want)
	}
	for _, tc := range []struct {
		f             db.IntentFilter
		limit, offset int
		want          []string
		total         int
	}{
		{db.IntentFilterAll, 10, 0, []string{"iftest-i1", "iftest-i2", "iftest-i3", "iftest-i4", "iftest-i5"}, 5},
		{db.IntentFilterThreats, 10, 0, []string{"iftest-i1", "iftest-i2"}, 2},
		{db.IntentFilterSafe, 10, 0, []string{"iftest-i3", "iftest-i4", "iftest-i5"}, 3},
		// Paging happens after filtering: page 2 of safe (2 per page) is i5,
		// not whatever safe intents happen to sit on page 2 of everything.
		{db.IntentFilterSafe, 2, 2, []string{"iftest-i5"}, 3},
		{db.IntentFilterThreats, 1, 1, []string{"iftest-i2"}, 2},
	} {
		rs, err := d.GetIntentsByOrg(ctx, org, tc.f, db.TimeWindow{}, tc.limit, tc.offset)
		if err != nil {
			t.Fatal(err)
		}
		if got := ids(rs); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("org filter=%q limit=%d offset=%d: got %v, want %v", tc.f, tc.limit, tc.offset, got, tc.want)
		}
		if got := c.Total(tc.f); got != tc.total {
			t.Errorf("org Total(%q) = %d, want %d", tc.f, got, tc.total)
		}
		for _, r := range rs {
			if (tc.f == db.IntentFilterThreats && r.ThreatCount == 0) || (tc.f == db.IntentFilterSafe && r.ThreatCount != 0) {
				t.Errorf("org filter=%q listed %s with threatCount %d", tc.f, r.IntentID, r.ThreatCount)
			}
		}
	}

	// Org user: only the intents they took part in (i1, i3, i5).
	c, err = d.IntentCountsByUser(ctx, user, org, db.TimeWindow{})
	if err != nil {
		t.Fatal(err)
	}
	if want := (db.IntentCounts{All: 3, WithIncidents: 1, Incidents: 1}); c != want {
		t.Errorf("user counts = %+v, want %+v", c, want)
	}
	for f, want := range map[db.IntentFilter][]string{
		db.IntentFilterAll:     {"iftest-i1", "iftest-i3", "iftest-i5"},
		db.IntentFilterThreats: {"iftest-i1"},
		db.IntentFilterSafe:    {"iftest-i3", "iftest-i5"},
	} {
		rs, err := d.GetIntentsByUser(ctx, user, org, f, db.TimeWindow{}, 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := ids(rs); !reflect.DeepEqual(got, want) {
			t.Errorf("user filter=%q: got %v, want %v", f, got, want)
		}
		if c.Total(f) != len(want) {
			t.Errorf("user Total(%q) = %d, want %d", f, c.Total(f), len(want))
		}
	}
}
