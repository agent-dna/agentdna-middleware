package test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"reflect"
	"testing"

	"agentdna-ratelimit-auth/db"
)

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/
func TestUserDetailByEmail(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	d := db.New(dsn)
	defer d.Close()
	conn := openConn(t, dsn)
	ctx := context.Background()

	const org = "user-detail-org"
	cleanup := func() {
		conn.Exec(`DELETE FROM new_org_users WHERE organization_id LIKE $1 || '%'`, org)
		conn.Exec(`DELETE FROM new_intents WHERE organization_id = $1`, org)
		conn.Exec(`DELETE FROM new_interactions WHERE organization_id = $1`, org)
	}
	cleanup()
	defer cleanup()

	for _, stmt := range []string{
		`INSERT INTO new_org_users (email, organization_id, did, name, api_key) VALUES
			('alice@ud.test', $1, 'ud-alice-new', 'Alice', 'ud-key-alice'),
			('bob@ud.test',   $1, 'none',         'Bob',   'ud-key-bob'),
			('carol@ud.test', $1 || '-other', 'ud-carol', 'Carol', 'ud-key-carol')`,
		`INSERT INTO user_dids (email, dids)
			SELECT email, dids FROM (VALUES
				('alice@ud.test', ARRAY['ud-alice-old', 'ud-alice-new']),
				('carol@ud.test', ARRAY['ud-carol'])
			) v(email, dids) WHERE $1 <> ''`,
		`INSERT INTO new_intents (intent_id, initiator_did, organization_id) VALUES
			('ud-intent-old', 'ud-alice-old', $1)`,
		`INSERT INTO new_interactions (interaction_id, initiator_did, intent_id, organization_id, threat) VALUES
			('ud-ix-old', 'ud-alice-old', 'ud-intent-old', $1, 1)`,
	} {
		if _, err := conn.Exec(stmt, org); err != nil {
			t.Fatal(err)
		}
	}

	// Looked up by email, activity from the older DID counts.
	r, err := d.GetUserDetail(ctx, "alice@ud.test", org)
	if err != nil {
		t.Fatal(err)
	}
	if r.UserDID != "ud-alice-new" {
		t.Errorf("UserDID = %q, want the newest DID ud-alice-new", r.UserDID)
	}
	if want := []string{"ud-alice-old", "ud-alice-new"}; !reflect.DeepEqual(r.DIDs, want) {
		t.Errorf("DIDs = %v, want %v", r.DIDs, want)
	}
	if r.UserName != "alice@ud.test" || r.DisplayName != "Alice" {
		t.Errorf("UserName/DisplayName = %q/%q", r.UserName, r.DisplayName)
	}
	if r.TotalInteractions != 1 || r.TotalThreats != 1 || r.TotalIntents != 1 || !r.IsActive {
		t.Errorf("totals = %d/%d/%d active=%v, want 1/1/1 true",
			r.TotalInteractions, r.TotalThreats, r.TotalIntents, r.IsActive)
	}

	// A user with no DID yet is found, with no DID and no activity.
	r, err = d.GetUserDetail(ctx, "bob@ud.test", org)
	if err != nil {
		t.Fatalf("user without a DID: %v", err)
	}
	if r.UserDID != "" || len(r.DIDs) != 0 {
		t.Errorf("UserDID/DIDs = %q/%v, want empty", r.UserDID, r.DIDs)
	}
	if r.TotalInteractions != 0 || r.TotalIntents != 0 || r.TotalAgentsOwned != 0 || r.IsActive {
		t.Errorf("user without a DID has activity: %+v", r)
	}

	// Other orgs, other casing and unknown emails are not found.
	for _, email := range []string{"carol@ud.test", "Alice@ud.test", "nobody@ud.test"} {
		if _, err := d.GetUserDetail(ctx, email, org); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("GetUserDetail(%q) err = %v, want sql.ErrNoRows", email, err)
		}
	}

	// Any one DID resolves to the user's email.
	for _, did := range []string{"ud-alice-old", "ud-alice-new"} {
		if email, err := d.GetUserEmailByDID(ctx, did); err != nil || email != "alice@ud.test" {
			t.Errorf("GetUserEmailByDID(%q) = %q, %v", did, email, err)
		}
	}
	for _, did := range []string{"ud-unknown", "none"} {
		if _, err := d.GetUserEmailByDID(ctx, did); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("GetUserEmailByDID(%q) err = %v, want sql.ErrNoRows", did, err)
		}
	}

	// The users list carries the email to open each user with.
	users, err := d.GetUsersByOrg(org, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, u := range users {
		got[u.Email] = u.UserDID
	}
	if want := map[string]string{"alice@ud.test": "ud-alice-new", "bob@ud.test": "none"}; !reflect.DeepEqual(got, want) {
		t.Errorf("users list email -> userID = %v, want %v", got, want)
	}
}
