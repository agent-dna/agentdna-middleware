package test

import (
	"database/sql"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"
	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
)

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/
//
// Warning 5104: a call to a destination with Basic auth or no auth.
// Interactions stored before the rule existed get it when the server starts.
func TestWeakAuthWarningBackfill(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	gin.SetMode(gin.TestMode)
	d := db.New(dsn)
	defer d.Close()
	raw, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	const org = "weak-auth-org"
	cleanup := func() {
		raw.Exec(`DELETE FROM new_interactions WHERE organization_id = $1`, org)
		raw.Exec(`DELETE FROM auth_evidence WHERE organization_id = $1`, org)
		raw.Exec(`DELETE FROM resource_bases WHERE host = 'wa-trusted.example'`)
	}
	cleanup()
	defer cleanup()

	// A Trusted host, so 5101 stays out of the way.
	for _, stmt := range []string{
		`INSERT INTO resource_bases (base_url, trust_status) VALUES ('wa-trusted.example', 'Trusted')`,
		`INSERT INTO new_interactions (interaction_id, intent_id, organization_id, signature, initiator_did, warning_codes) VALUES
			('wa-basic',      'wa-intent', $1, 'wa-sig-basic',      'wa-agent', '{}'),
			('wa-none',       'wa-intent', $1, 'wa-sig-none',       'wa-agent', '{}'),
			('wa-key',        'wa-intent', $1, 'wa-sig-key',        'wa-agent', '{}'),
			('wa-unreported', 'wa-intent', $1, 'wa-sig-unreported', 'wa-agent', '{}'),
			('wa-plumbing',   'wa-intent', $1, 'wa-sig-plumbing',   'wa-agent', '{}'),
			('wa-no-dest',    'wa-intent', $1, 'wa-sig-no-dest',    'wa-agent', '{}'),
			('wa-done',       'wa-intent', $1, 'wa-sig-done',       'wa-agent', '{5104}')`,
		`INSERT INTO auth_evidence (request_id, source, destination, auth_method, organization_id) VALUES
			('wa-sig-basic',      'server_out', 'GET https://wa-trusted.example/a', 'basic',   $1),
			('wa-sig-none',       'server_out', 'GET https://wa-trusted.example/a', 'NONE',    $1),
			('wa-sig-key',        'server_out', 'GET https://wa-trusted.example/a', 'api_key', $1),
			('wa-sig-unreported', 'server_out', 'GET https://wa-trusted.example/a', '',        $1),
			-- Not called services: the local hop and the tool's own server.
			('wa-sig-plumbing',   'client_out', '127.0.0.1',                        'none',    $1),
			('wa-sig-plumbing',   'server_in',  'bafywatoolserverdid',              'none',    $1),
			('wa-sig-no-dest',    'server_out', '',                                 'none',    $1),
			('wa-sig-done',       'server_out', 'GET https://wa-trusted.example/a', 'basic',   $1)`,
	} {
		args := []any{org}
		if !strings.Contains(stmt, "$1") {
			args = nil
		}
		if _, err := raw.Exec(stmt, args...); err != nil {
			t.Fatal(err)
		}
	}

	ours := func() []string {
		t.Helper()
		sigs, err := d.SignaturesMissingAuthWarning([]string{"basic", "none"}, 5104)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, s := range sigs {
			if strings.HasPrefix(s, "wa-sig-") {
				out = append(out, s)
			}
		}
		sort.Strings(out)
		return out
	}
	if got, want := ours(), []string{"wa-sig-basic", "wa-sig-none"}; !reflect.DeepEqual(got, want) {
		t.Errorf("before startup, missing 5104 = %v, want %v", got, want)
	}

	// Starting the server backfills them, in the background.
	backend, _ := url.Parse("http://127.0.0.1:1")
	handler.New(d, backend, handler.SessionConfig{}, org, "", "", "", "")
	for deadline := time.Now().Add(10 * time.Second); len(ours()) > 0 && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}

	for id, want := range map[string][]int64{
		"wa-basic": {5104}, "wa-none": {5104}, "wa-done": {5104},
		"wa-key": {}, "wa-unreported": {}, "wa-plumbing": {}, "wa-no-dest": {},
	} {
		var got []int64
		if err := raw.QueryRow(`SELECT warning_codes FROM new_interactions WHERE interaction_id = $1`, id).Scan(pq.Array(&got)); err != nil {
			t.Fatal(err)
		}
		if got == nil {
			got = []int64{}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s warning_codes = %v, want %v", id, got, want)
		}
	}
	if got := ours(); len(got) != 0 {
		t.Errorf("after startup, still missing 5104: %v", got)
	}
}
