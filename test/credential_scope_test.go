package test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"

	"github.com/gin-gonic/gin"
)

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/
//
// /credentials-list and /credential-info: an admin sees every credential; a
// user only those used in intents they may see (user_intent_ids), and only
// those uses. User a started intent a, user b intent b. cs-cred-shared was
// used in both, so a sees it but only a's side of it.
func TestCredentialScope(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	gin.SetMode(gin.TestMode)
	d := db.New(dsn)
	defer d.Close()
	conn := openConn(t, dsn)

	const org = "cred-scope-org"
	cleanup := func() {
		conn.Exec(`DELETE FROM new_intents WHERE organization_id = $1`, org)
		conn.Exec(`DELETE FROM new_interactions WHERE organization_id = $1`, org)
		conn.Exec(`DELETE FROM auth_evidence WHERE organization_id = $1`, org)
		conn.Exec(`DELETE FROM resource_accesses WHERE credential_id LIKE 'cs-cred-%'`)
	}
	cleanup()
	defer cleanup()

	for _, stmt := range []string{
		`INSERT INTO new_intents (intent_id, initiator_did, organization_id) VALUES
			('cs-intent-a', 'cs-user-a', $1),
			('cs-intent-b', 'cs-user-b', $1)`,
		`INSERT INTO new_interactions (interaction_id, intent_id, organization_id, signature, initiator_did, interacted_to_did) VALUES
			('cs-ix-a', 'cs-intent-a', $1, 'cs-sig-a', 'cs-user-a', 'cs-tool'),
			('cs-ix-b', 'cs-intent-b', $1, 'cs-sig-b', 'cs-user-b', 'cs-tool')`,
		`INSERT INTO auth_evidence (request_id, source, destination, credential_id, auth_method, organization_id) VALUES
			('cs-sig-a',      'server_out', 'GET https://cs-a.example/x',      'cs-cred-a',      'api_key', $1),
			('cs-sig-a',      'server_out', 'GET https://cs-shared.example/x', 'cs-cred-shared', 'api_key', $1),
			('cs-sig-b',      'server_out', 'GET https://cs-other.example/y',  'cs-cred-shared', 'api_key', $1),
			('cs-sig-b',      'server_out', 'GET https://cs-b.example/y',      'cs-cred-b',      'api_key', $1),
			-- Evidence whose interaction never landed: admins only.
			('cs-sig-orphan', 'server_out', 'GET https://cs-a.example/z',      'cs-cred-orphan', 'api_key', $1)`,
	} {
		if _, err := conn.Exec(stmt, org); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range [][4]string{
		{"cs-sig-a", "GET https://cs-a.example/x", "cs-cred-a", "api_key"},
		{"cs-sig-a", "GET https://cs-shared.example/x", "cs-cred-shared", "api_key"},
		{"cs-sig-b", "GET https://cs-other.example/y", "cs-cred-shared", "api_key"},
		{"cs-sig-b", "GET https://cs-b.example/y", "cs-cred-b", "api_key"},
	} {
		if _, err := d.RecordResourceAccess(r[0], r[1], r[2], r[3]); err != nil {
			t.Fatal(err)
		}
	}

	admin := db.Scope{AllOrg: true}
	userA := db.Scope{UserDID: "cs-user-a"}
	nobody := db.Scope{UserDID: "none"}

	// ours lists the test's own credential ids in a scope; the test database
	// may hold other rows an admin also sees.
	ours := func(scope db.Scope) []string {
		t.Helper()
		list, err := d.ListCredentials("", scope, 1000, 0)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, c := range list {
			if strings.HasPrefix(c.CredentialID, "cs-cred-") {
				out = append(out, c.CredentialID)
			}
		}
		sort.Strings(out)
		return out
	}

	t.Run("list", func(t *testing.T) {
		if got, want := ours(admin), []string{"cs-cred-a", "cs-cred-b", "cs-cred-orphan", "cs-cred-shared"}; !reflect.DeepEqual(got, want) {
			t.Errorf("admin list = %v, want %v", got, want)
		}
		if got, want := ours(userA), []string{"cs-cred-a", "cs-cred-shared"}; !reflect.DeepEqual(got, want) {
			t.Errorf("user a list = %v, want %v", got, want)
		}
		if got := ours(nobody); len(got) != 0 {
			t.Errorf("placeholder DID list = %v, want none", got)
		}
		if n, err := d.CountCredentials("", userA); err != nil || n != 2 {
			t.Errorf("user a count = %d, %v; want 2", n, err)
		}
		if n, err := d.CountCredentials("", nobody); err != nil || n != 0 {
			t.Errorf("placeholder DID count = %d, %v; want 0", n, err)
		}
	})

	t.Run("detail", func(t *testing.T) {
		if c, err := d.GetCredential("cs-cred-b", userA); err != nil || c != nil {
			t.Errorf("user a GetCredential(cs-cred-b) = %+v, %v; want nil", c, err)
		}
		all, err := d.GetCredential("cs-cred-shared", admin)
		if err != nil || all == nil || all.IntentCount != 2 || all.UserCount != 2 {
			t.Fatalf("admin GetCredential(cs-cred-shared) = %+v, %v; want 2 intents, 2 users", all, err)
		}
		mine, err := d.GetCredential("cs-cred-shared", userA)
		if err != nil || mine == nil || mine.IntentCount != 1 || mine.UserCount != 1 || mine.RequestCount != 1 {
			t.Fatalf("user a GetCredential(cs-cred-shared) = %+v, %v; want 1 intent, 1 user, 1 request", mine, err)
		}

		intents, err := d.GetCredentialIntents("cs-cred-shared", userA, 10, 0)
		if err != nil || len(intents) != 1 || intents[0].IntentID != "cs-intent-a" {
			t.Errorf("user a intents = %+v, %v; want only cs-intent-a", intents, err)
		}
		actors, err := d.GetCredentialActors("cs-cred-shared", userA)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range actors {
			if a.DID == "cs-user-b" {
				t.Errorf("user a sees user b among the credential's actors: %+v", actors)
			}
		}
		urlsOf := func(dests []*db.CredentialDestination) string {
			var s []string
			for _, d := range dests {
				s = append(s, d.URLs...)
			}
			return strings.Join(s, " ")
		}
		dests, err := d.GetCredentialDestinations("cs-cred-shared", userA)
		if err != nil {
			t.Fatal(err)
		}
		if u := urlsOf(dests); !strings.Contains(u, "cs-shared.example") || strings.Contains(u, "cs-other.example") {
			t.Errorf("user a destinations = %q, want cs-shared only", u)
		}
		if u, _ := d.GetCredentialDestinations("cs-cred-shared", admin); !strings.Contains(urlsOf(u), "cs-other.example") {
			t.Errorf("admin destinations = %q, want cs-other too", urlsOf(u))
		}
		resources, err := d.GetCredentialResources("cs-cred-shared", userA)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range resources {
			if strings.Contains(strings.Join(r.URLs, " "), "cs-other.example") {
				t.Errorf("user a sees user b's resource: %+v", r)
			}
		}
		if all, _ := d.GetCredentialResources("cs-cred-shared", admin); len(all) != 2 {
			t.Errorf("admin resources = %d, want 2", len(all))
		}
	})

	// The handlers: who gets 200, 403 and 404.
	backend, _ := url.Parse("http://127.0.0.1:1")
	h := handler.New(d, backend, handler.SessionConfig{}, org, "", "", "", "")
	call := func(fn gin.HandlerFunc, target string, isAdmin bool) (int, map[string]any) {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, target, nil)
		c.Set(handler.CtxIsAdmin, isAdmin)
		c.Set(handler.CtxOrgID, org)
		if !isAdmin {
			c.Set(handler.CtxDID, "cs-user-a")
		}
		fn(c)
		var body struct {
			Data map[string]any `json:"data"`
		}
		json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body.Data
	}

	t.Run("credential-info", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			id      string
			isAdmin bool
			want    int
		}{
			{"user, own credential", "cs-cred-shared", false, http.StatusOK},
			{"user, someone else's", "cs-cred-b", false, http.StatusForbidden},
			{"user, evidence only", "cs-cred-orphan", false, http.StatusForbidden},
			{"user, never observed", "cs-cred-missing", false, http.StatusNotFound},
			{"admin, someone else's", "cs-cred-b", true, http.StatusOK},
			{"admin, never observed", "cs-cred-missing", true, http.StatusNotFound},
		} {
			if code, _ := call(h.CredentialInfo, "/?credentialID="+tc.id, tc.isAdmin); code != tc.want {
				t.Errorf("%s: HTTP %d, want %d", tc.name, code, tc.want)
			}
		}
		_, data := call(h.CredentialInfo, "/?credentialID=cs-cred-shared", false)
		if intents, _ := data["intents"].(map[string]any); intents == nil || intents["total"] != float64(1) {
			t.Errorf("user a credential-info intents = %v, want total 1", data["intents"])
		}
	})

	t.Run("credentials-list", func(t *testing.T) {
		code, data := call(h.CredentialsList, "/?pageSize=100", false)
		if code != http.StatusOK {
			t.Fatalf("user list: HTTP %d", code)
		}
		var got []string
		list, _ := data["credentialsList"].([]any)
		for _, item := range list {
			got = append(got, item.(map[string]any)["credentialID"].(string))
		}
		sort.Strings(got)
		if want := []string{"cs-cred-a", "cs-cred-shared"}; !reflect.DeepEqual(got, want) {
			t.Errorf("user list = %v, want %v", got, want)
		}
	})
}
