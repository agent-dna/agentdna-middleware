package test

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"
	"agentdna-ratelimit-auth/router"
	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/
//
// GET /user-info addresses a user by email, or by any one of their DIDs as a
// fallback. Admins may open anyone in the org; a user only themselves.
func TestUserInfoByEmail(t *testing.T) {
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

	const (
		org      = "user-info-org"
		admin    = "ui-admin@test.local"
		alice    = "ui-alice@test.local"
		bob      = "ui-bob@test.local" // no DID yet
		password = "pw-user-info"
	)
	cleanup := func() {
		raw.Exec(`DELETE FROM sessions WHERE account_id IN ($1, $2, $3)`, admin, alice, bob)
		raw.Exec(`DELETE FROM new_admins WHERE organization_id = $1`, org)
		raw.Exec(`DELETE FROM new_org_users WHERE organization_id = $1`, org)
	}
	cleanup()
	defer cleanup()

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO new_org_users (email, organization_id, did, name, api_key, password) VALUES
			($1, $4, 'ui-admin-did', 'Admin', 'ui-key-admin', $5),
			($2, $4, 'ui-alice-new', 'Alice', 'ui-key-alice', $5),
			($3, $4, 'none',         'Bob',   'ui-key-bob',   $5)`,
			[]any{admin, alice, bob, org, string(hash)}},
		{`INSERT INTO user_dids (email, dids) VALUES
			($1, ARRAY['ui-admin-did']), ($2, ARRAY['ui-alice-old', 'ui-alice-new'])`,
			[]any{admin, alice}},
		// An org user whose email is also in new_admins is an admin.
		{`INSERT INTO new_admins (did, organization_id, api_key, email) VALUES ('ui-admin-row', $1, 'ui-admin-row-key', $2)`,
			[]any{org, admin}},
	} {
		if _, err := raw.Exec(stmt.q, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}

	// The admin server answers every status lookup "active" and records which
	// DIDs it was asked about.
	var mu sync.Mutex
	var asked []string
	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path)
		mu.Unlock()
		w.Write([]byte(`{"status": true, "data": true}`))
	}))
	defer adminSrv.Close()

	backend, _ := url.Parse("http://127.0.0.1:1")
	h := handler.New(d, backend, handler.SessionConfig{}, org, adminSrv.URL, "", "", "")
	r := gin.New()
	router.Register(r, h)
	srv := httptest.NewServer(r)
	defer srv.Close()

	login := func(email string) *http.Client {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar}
		resp, err := c.Post(srv.URL+"/dashboard/v1/login", "application/json",
			strings.NewReader(`{"email": "`+email+`", "password": "`+password+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login %s: %d", email, resp.StatusCode)
		}
		return c
	}
	type reply struct {
		Message string `json:"message"`
		Data    struct {
			User      map[string]any `json:"user"`
			UsersList []struct {
				UserID string `json:"userID"`
				Email  string `json:"email"`
			} `json:"usersList"`
		} `json:"data"`
	}
	get := func(c *http.Client, path string) (int, reply) {
		resp, err := c.Get(srv.URL + "/dashboard/v1" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out reply
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	asAdmin, asAlice := login(admin), login(alice)

	// An admin opens a user by email.
	code, out := get(asAdmin, "/user-info?email="+url.QueryEscape(alice))
	if code != http.StatusOK {
		t.Fatalf("admin, alice by email: %d %s", code, out.Message)
	}
	u := out.Data.User
	if u["email"] != alice || u["userID"] != "ui-alice-new" || u["status"] != true {
		t.Errorf("alice = email %v userID %v status %v", u["email"], u["userID"], u["status"])
	}
	if dids, want := u["dids"], []any{"ui-alice-old", "ui-alice-new"}; !reflect.DeepEqual(dids, want) {
		t.Errorf("alice dids = %v, want %v", dids, want)
	}

	// Any one DID still works and finds the same user.
	if code, out := get(asAdmin, "/user-info?userID=ui-alice-old"); code != http.StatusOK || out.Data.User["email"] != alice {
		t.Errorf("admin, alice by older DID: %d email %v %s", code, out.Data.User["email"], out.Message)
	}

	// A user with no DID yet opens, with no DIDs and not active, and the
	// admin server is not asked about them.
	mu.Lock()
	asked = nil
	mu.Unlock()
	code, out = get(asAdmin, "/user-info?email="+url.QueryEscape(bob))
	if code != http.StatusOK {
		t.Fatalf("admin, bob by email: %d %s", code, out.Message)
	}
	u = out.Data.User
	if u["userID"] != "" || !reflect.DeepEqual(u["dids"], []any{}) || u["status"] != false {
		t.Errorf("bob = userID %q dids %v status %v, want \"\" [] false", u["userID"], u["dids"], u["status"])
	}
	mu.Lock()
	if len(asked) != 0 {
		t.Errorf("admin server asked %v for a user with no DID", asked)
	}
	mu.Unlock()

	// A user may open their own profile only.
	for _, tc := range []struct {
		client *http.Client
		path   string
		want   int
	}{
		{asAlice, "/user-info?email=" + url.QueryEscape(alice), http.StatusOK},
		{asAlice, "/user-info?userID=ui-alice-old", http.StatusOK},
		{asAlice, "/user-info?email=" + url.QueryEscape(bob), http.StatusForbidden},
		{asAlice, "/user-info?userID=ui-admin-did", http.StatusForbidden},
		{asAdmin, "/user-info?email=nobody%40test.local", http.StatusNotFound},
		{asAdmin, "/user-info?userID=ui-unknown", http.StatusNotFound},
		{asAdmin, "/user-info", http.StatusBadRequest},
	} {
		if code, out := get(tc.client, tc.path); code != tc.want {
			t.Errorf("GET %s = %d %q, want %d", tc.path, code, out.Message, tc.want)
		}
	}

	// The users list carries each user's email.
	code, out = get(asAdmin, "/users-list")
	if code != http.StatusOK {
		t.Fatalf("users-list: %d %s", code, out.Message)
	}
	got := map[string]string{}
	for _, u := range out.Data.UsersList {
		got[u.Email] = u.UserID
	}
	want := map[string]string{admin: "ui-admin-did", alice: "ui-alice-new", bob: "none"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("users-list email -> userID = %v, want %v", got, want)
	}
}
