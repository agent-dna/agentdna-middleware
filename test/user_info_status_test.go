package test

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"
	"agentdna-ratelimit-auth/router"
	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/
//
// GET /user-info reports user.status "No detail" when the admin server
// doesn't answer within 5 seconds or the call fails, and no longer carries an
// interactions section.
func TestUserInfoStatusNoDetail(t *testing.T) {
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
		org      = "user-info-status-org"
		carol    = "uis-carol@test.local"
		password = "pw-user-info-status"
	)
	cleanup := func() {
		raw.Exec(`DELETE FROM sessions WHERE account_id = $1`, carol)
		raw.Exec(`DELETE FROM new_org_users WHERE organization_id = $1`, org)
	}
	cleanup()
	defer cleanup()

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO new_org_users (email, organization_id, did, name, api_key, password)
		VALUES ($1, $2, 'uis-carol-did', 'Carol', 'uis-key-carol', $3)`, carol, org, string(hash)); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO user_dids (email, dids) VALUES ($1, ARRAY['uis-carol-did'])`, carol); err != nil {
		t.Fatal(err)
	}

	// mode picks how the admin server answers a status lookup.
	var mu sync.Mutex
	mode := "active"
	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		m := mode
		mu.Unlock()
		switch m {
		case "hang": // never answers in time; gives up once the caller does
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		case "broken":
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("upstream exploded"))
		default:
			w.Write([]byte(`{"status": true, "data": true}`))
		}
	}))
	defer adminSrv.Close()

	backend, _ := url.Parse("http://127.0.0.1:1")
	h := handler.New(d, backend, handler.SessionConfig{}, org, adminSrv.URL, "", "", "")
	r := gin.New()
	router.Register(r, h)
	srv := httptest.NewServer(r)
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.Post(srv.URL+"/dashboard/v1/login", "application/json",
		strings.NewReader(`{"email": "`+carol+`", "password": "`+password+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %d", resp.StatusCode)
	}

	get := func() (int, map[string]any, time.Duration) {
		start := time.Now()
		resp, err := client.Get(srv.URL + "/dashboard/v1/user-info?email=" + url.QueryEscape(carol))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Data map[string]any `json:"data"`
		}
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out.Data, time.Since(start)
	}
	setMode := func(m string) { mu.Lock(); mode = m; mu.Unlock() }

	// The admin server answers: status is its boolean, and the reply has no
	// interactions section.
	code, data, _ := get()
	if code != http.StatusOK {
		t.Fatalf("active: %d", code)
	}
	if user, _ := data["user"].(map[string]any); user["status"] != true {
		t.Errorf("active: status = %v, want true", user["status"])
	}
	if _, ok := data["interactions"]; ok {
		t.Error("reply still has an interactions section")
	}

	// The admin server errors: "No detail", at once.
	setMode("broken")
	code, data, took := get()
	if user, _ := data["user"].(map[string]any); code != http.StatusOK || user["status"] != "No detail" {
		t.Errorf("broken: %d status %v, want 200 \"No detail\"", code, user["status"])
	}
	if took > 2*time.Second {
		t.Errorf("broken: took %v, want an immediate answer", took)
	}

	// The admin server doesn't answer: "No detail" after about 5 seconds.
	setMode("hang")
	code, data, took = get()
	if user, _ := data["user"].(map[string]any); code != http.StatusOK || user["status"] != "No detail" {
		t.Errorf("hang: %d status %v, want 200 \"No detail\"", code, user["status"])
	}
	if took < 4500*time.Millisecond || took > 6500*time.Millisecond {
		t.Errorf("hang: took %v, want about 5s", took)
	}
}
