package test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"
	"agentdna-ratelimit-auth/router"

	"github.com/gin-gonic/gin"
)

// The gateway sends evidence with its admin service key, everyone else with
// their API key. Needs a disposable Postgres in TEST_DATABASE_URL.
func TestAuthEvidenceKeys(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	gin.SetMode(gin.TestMode)
	d := db.New(dsn)
	defer d.Close()
	conn := openConn(t, dsn)
	const email, apiKey, gatewayKey = "aek@test.local", "aek-api-key", "aek-gateway-key"
	cleanup := func() {
		conn.Exec(`DELETE FROM auth_evidence WHERE request_id LIKE 'aek-%'`)
		conn.Exec(`DELETE FROM new_org_users WHERE email = $1`, email)
	}
	cleanup()
	defer cleanup()
	if err := d.RegisterOrgUser(apiKey, "aek-user-org", "", email, "hash"); err != nil {
		t.Fatal(err)
	}

	newRouter := func(envKey string) *gin.Engine {
		t.Setenv("ADMIN_SERVICE_KEY", envKey)
		backend, _ := url.Parse("http://127.0.0.1:1")
		r := gin.New()
		router.Register(r, handler.New(d, backend, handler.SessionConfig{}, "aek-middleware-org", "", "", "", ""))
		return r
	}
	on, off := newRouter(gatewayKey), newRouter("")

	for _, c := range []struct {
		name, request string
		r             *gin.Engine
		headers       map[string]string
		code          int
		org           string // organization the record is stored under
	}{
		{"gateway key", "aek-1", on, map[string]string{"X-Admin-Service-Key": gatewayKey}, 200, "aek-middleware-org"},
		{"api key", "aek-2", on, map[string]string{"X-API-Key": apiKey}, 200, "aek-user-org"},
		{"wrong gateway key", "aek-3", on, map[string]string{"X-Admin-Service-Key": "nope"}, 401, ""},
		{"wrong gateway key, api key", "aek-4", on, map[string]string{"X-Admin-Service-Key": "nope", "X-API-Key": apiKey}, 200, "aek-user-org"},
		{"wrong api key", "aek-5", on, map[string]string{"X-API-Key": "nope"}, 401, ""},
		{"no key", "aek-6", on, nil, 401, ""},
		{"gateway key not configured", "aek-7", off, map[string]string{"X-Admin-Service-Key": ""}, 401, ""},
	} {
		req := httptest.NewRequest(http.MethodPost, "/core/v1/auth-evidence",
			strings.NewReader(`{"records":[{"request_id":"`+c.request+`","source":"server_in"}]}`))
		for name, value := range c.headers {
			req.Header.Set(name, value)
		}
		w := httptest.NewRecorder()
		c.r.ServeHTTP(w, req)
		if w.Code != c.code {
			t.Errorf("%s: got %d %s, want %d", c.name, w.Code, w.Body, c.code)
		}
		var org string
		conn.QueryRow(`SELECT organization_id FROM auth_evidence WHERE request_id = $1`, c.request).Scan(&org)
		if org != c.org {
			t.Errorf("%s: stored under %q, want %q", c.name, org, c.org)
		}
	}
}
