package test

import (
	"io"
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

// Needs a disposable Postgres in TEST_DATABASE_URL.
func TestCheckSafelist(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	gin.SetMode(gin.TestMode)
	d := db.New(dsn)
	defer d.Close()
	conn := openConn(t, dsn)
	const email, apiKey = "csl@test.local", "csl-api-key"
	cleanup := func() { conn.Exec(`DELETE FROM new_org_users WHERE email = $1`, email) }
	cleanup()
	defer cleanup()
	if err := d.RegisterOrgUser(apiKey, "csl-org", "", email, "hash"); err != nil {
		t.Fatal(err)
	}

	var calls int
	var got, serviceKey string
	var code int
	var reply string
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		b, _ := io.ReadAll(r.Body)
		got, serviceKey = r.Method+" "+r.URL.Path+" "+string(b), r.Header.Get("X-Service-Key")
		w.WriteHeader(code)
		io.WriteString(w, reply)
	}))
	defer admin.Close()

	t.Setenv("ADMIN_SERVICE_KEY", "csl-gateway-key")
	t.Setenv("SERVICE_API_KEY", "csl-service-key")
	backend, _ := url.Parse("http://127.0.0.1:1")
	newRouter := func(adminURL string) *gin.Engine {
		r := gin.New()
		router.Register(r, handler.New(d, backend, handler.SessionConfig{}, "csl-org", adminURL, "", "", ""))
		return r
	}
	up, down := newRouter(admin.URL), newRouter("http://127.0.0.1:1")

	const (
		ok       = `{"status":true,"message":"Safelist status retrieved for 2 actors","data":{"safelist":["a"],"denylist":["b"]}}`
		dbError  = `{"status":false,"message":"Failed to fetch safelist status: down","data":{"safelist":[],"denylist":[]}}`
		empty    = `{"detail":[{"type":"too_short","loc":["body","dids"]}]}`
		badKey   = `{"detail":"Invalid or missing service key"}`
		notFound = `{"detail":"Not Found"}`
		body     = `{"dids":["a","b"]}`
	)
	gateway := [2]string{"X-Admin-Service-Key", "csl-gateway-key"}
	for _, c := range []struct {
		name      string
		r         *gin.Engine
		header    [2]string
		body      string
		adminCode int
		admin     string
		code      int
		relayed   bool // answer is the admin server's, unchanged
		called    bool
	}{
		{"gateway key", up, gateway, body, 200, ok, 200, true, true},
		{"api key", up, [2]string{"X-API-Key", apiKey}, body, 200, ok, 200, true, true},
		{"admin db error", up, gateway, body, 200, dbError, 200, true, true},
		{"empty list", up, gateway, `{"dids":[]}`, 422, empty, 422, true, true},
		{"no key", up, [2]string{"X-None", ""}, body, 200, ok, 401, false, false},
		{"wrong gateway key", up, [2]string{"X-Admin-Service-Key", "nope"}, body, 200, ok, 401, false, false},
		{"wrong api key", up, [2]string{"X-API-Key", "nope"}, body, 200, ok, 401, false, false},
		{"too large", up, gateway, `{"dids":["` + strings.Repeat("x", 1<<20) + `"]}`, 200, ok, 413, false, false},
		{"our service key refused", up, gateway, body, 401, badKey, 502, false, true},
		{"older admin server", up, gateway, body, 404, notFound, 502, false, true},
		{"not json", up, gateway, body, 200, "<html>", 502, false, true},
		{"unreachable", down, gateway, body, 200, ok, 502, false, false},
	} {
		calls, code, reply = 0, c.adminCode, c.admin
		req := httptest.NewRequest(http.MethodPost, "/core/v1/admin/safelist", strings.NewReader(c.body))
		req.Header.Set(c.header[0], c.header[1])
		w := httptest.NewRecorder()
		c.r.ServeHTTP(w, req)
		if w.Code != c.code || (w.Body.String() == c.admin) != c.relayed {
			t.Errorf("%s: got %d %s, want %d relayed=%t", c.name, w.Code, w.Body, c.code, c.relayed)
		}
		if (calls == 1) != c.called {
			t.Errorf("%s: %d calls to the admin server, want called=%t", c.name, calls, c.called)
		}
		if c.called && (got != "POST /agent-admin/v1/safelist/check "+c.body || serviceKey != "csl-service-key") {
			t.Errorf("%s: admin server got %q with service key %q", c.name, got, serviceKey)
		}
	}
}
