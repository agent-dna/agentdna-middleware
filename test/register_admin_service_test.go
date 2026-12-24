package test

import (
	"encoding/json"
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
func TestRegisterAdminService(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	gin.SetMode(gin.TestMode)
	d := db.New(dsn)
	defer d.Close()
	conn := openConn(t, dsn)

	const did, key = "ras-gateway-did", "ras-secret"
	cleanup := func() { conn.Exec(`DELETE FROM admin_services WHERE did LIKE 'ras-%'`) }
	cleanup()
	defer cleanup()

	newRouter := func(envKey string) *gin.Engine {
		t.Setenv("ADMIN_SERVICE_KEY", envKey)
		backend, _ := url.Parse("http://127.0.0.1:1")
		r := gin.New()
		router.Register(r, handler.New(d, backend, handler.SessionConfig{}, "ras-org", "", "", "", ""))
		return r
	}
	on, off := newRouter(key), newRouter("")

	registered := func() bool {
		unknown, err := d.UnregisteredDIDs([]string{did})
		if err != nil {
			t.Fatal(err)
		}
		return len(unknown) == 0
	}
	body := func(name, did string) string {
		b, _ := json.Marshal(map[string]string{"name": name, "did": did})
		return string(b)
	}

	for _, c := range []struct {
		name, key, body string
		r               *gin.Engine
		code            int
		stored          string // name stored under did afterwards
	}{
		{"no key", "", body("Gateway", did), on, 401, ""},
		{"wrong key", "ras-secreT", body("Gateway", did), on, 401, ""},
		{"key not configured", "", body("Gateway", did), off, 503, ""},
		{"no name", key, body(" ", did), on, 400, ""},
		{"no did", key, body("Gateway", ""), on, 400, ""},
		{"not json", key, "{", on, 400, ""},
		{"new", key, body(" Gateway ", did), on, 200, "Gateway"},
		{"repeat", key, body("Gateway", did), on, 200, "Gateway"},
		{"rename", key, body("Gateway v2", did), on, 200, "Gateway v2"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/core/v1/register-admin-service", strings.NewReader(c.body))
		if c.key != "" {
			req.Header.Set("X-Admin-Service-Key", c.key)
		}
		w := httptest.NewRecorder()
		c.r.ServeHTTP(w, req)
		if w.Code != c.code {
			t.Errorf("%s: got %d %s, want %d", c.name, w.Code, w.Body, c.code)
		}
		if name, _ := d.GetAdminServiceName(did); name != c.stored {
			t.Errorf("%s: stored name %q, want %q", c.name, name, c.stored)
		}
		if registered() != (c.stored != "") {
			t.Errorf("%s: accepted as a transaction actor = %t", c.name, registered())
		}
	}
}
