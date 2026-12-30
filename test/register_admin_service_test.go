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

// A database from before the type column gets it on start, and the gateways
// already registered become admin:gateway.
func TestAdminServiceTypeMigration(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	db.New(dsn).Close()
	conn := openConn(t, dsn)
	const did = "ras-migrated-did"
	defer conn.Exec(`DELETE FROM admin_services WHERE did = $1`, did)
	for _, q := range []string{
		`ALTER TABLE admin_services DROP COLUMN type`,
		`INSERT INTO admin_services (did, name) VALUES ('` + did + `', 'Old gateway')`,
	} {
		if _, err := conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.New(dsn).Close()

	var got string
	if err := conn.QueryRow(`SELECT type FROM admin_services WHERE did = $1`, did).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "admin:gateway" {
		t.Errorf("migrated type %q, want admin:gateway", got)
	}
}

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

	typed := func(name, serviceType string) string {
		b, _ := json.Marshal(map[string]string{"name": name, "did": did, "type": serviceType})
		return string(b)
	}

	for _, c := range []struct {
		name, key, body string
		r               *gin.Engine
		code            int
		stored          string // name stored under did afterwards
		storedType      string // and its type
	}{
		{"no key", "", body("Gateway", did), on, 401, "", ""},
		{"wrong key", "ras-secreT", body("Gateway", did), on, 401, "", ""},
		{"key not configured", "", body("Gateway", did), off, 503, "", ""},
		{"no name", key, body(" ", did), on, 400, "", ""},
		{"no did", key, body("Gateway", ""), on, 400, "", ""},
		{"not json", key, "{", on, 400, "", ""},
		{"new", key, body(" Gateway ", did), on, 200, "Gateway", "admin:gateway"},
		{"repeat", key, body("Gateway", did), on, 200, "Gateway", "admin:gateway"},
		{"rename", key, body("Gateway v2", did), on, 200, "Gateway v2", "admin:gateway"},
		{"type sent", key, typed("Gateway", " admin:other "), on, 200, "Gateway", "admin:other"},
		{"type empty", key, typed("Gateway", " "), on, 200, "Gateway", "admin:gateway"},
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
		var storedType string
		conn.QueryRow(`SELECT type FROM admin_services WHERE did = $1`, did).Scan(&storedType)
		if storedType != c.storedType {
			t.Errorf("%s: stored type %q, want %q", c.name, storedType, c.storedType)
		}
		if c.code == http.StatusOK {
			var resp struct {
				Data struct {
					Type string `json:"type"`
				} `json:"data"`
			}
			json.Unmarshal(w.Body.Bytes(), &resp)
			if resp.Data.Type != c.storedType {
				t.Errorf("%s: returned type %q, want %q", c.name, resp.Data.Type, c.storedType)
			}
		}
		if registered() != (c.stored != "") {
			t.Errorf("%s: accepted as a transaction actor = %t", c.name, registered())
		}
	}
}
