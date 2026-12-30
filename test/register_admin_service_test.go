package test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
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

	// The admin server: answers with reply and records what it was sent.
	const accepted = `{"status":true,"message":"registered","data":null}`
	var (
		mu         sync.Mutex
		replyCode  int
		reply      string
		calls      int
		got        map[string]string
		path       string
		serviceKey string
	)
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		got = nil
		json.NewDecoder(r.Body).Decode(&got)
		path, serviceKey = r.Method+" "+r.URL.Path, r.Header.Get("X-Service-Key")
		w.WriteHeader(replyCode)
		w.Write([]byte(reply))
	}))
	defer admin.Close()
	t.Setenv("SERVICE_API_KEY", "ras-service-key")

	newRouter := func(envKey, adminURL string) *gin.Engine {
		t.Setenv("ADMIN_SERVICE_KEY", envKey)
		backend, _ := url.Parse("http://127.0.0.1:1")
		r := gin.New()
		router.Register(r, handler.New(d, backend, handler.SessionConfig{}, "ras-org", adminURL, "", "", ""))
		return r
	}
	on, off := newRouter(key, admin.URL), newRouter("", admin.URL)
	down, unset := newRouter(key, "http://127.0.0.1:1"), newRouter(key, "")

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

	post := func(r *gin.Engine, key, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/core/v1/register-admin-service", strings.NewReader(body))
		if key != "" {
			req.Header.Set("X-Admin-Service-Key", key)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	replyCode, reply = 200, accepted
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
		mu.Lock()
		calls, got = 0, nil
		mu.Unlock()
		w := post(c.r, c.key, c.body)
		mu.Lock()
		sent, sentTo, sentKey, n := got, path, serviceKey, calls
		mu.Unlock()
		if c.code != http.StatusOK {
			if n != 0 {
				t.Errorf("%s: called the admin server", c.name)
			}
		} else if n != 1 || sentTo != "POST /agent-admin/v1/admin-services/register" || sentKey != "ras-service-key" ||
			len(sent) != 3 || sent["did"] != did || sent["name"] != c.stored || sent["type"] != c.storedType {
			t.Errorf("%s: admin server got %d call(s), %s key=%q %v", c.name, n, sentTo, sentKey, sent)
		}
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

	// The admin server does not accept it: the call fails, but the service is
	// stored here, new or not.
	const newDID = "ras-new-did"
	for _, c := range []struct {
		name      string
		r         *gin.Engine
		replyCode int
		reply     string
		message   string
	}{
		{"status false", on, 200, `{"status":false,"message":"could not save"}`, "could not save"},
		{"endpoint missing", on, 404, `{"detail":"Not Found"}`, "admin server did not accept the registration"},
		{"not json", on, 200, `<html>`, "Admin server unavailable"},
		{"service key refused", on, 401, `{}`, "Admin server unavailable"},
		{"unreachable", down, 0, "", "Admin server unavailable"},
		{"url not set", unset, 0, "", "Admin server unavailable"},
	} {
		mu.Lock()
		replyCode, reply = c.replyCode, c.reply
		mu.Unlock()
		cleanup()
		if _, err := d.StoreAdminService(did, "Gateway", "admin:gateway", "ras-org"); err != nil {
			t.Fatal(err)
		}
		for _, d2 := range []string{newDID, did} {
			w := post(c.r, key, body("Changed", d2))
			var resp apiResponse
			json.Unmarshal(w.Body.Bytes(), &resp)
			if w.Code != http.StatusBadGateway || resp.Status || resp.Message != c.message {
				t.Errorf("%s: got %d %s, want 502 %q", c.name, w.Code, w.Body, c.message)
			}
		}
		for _, d2 := range []string{newDID, did} {
			if name, _ := d.GetAdminServiceName(d2); name != "Changed" {
				t.Errorf("%s: %s is stored as %q, want Changed", c.name, d2, name)
			}
		}
	}

	// Registering again once the admin server is back reaches it.
	mu.Lock()
	replyCode, reply, calls = 200, accepted, 0
	mu.Unlock()
	if w := post(on, key, body("Changed", newDID)); w.Code != http.StatusOK {
		t.Errorf("retry: got %d %s, want 200", w.Code, w.Body)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 || got["did"] != newDID {
		t.Errorf("retry: admin server got %d call(s) %v", calls, got)
	}
}
