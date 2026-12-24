package test

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"

	"github.com/gin-gonic/gin"
	_ "github.com/lib/pq"
)

// Revoke and unrevoke call the admin server's revoke-agent and safelist
// endpoints, and change the local flag only when the admin server accepts.
// Needs a disposable Postgres in TEST_DATABASE_URL.
func TestRevokeAndUnrevokeAgent(t *testing.T) {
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

	const did = "revoke-test-agent"
	cleanup := func() { raw.Exec(`DELETE FROM new_agents WHERE did = $1`, did) }
	cleanup()
	defer cleanup()
	if _, err := raw.Exec(`INSERT INTO new_agents (did, name) VALUES ($1, 'Revoke Test')`, did); err != nil {
		t.Fatal(err)
	}

	accept := true
	var gotPath, gotBody string
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotPath, gotBody = r.Method+" "+r.URL.Path, string(b)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/agent-admin/v1/revoke-agent", "/agent-admin/v1/safelist":
			json.NewEncoder(w).Encode(map[string]any{"status": accept, "message": "from admin", "data": nil})
		default: // what FastAPI answers for an unknown route
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"detail":"Not Found"}`)
		}
	}))
	defer admin.Close()

	backend, _ := url.Parse("http://127.0.0.1:1")
	h := handler.New(d, backend, handler.SessionConfig{}, "test-org", admin.URL, "", "", "")

	for _, c := range []struct {
		name     string
		fn       gin.HandlerFunc
		accept   bool
		path     string
		wantCode int
		revoked  bool // local flag afterwards
	}{
		{"revoke", h.RevokeAgent, true, "POST /agent-admin/v1/revoke-agent", 200, true},
		{"unrevoke rejected", h.UnrevokeAgent, false, "POST /agent-admin/v1/safelist", 400, true},
		{"unrevoke", h.UnrevokeAgent, true, "POST /agent-admin/v1/safelist", 200, false},
	} {
		accept = c.accept
		w := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(w)
		ctx.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"agent_did":"`+did+`"}`))
		ctx.Set(handler.CtxIsAdmin, true)
		c.fn(ctx)

		if w.Code != c.wantCode {
			t.Errorf("%s: got %d %s, want %d", c.name, w.Code, w.Body, c.wantCode)
		}
		if gotPath != c.path || gotBody != `{"agent_id":"`+did+`"}` {
			t.Errorf("%s: admin server got %s %s, want %s", c.name, gotPath, gotBody, c.path)
		}
		var revoked bool
		if err := raw.QueryRow(`SELECT COALESCE(revoked, FALSE) FROM new_agents WHERE did = $1`, did).Scan(&revoked); err != nil {
			t.Fatal(err)
		}
		if revoked != c.revoked {
			t.Errorf("%s: local revoked = %t, want %t", c.name, revoked, c.revoked)
		}
	}
}
