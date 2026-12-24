package handler

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// Every admin server call sends X-Service-Key, and a refused key is reported
// as such, never as the user's mistake.
func TestAdminCallsSendServiceKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	key := strings.Repeat("k", minServiceKeyLen)
	seen := map[string]string{} // path -> key received
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[strings.TrimPrefix(r.URL.Path, "/agent-admin/v1/")] = r.Header.Get(serviceKeyHeader)
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get(serviceKeyHeader) != key {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"detail":"Invalid or missing service key"}`)
			return
		}
		// status false: handlers stop here, before touching the database.
		io.WriteString(w, `{"status":false,"authorized":false,"message":"no"}`)
	}))
	defer srv.Close()

	serve := func(fn gin.HandlerFunc, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		c.Set(CtxIsAdmin, true)
		fn(c)
		return w
	}
	calls := func(h *Handler) map[string]error {
		_, regErr := h.callRegisterAdmin("u", "o", "e", "p")
		_, createErr := h.callCreateAgent("n", "p", "c", "o", "d")
		_, statusErr := h.adminUserStatus(context.Background(), "u1")
		_, emailErr := h.setAdminUserStatus("e1", true)
		_, pwErr := h.setAdminServerPassword("u", "p")
		_, _, authErr := h.callAuthorizeAction("a", "i", nil)
		return map[string]error{
			"register-admin":           regErr,
			"create-agent":             createErr,
			"update-agent-policies":    h.callUpdateAgent("n", "a", "p", "d", "o"),
			"users":                    h.callRegisterUser("u", "e", "k"),
			"users/u1/status":          statusErr,
			"users/e1/status_by_email": emailErr,
			"update-password":          pwErr,
			"authorize-action":         authErr,
		}
	}

	good := &Handler{adminServiceURL: srv.URL, serviceAPIKey: key}
	paths := calls(good)
	serve(good.RevokeAgent, `{"agent_did":"a"}`)
	serve(good.UnrevokeAgent, `{"agent_did":"a"}`)
	if w := serve(good.AdminLogin, `{"username":"u","password":"p"}`); w.Code != http.StatusBadRequest {
		t.Errorf("login with wrong credentials: got %d, want 400", w.Code)
	}
	for _, p := range []string{"revoke-agent", "safelist", "login"} {
		paths[p] = nil
	}
	for p := range paths {
		if got, ok := seen[p]; !ok || got != key {
			t.Errorf("%s: called=%t, key sent=%t", p, ok, got == key)
		}
	}
	if len(seen) != len(paths) {
		t.Errorf("admin server saw %d paths, want %d: %v", len(seen), len(paths), seen)
	}

	bad := &Handler{adminServiceURL: srv.URL, serviceAPIKey: "wrong"}
	for p, err := range calls(bad) {
		if err == nil || !strings.Contains(err.Error(), "SERVICE_API_KEY") {
			t.Errorf("%s with a wrong key: err = %v", p, err)
		}
		var rejected *adminRejectedError
		if errors.As(err, &rejected) {
			t.Errorf("%s with a wrong key: reported as the admin server rejecting the user", p)
		}
	}
	// Must not read as "Invalid username or password".
	if w := serve(bad.AdminLogin, `{"username":"u","password":"p"}`); w.Code != http.StatusBadGateway {
		t.Errorf("login with a wrong key: got %d %s, want 502", w.Code, w.Body)
	}
}

// The key must not follow a redirect to another host.
func TestServiceKeyNotSentToRedirectTarget(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()

	h := &Handler{adminServiceURL: srv.URL, serviceAPIKey: "secret"}
	if err := h.callRegisterUser("u", "e", "k"); err == nil || reached {
		t.Errorf("err = %v, other host reached = %t", err, reached)
	}
}
