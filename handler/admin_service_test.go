package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A slow admin server is a 504, whether it stalls before or during its reply.
func TestAdminServiceTimeout(t *testing.T) {
	old := adminRegisterHTTP
	if old.Timeout != 60*time.Second {
		t.Errorf("timeout is %s, want 60s", old.Timeout)
	}
	adminRegisterHTTP = newAdminClient(100 * time.Millisecond)
	defer func() { adminRegisterHTTP = old }()

	for name, partial := range map[string]bool{"no reply": false, "half a reply": true} {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if partial {
				w.Write([]byte(`{"status":`))
				w.(http.Flusher).Flush()
			}
			<-release
		}))
		h := &Handler{adminServiceURL: srv.URL}
		err := h.callRegisterAdminService("did", "name", "admin:gateway")
		close(release)
		srv.Close()
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if code, _ := adminServiceFailure(err); code != http.StatusGatewayTimeout {
			t.Errorf("%s: got %d (%v), want 504", name, code, err)
		}
	}
}
