package handler

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

// serviceKeyHeader carries SERVICE_API_KEY, the secret the admin server
// requires on every endpoint.
const serviceKeyHeader = "X-Service-Key"

// minServiceKeyLen is the shortest key the admin server accepts for itself.
const minServiceKeyLen = 64

// errServiceKeyRejected is the admin server's 401: it refused this server,
// not the user whose request is being handled.
var errServiceKeyRejected = errors.New("admin server refused this server's service key; check SERVICE_API_KEY")

// adminHTTP is used for calls to the admin server made while a dashboard
// request waits, so a hung admin server can't hang the request.
var adminHTTP = newAdminClient(10 * time.Second)

// adminRegisterHTTP is used to register admin services: the caller is the
// gateway, not a person waiting on a page, so it gets longer.
var adminRegisterHTTP = newAdminClient(60 * time.Second)

// adminSlowHTTP has no timeout: creating agents and admins waits on the chain.
var adminSlowHTTP = newAdminClient(0)

// newAdminClient returns a client that won't follow a redirect to another
// host or from https to http: Go would send the service key along.
func newAdminClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			first := via[0].URL
			if req.URL.Host != first.Host || (first.Scheme == "https" && req.URL.Scheme != "https") {
				return fmt.Errorf("admin server redirected to %s://%s; not following", req.URL.Scheme, req.URL.Host)
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}
}

// serviceAPIKeyFromEnv reads SERVICE_API_KEY. A missing or short key is only
// a warning, because an admin server from before the key was required works
// without one.
func serviceAPIKeyFromEnv() string {
	key := strings.TrimSpace(os.Getenv("SERVICE_API_KEY"))
	switch {
	case key == "":
		log.Printf("[config] WARNING SERVICE_API_KEY is not set — an admin server that requires it will refuse every call")
	case len(key) < minServiceKeyLen:
		log.Printf("[config] WARNING SERVICE_API_KEY is shorter than %d characters — the admin server does not accept such a key", minServiceKeyLen)
	}
	return key
}

// doAdmin sends req to the admin server with the service key. Every call to
// the admin server must go through here or postAdminServer. A 401 is returned
// as errServiceKeyRejected.
func (h *Handler) doAdmin(client *http.Client, req *http.Request) (*http.Response, error) {
	if h.serviceAPIKey != "" {
		req.Header.Set(serviceKeyHeader, h.serviceAPIKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		log.Printf("[admin-server] %s %s: %v", req.Method, req.URL.Path, errServiceKeyRejected)
		return nil, errServiceKeyRejected
	}
	return resp, nil
}

// postAdminServer is http.Post through doAdmin.
func (h *Handler) postAdminServer(client *http.Client, endpoint, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, endpoint, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	return h.doAdmin(client, req)
}
