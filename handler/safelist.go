package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"

	"github.com/gin-gonic/gin"
)

// maxSafelistBody bounds the request body: room for well over 10,000 DIDs.
const maxSafelistBody = 1 << 20

// CheckSafelist splits DIDs into safelisted and denylisted. It relays the
// admin server's safelist/check: the body goes there as sent, and its answer,
// including the 422 for a bad body, comes back unchanged.
// POST /core/v1/admin/safelist
// Header: X-Admin-Service-Key or X-API-Key
// Body:   {"dids": ["..."]}
func (h *Handler) CheckSafelist(c *gin.Context) {
	if !h.validAdminServiceKey(c) {
		if c.GetHeader("X-API-Key") == "" {
			log.Printf("[CheckSafelist] refused: no valid key ip=%s", c.ClientIP())
			c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "a valid " + adminServiceKeyHeader + " or X-API-Key header is required"})
			return
		}
		if _, ok := h.userFromAPIKey(c); !ok {
			return
		}
	}

	body, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, maxSafelistBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			c.JSON(http.StatusRequestEntityTooLarge, Response{Status: false, Message: "request body is too large"})
			return
		}
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid request body"})
		return
	}

	endpoint, err := joinURL(h.adminServiceURL, "agent-admin", "v1", "safelist", "check")
	if err != nil {
		log.Printf("[CheckSafelist] admin server url error: %v", err)
		c.JSON(http.StatusBadGateway, Response{Status: false, Message: "Admin server unavailable"})
		return
	}
	resp, err := h.postAdminServer(adminHTTP, endpoint, "application/json", bytes.NewReader(body))
	var reply []byte
	if err == nil {
		defer resp.Body.Close()
		reply, err = io.ReadAll(resp.Body)
	}
	if err != nil {
		log.Printf("[CheckSafelist] admin server call failed: %v", err)
		code := http.StatusBadGateway
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			code = http.StatusGatewayTimeout
		}
		c.JSON(code, Response{Status: false, Message: "Admin server unavailable"})
		return
	}
	// Anything else is not an answer from safelist/check (wrong URL, an older
	// admin server, a proxy's error page).
	if (resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusUnprocessableEntity) || !json.Valid(reply) {
		log.Printf("[CheckSafelist] unexpected admin server reply status=%d", resp.StatusCode)
		c.JSON(http.StatusBadGateway, Response{Status: false, Message: "unexpected response from admin server"})
		return
	}
	c.Data(resp.StatusCode, "application/json; charset=utf-8", reply)
}
