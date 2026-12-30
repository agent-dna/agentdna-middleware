package handler

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
)

// adminServiceKeyHeader carries ADMIN_SERVICE_KEY, the secret shared by the
// AgentDNA gateway and this middleware. It is not SERVICE_API_KEY, which this
// middleware sends to the admin server.
const adminServiceKeyHeader = "X-Admin-Service-Key"

// defaultAdminServiceType is the type of a service that registers without one,
// as SDKs from before the field do.
const defaultAdminServiceType = "admin:gateway"

// adminServiceKeyFromEnv reads ADMIN_SERVICE_KEY. Without it no service can
// register.
func adminServiceKeyFromEnv() string {
	key := strings.TrimSpace(os.Getenv("ADMIN_SERVICE_KEY"))
	if key == "" {
		log.Printf("[config] WARNING ADMIN_SERVICE_KEY is not set — /core/v1/register-admin-service will refuse every call, and /core/v1/admin/safelist and /core/v1/auth-evidence will accept only X-API-Key")
	}
	return key
}

// validAdminServiceKey reports whether the request carries ADMIN_SERVICE_KEY.
// Always false when that is not set.
func (h *Handler) validAdminServiceKey(c *gin.Context) bool {
	if h.adminServiceKey == "" {
		return false
	}
	// Hashed so the comparison takes the same time for any length.
	got, want := sha256.Sum256([]byte(c.GetHeader(adminServiceKeyHeader))), sha256.Sum256([]byte(h.adminServiceKey))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

// RegisterAdminService registers the AgentDNA gateway service by name, DID and
// type, here and on the admin server. Repeating a call is safe; a new name or
// type replaces the old one. Every call is forwarded, so a gateway only this
// middleware knows reaches the admin server when it registers again. If the
// admin server does not accept it, the call fails but the service is kept here.
// POST /core/v1/register-admin-service
// Header: X-Admin-Service-Key: <ADMIN_SERVICE_KEY>
// Body:   {"name": "...", "did": "...", "type": "admin:gateway"}; type is optional
func (h *Handler) RegisterAdminService(c *gin.Context) {
	if h.adminServiceKey == "" {
		log.Printf("[RegisterAdminService] refused: ADMIN_SERVICE_KEY is not set")
		c.JSON(http.StatusServiceUnavailable, Response{Status: false, Message: "admin service registration is not configured"})
		return
	}
	if !h.validAdminServiceKey(c) {
		log.Printf("[RegisterAdminService] refused: missing or wrong %s ip=%s", adminServiceKeyHeader, c.ClientIP())
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "invalid or missing " + adminServiceKeyHeader})
		return
	}

	var req struct {
		Name string `json:"name"`
		DID  string `json:"did"`
		Type string `json:"type"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid request body"})
		return
	}
	req.Name, req.DID = strings.TrimSpace(req.Name), strings.TrimSpace(req.DID)
	if req.Name == "" || req.DID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "name and did are required"})
		return
	}

	req.Type = strings.TrimSpace(req.Type)
	if req.Type == "" {
		req.Type = defaultAdminServiceType
	}

	created, err := h.db.StoreAdminService(req.DID, req.Name, req.Type, h.orgID)
	if err != nil {
		log.Printf("[RegisterAdminService] store failed did=%q name=%q type=%q err=%v", req.DID, req.Name, req.Type, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to register admin service"})
		return
	}
	// The service stays stored here when this fails; registering again retries.
	if err := h.callRegisterAdminService(req.DID, req.Name, req.Type); err != nil {
		log.Printf("[RegisterAdminService] stored, but the admin server call failed did=%q name=%q type=%q err=%v", req.DID, req.Name, req.Type, err)
		code, msg := adminServiceFailure(err)
		c.JSON(code, Response{Status: false, Message: msg})
		return
	}
	log.Printf("[RegisterAdminService] registered did=%q name=%q type=%q new=%t", req.DID, req.Name, req.Type, created)
	msg := "admin service registered"
	if !created {
		msg = "admin service already registered, details updated"
	}
	c.JSON(http.StatusOK, Response{Status: true, Message: msg, Data: gin.H{"name": req.Name, "did": req.DID, "type": req.Type}})
}

// callRegisterAdminService registers a service with the admin server, which
// safelists new ones. A service an admin has denylisted stays denylisted.
func (h *Handler) callRegisterAdminService(did, name, serviceType string) error {
	return h.postAdmin(adminRegisterHTTP, "callRegisterAdminService",
		map[string]string{"did": did, "name": name, "type": serviceType},
		"agent-admin", "v1", "admin-services", "register")
}

// adminServiceFailure is the answer for a registration the admin server did
// not accept: 504 when it timed out, otherwise 502.
func adminServiceFailure(err error) (code int, message string) {
	var rejected *adminRejectedError
	if errors.As(err, &rejected) {
		// Empty when the reply was not from this endpoint, such as the 404 of
		// an admin server that does not have it yet.
		if rejected.message == "" {
			return http.StatusBadGateway, "admin server did not accept the registration"
		}
		return http.StatusBadGateway, rejected.message
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return http.StatusGatewayTimeout, "Admin server unavailable"
	}
	return http.StatusBadGateway, "Admin server unavailable"
}
