package handler

import (
	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/email"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"io"
	"log"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type otpEntry struct {
	code      string
	expiresAt time.Time
	issuedAt  time.Time
	attempts  int // wrong guesses so far; the code is dropped at maxOTPAttempts
}

// maxOTPAttempts wrong guesses discard an OTP, so a 6-digit code cannot be
// brute-forced within its lifetime.
const maxOTPAttempts = 5

const emailWorkers = 5
const emailQueueSize = 100

// Rubix blockchain transaction endpoints whose responses we capture for provenance.
const (
	rubixTxPath        = "/rubix/v1/tx"
	rubixSignaturePath = "/rubix/v1/signature"
)

// provenanceCtxKey is a private request-context key type used to carry a value from
// the request handler (ProxyHandler) to the response hook (captureRubixResponse).
type provenanceCtxKey string

const (
	// ctxIntentIDKey carries the *branchWriteResult produced while handling a
	// /tx intent workflow so the /tx response hook knows exactly which rows
	// this call just inserted (or relabeled), for a possible rollback or for
	// tracking under the /tx response's result.id.
	ctxIntentIDKey provenanceCtxKey = "provenance_intent_id"
	// ctxSignatureIDKey carries the id from a /signature request body so the
	// /signature response hook knows which pending branch to resolve.
	ctxSignatureIDKey provenanceCtxKey = "provenance_signature_id"
)

// branchWriteResult is what handleIntentWorkflow produces for one txn: the
// intent (nftId) it belongs to, and exactly which interaction rows this call
// inserted or relabeled — the information needed to either track the txn
// under its eventual /tx response id (for a possible /signature rollback) or
// roll it back immediately if /tx itself reports failure.
type branchWriteResult struct {
	IntentID     string
	InsertedIDs  []string
	InsertedKeys []db.HopKey // the same hops by identity, which survives relabeling
	Renamed      []db.RenamedInteractionID
}

// isEmpty reports whether this call inserted or relabeled nothing at all —
// i.e. the txn was a fully duplicate replay of hops already stored for this
// intent, so there's nothing to roll back or track.
func (b *branchWriteResult) isEmpty() bool {
	return b == nil || (len(b.InsertedIDs) == 0 && len(b.Renamed) == 0)
}

type Handler struct {
	db                  *db.DB
	proxy               *httputil.ReverseProxy
	baseURL             *url.URL
	session             SessionConfig
	orgID               string
	adminServiceURL     string
	cbacServiceURL      string
	createAgentEndpoint string
	updateAgentEndpoint string
	mailer              *email.Mailer
	otpStore            sync.Map
	emailQueue          chan email.Message
	unknownThreat       db.ThreatCodeRecord         // error_code.json's entry without a code
	threatCodes         map[int]db.ThreatCodeRecord // error_code.json by code
	credentialMaxAge    time.Duration               // DURATION_CREDENTIAL, for warning 5108
	// CREDENTIAL_REJECTION_LIMIT: more rejected requests than this flags a
	// key automatically (so 5107). 0 is off.
	credentialRejectionLimit int
}

func New(database *db.DB, backendURL *url.URL, session SessionConfig, orgID, adminServiceURL, cbacServiceURL, createAgentEndpoint, updateAgentEndpoint string) *Handler {
	proxy := httputil.NewSingleHostReverseProxy(backendURL)
	h := &Handler{
		db:                  database,
		proxy:               proxy,
		baseURL:             backendURL,
		session:             session,
		orgID:               orgID,
		adminServiceURL:     adminServiceURL,
		cbacServiceURL:      cbacServiceURL,
		createAgentEndpoint: createAgentEndpoint,
		updateAgentEndpoint: updateAgentEndpoint,
		emailQueue:          make(chan email.Message, emailQueueSize),
	}
	codes, unknown, err := loadThreatCodes()
	if err != nil {
		log.Fatalf("[threat-codes] %v", err)
	}
	if err := database.SyncThreatCodes(codes); err != nil {
		log.Fatalf("[threat-codes] sync: %v", err)
	}
	h.unknownThreat = unknown
	h.threatCodes = make(map[int]db.ThreatCodeRecord, len(codes))
	for _, c := range codes {
		h.threatCodes[c.Code] = c
	}
	log.Printf("[threat-codes] loaded %d codes from error_code.json", len(codes))
	h.credentialMaxAge = credentialMaxAgeFromEnv()
	h.credentialRejectionLimit = credentialRejectionLimitFromEnv()
	// Interactions stored before 5104 existed get it now (see backfillWeakAuthWarnings).
	h.backfillWeakAuthWarnings()
	// Capture blockchain transaction provenance from the upstream responses.
	proxy.ModifyResponse = h.captureRubixResponse
	proxy.ErrorHandler = h.proxyError
	if cfg, err := email.LoadConfigFromEnv(); err == nil {
		h.mailer = email.New(cfg)
	} else {
		log.Printf("[email] mailer disabled: %v", err)
	}
	h.startEmailWorkers()
	return h
}

// startEmailWorkers spawns a fixed pool of goroutines that process the email queue.
// Workers run for the lifetime of the server — no unbounded goroutine spawning per request.
func (h *Handler) startEmailWorkers() {
	for i := range emailWorkers {
		go func(workerID int) {
			for msg := range h.emailQueue {
				if err := h.mailer.Send(msg); err != nil {
					log.Printf("[email] worker=%d send failed to=%q subject=%q err=%v", workerID, msg.To, msg.Subject, err)
				} else {
					log.Printf("[email] worker=%d sent ok to=%q subject=%q", workerID, msg.To, msg.Subject)
				}
			}
		}(i)
	}
	log.Printf("[email] started %d email workers (queue capacity=%d)", emailWorkers, emailQueueSize)
}

func generateOTP() (string, error) {
	var otp string
	for i := 0; i < 6; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			return "", err
		}
		otp += n.String()
	}
	return otp, nil
}

func (h *Handler) SendOTP(c *gin.Context) {
	var req struct {
		Email string `json:"email"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Email == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "email is required"})
		return
	}

	code, err := generateOTP()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to generate OTP"})
		return
	}

	h.otpStore.Store(req.Email, otpEntry{
		code:      code,
		expiresAt: time.Now().Add(5 * time.Minute),
	})

	h.sendMail(email.OTPVerification(req.Email, code))
	log.Printf("[SendOTP] OTP sent to email=%q", req.Email)
	c.JSON(http.StatusOK, Response{Status: true, Message: "OTP sent to " + req.Email})
}

// verifyOTP checks code against the OTP stored under key and consumes it on a
// match. A wrong code counts an attempt; the OTP is dropped once it expires or
// reaches maxOTPAttempts. Updates are compare-and-swap, so concurrent guesses
// can neither skip the attempt count nor use one code twice.
func (h *Handler) verifyOTP(key, code string) bool {
	for {
		val, ok := h.otpStore.Load(key)
		if !ok {
			return false
		}
		entry := val.(otpEntry)
		if time.Now().After(entry.expiresAt) {
			h.otpStore.CompareAndDelete(key, entry)
			return false
		}
		if subtle.ConstantTimeCompare([]byte(entry.code), []byte(code)) == 1 {
			if h.otpStore.CompareAndDelete(key, entry) {
				return true
			}
			continue // changed underneath us; re-check
		}
		next := entry
		next.attempts++
		if next.attempts >= maxOTPAttempts {
			if h.otpStore.CompareAndDelete(key, entry) {
				return false
			}
		} else if h.otpStore.CompareAndSwap(key, entry, next) {
			return false
		}
	}
}

func (h *Handler) ForgotPassword(c *gin.Context) {
	var req struct {
		Email string `json:"email"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Email == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "email is required"})
		return
	}

	// Confirm the email belongs to a known user or admin before sending OTP.
	isUser := true
	if _, err := h.db.GetOrgUserByEmail(req.Email); err != nil {
		if _, err := h.db.GetAdminByEmail(req.Email); err != nil {
			c.JSON(http.StatusNotFound, Response{Status: false, Message: "no account found with that email"})
			return
		}
		isUser = false
	}
	_ = isUser

	code, err := generateOTP()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to generate OTP"})
		return
	}
	h.otpStore.Store(req.Email, otpEntry{code: code, expiresAt: time.Now().Add(5 * time.Minute)})
	h.sendMail(email.OTPVerification(req.Email, code))
	log.Printf("[ForgotPassword] OTP sent to email=%q", req.Email)
	c.JSON(http.StatusOK, Response{Status: true, Message: "OTP sent to " + req.Email})
}

func (h *Handler) ResetPassword(c *gin.Context) {
	var req struct {
		Email       string `json:"email"`
		OTP         string `json:"otp"`
		NewPassword string `json:"new_password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Email == "" || req.OTP == "" || req.NewPassword == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "email, otp and new_password are required"})
		return
	}
	if len(req.NewPassword) < 8 {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "password must be at least 8 characters"})
		return
	}
	if !h.verifyOTP(req.Email, req.OTP) {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid or expired OTP"})
		return
	}

	// Try user first, then admin. Org user passwords are stored here; admin
	// passwords live only on the admin server. A reset means the old password
	// may be compromised, so every existing session of that account is ended.
	if _, err := h.db.GetOrgUserByEmail(req.Email); err == nil {
		hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to hash password"})
			return
		}
		if err := h.db.UpdateUserPassword(req.Email, string(hash)); err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to update password"})
			return
		}
		h.endOtherSessions(db.SessionAccountUser, req.Email, "")
	} else if admin, err := h.db.GetAdminByEmail(req.Email); err == nil {
		if code, err := h.setAdminServerPassword(admin.Name, req.NewPassword); err != nil {
			log.Printf("[ResetPassword] admin server update failed email=%q err=%v", req.Email, err)
			c.JSON(code, Response{Status: false, Message: err.Error()})
			return
		}
		h.endOtherSessions(db.SessionAccountAdmin, admin.DID, "")
	} else {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "no account found with that email"})
		return
	}

	log.Printf("[ResetPassword] password updated for email=%q", req.Email)
	c.JSON(http.StatusOK, Response{Status: true, Message: "password updated successfully"})
}

func (h *Handler) UpdatePassword(c *gin.Context) {
	var req struct {
		NewPassword string `json:"new_password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.NewPassword == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "new_password is required"})
		return
	}
	if len(req.NewPassword) < 8 {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "password must be at least 8 characters"})
		return
	}

	email := c.GetString(CtxEmail)
	isAdmin := c.GetString(CtxAccountType) == db.SessionAccountAdmin

	if isAdmin {
		// Admin passwords live on the admin server, addressed by username.
		admin, err := h.db.GetAdminByDID(c.GetString(CtxAccountID))
		if err != nil {
			c.JSON(http.StatusNotFound, Response{Status: false, Message: "account not found"})
			return
		}

		if code, err := h.setAdminServerPassword(admin.Name, req.NewPassword); err != nil {
			log.Printf("[UpdatePassword] admin server update failed did=%s err=%v", admin.DID, err)
			c.JSON(code, Response{Status: false, Message: err.Error()})
			return
		}

	} else {
		hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to hash password"})
			return
		}
		if err := h.db.UpdateUserPassword(email, string(hash)); err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to update password"})
			return
		}
	}

	// Log out every other device; the session making this change stays.
	h.endOtherSessions(c.GetString(CtxAccountType), c.GetString(CtxAccountID), c.GetString(CtxSessionHash))

	log.Printf("[UpdatePassword] password updated email=%q isAdmin=%v", email, isAdmin)
	c.JSON(http.StatusOK, Response{Status: true, Message: "password updated successfully"})
}

// setAdminServerPassword changes an admin's password on the admin server —
// the only place admin passwords are kept — addressed by their admin server
// username. On failure it returns the HTTP status to answer with and an error
// whose message is safe to show the caller.
func (h *Handler) setAdminServerPassword(username, newPassword string) (int, error) {
	if username == "" {
		// Rows made by scripts/add_admin.py get their username on first login.
		return http.StatusConflict, errors.New("this admin has no admin server username yet; log in once, then try again")
	}
	endpoint, err := joinURL(h.adminServiceURL, "agent-admin", "v1", "update-password")
	if err != nil {
		return http.StatusBadGateway, fmt.Errorf("failed to reach admin server: %v", err)
	}
	b, _ := json.Marshal(map[string]string{"username": username, "new_password": newPassword})
	resp, err := adminHTTP.Post(endpoint, "application/json", bytes.NewReader(b))
	if err != nil {
		return http.StatusBadGateway, fmt.Errorf("failed to reach admin server: %v", err)
	}
	defer resp.Body.Close()

	var adminResp struct {
		Status  bool   `json:"status"`
		Message string `json:"message"`
	}
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err := json.Unmarshal(rawBody, &adminResp); err != nil {
		return http.StatusBadGateway, errors.New("invalid response from admin server")
	}
	if !adminResp.Status {
		return http.StatusBadRequest, errors.New(adminResp.Message)
	}
	return 0, nil
}

// sendMail enqueues an email for the worker pool. Never blocks the request path.
func (h *Handler) sendMail(msg email.Message, err error) {
	if err != nil {
		log.Printf("[email] template render failed: %v", err)
		return
	}
	if strings.TrimSpace(msg.To) == "" {
		log.Printf("[email] skipping — empty To address subject=%q", msg.Subject)
		return
	}
	if h.mailer == nil {
		log.Printf("[email] mailer not configured — skipping email to=%q subject=%q", msg.To, msg.Subject)
		return
	}
	select {
	case h.emailQueue <- msg:
		log.Printf("[email] queued to=%q subject=%q (queue len=%d)", msg.To, msg.Subject, len(h.emailQueue))
	default:
		log.Printf("[email] queue full — dropping email to=%q subject=%q", msg.To, msg.Subject)
	}
}

func (h *Handler) Healthz(c *gin.Context) {
	c.JSON(200, gin.H{"status": "ok"})
}

func (h *Handler) ProxyHandler(c *gin.Context) {
	r := c.Request
	w := c.Writer

	if r.Method == http.MethodPost {
		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, `{"error":"failed to read request body"}`, http.StatusBadRequest)
			return
		}
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

		var payload txPayload
		if jsonErr := json.Unmarshal(bodyBytes, &payload); jsonErr == nil && len(payload.Tokens.NFT) > 0 {
			nftInfo := payload.Tokens.NFT[0]
			if nftInfo.NFTId == "" {
				nftInfo.NFTId = nftInfo.ParentNFTId
			}
			nftInfo.Initiator = payload.Initiator
			log.Printf("[NFT] payload.Initiator=%s payload.Owner=%s", payload.Initiator, payload.Owner)
			nftType, typeErr := parseNFTType(nftInfo.Data)
			log.Printf("[NFT] received 101 %v", nftInfo)
			log.Printf("[NFT] received nft_id=%s type=%s data=%s", nftInfo.NFTId, nftType, nftInfo.Data)
			if typeErr == nil {
				switch nftType {
				// case NFTTypeUser:
				// 	h.handleUserNFT(nftInfo)
				case NFTTypeAgent:
					h.handleAgentNFT(nftInfo)
				case NFTTypeIntent:
					// Malformed intent txns are rejected here and never reach the
					// Rubix node: every real txn carries data.id and signed envelopes.
					data, err := parseIntentWorkflow(nftInfo.Data)
					if err == nil {
						err = validateIntentWorkflow(data)
					}
					if err != nil {
						log.Printf("[NFT] rejected intent_workflow nft_id=%s: %v", nftInfo.NFTId, err)
						c.AbortWithStatusJSON(http.StatusBadRequest, Response{Status: false, Message: "invalid intent_workflow transaction: " + err.Error()})
						return
					}
					// Every actor must already be a registered user, agent or tool.
					// Unknown ones are never created from a txn: the whole txn is
					// rejected, nothing is stored and it never reaches the node.
					unknown, err := h.db.UnregisteredDIDs(intentActorDIDs(data, nftInfo.Initiator))
					if err != nil {
						log.Printf("[NFT] rejected intent_workflow nft_id=%s: actor lookup failed: %v", nftInfo.NFTId, err)
						c.AbortWithStatusJSON(http.StatusServiceUnavailable, Response{Status: false, Code: ErrCodeActorCheckFailed, Message: "could not verify the transaction's actors, try again"})
						return
					}
					if len(unknown) > 0 {
						log.Printf("[NFT] rejected intent_workflow nft_id=%s: unregistered actors %v", nftInfo.NFTId, unknown)
						c.AbortWithStatusJSON(http.StatusForbidden, Response{
							Status:  false,
							Code:    ErrCodeUnregisteredActor,
							Message: fmt.Sprintf("transaction rejected: %d actor(s) not registered as a user, agent or tool", len(unknown)),
							Data:    gin.H{"unregisteredDIDs": unknown},
						})
						return
					}
					// Stash what this call wrote so the /tx response hook can either
					// roll it back (status=false) or track it under the response's
					// result.id for a possible /signature-time rollback. Harmless on
					// non-/tx paths — only captureTxResponse (path-gated) reads it.
					branch, wfErr := h.handleIntentWorkflow(nftInfo, data)
					if wfErr == nil && branch != nil {
						log.Printf("[provenance] tx: captured intent_id=%s inserted=%d renamed=%d, stashing in context",
							branch.IntentID, len(branch.InsertedIDs), len(branch.Renamed))
						r = r.WithContext(context.WithValue(r.Context(), ctxIntentIDKey, branch))
					} else {
						log.Printf("[provenance] tx: FAILED to capture intent workflow wfErr=%v", wfErr)
					}
				}
			}
		}

		// /rubix/v1/signature carries the /tx provenance id in its request body; stash
		// it so the response hook knows which provenance rows to update.
		if r.URL.Path == rubixSignaturePath {
			var sigReq signatureRequest
			if jsonErr := json.Unmarshal(bodyBytes, &sigReq); jsonErr == nil && sigReq.ID != "" {
				log.Printf("[provenance] signature: captured request id=%s, stashing in context", sigReq.ID)
				r = r.WithContext(context.WithValue(r.Context(), ctxSignatureIDKey, sigReq.ID))
			} else {
				log.Printf("[provenance] signature: FAILED to capture request id jsonErr=%v sigReq.ID=%q body=%s", jsonErr, sigReq.ID, string(bodyBytes))
			}
		}
	}

	h.proxy.ServeHTTP(w, r)
}

// captureRubixResponse is the proxy ModifyResponse hook. It extracts blockchain
// transaction provenance from the /tx and /signature responses. It must never return
// an error: a capture failure is logged and the response passes through untouched.
func (h *Handler) captureRubixResponse(resp *http.Response) error {
	switch resp.Request.URL.Path {
	case rubixTxPath:
		h.captureTxResponse(resp)
	case rubixSignaturePath:
		h.captureSignatureResponse(resp)
	}
	return nil
}

// readAndRestoreBody fully reads resp.Body (so we can parse it) and puts an equivalent
// reader back so the client still receives the untouched response.
func readAndRestoreBody(resp *http.Response) ([]byte, error) {
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return body, nil
}

// captureTxResponse handles POST /rubix/v1/tx: on success it records what this
// call wrote under the response's result.id, so a later /signature failure can
// find and roll it back; on failure (status=false) it rolls those rows back
// immediately, since there will be no /signature call to do it later.
func (h *Handler) captureTxResponse(resp *http.Response) {
	branch, _ := resp.Request.Context().Value(ctxIntentIDKey).(*branchWriteResult)
	if branch == nil {
		log.Printf("[provenance] tx: no branch result in context, skipping (not an intent-workflow tx we're tracking)")
		return
	}
	intentID := branch.IntentID

	// Only status=true with a result.id can ever be signed. Anything else —
	// status=false, an HTTP error, a body that isn't JSON (e.g. an HTML error
	// page), no result.id — means this txn will never be confirmed, so what it
	// wrote is rolled back now instead of lingering as a finished workflow.
	body, err := readAndRestoreBody(resp)
	if err != nil {
		h.rollbackTxBranch(branch, fmt.Sprintf("read body failed: %v", err))
		return
	}
	var txResp txResponse
	if err := json.Unmarshal(body, &txResp); err != nil {
		h.rollbackTxBranch(branch, fmt.Sprintf("HTTP %d, body is not JSON: %v", resp.StatusCode, err))
		return
	}
	if !txResp.Status {
		h.rollbackTxBranch(branch, fmt.Sprintf("HTTP %d, status=false: %s", resp.StatusCode, txResp.Message))
		return
	}
	if txResp.Result.ID == "" {
		h.rollbackTxBranch(branch, fmt.Sprintf("HTTP %d, status=true but no result.id", resp.StatusCode))
		return
	}
	if branch.isEmpty() {
		log.Printf("[provenance] tx: intent_id=%s fully duplicate replay, not tracking req_id=%s", intentID, txResp.Result.ID)
		return
	}
	if err := h.db.InsertPendingBranch(txResp.Result.ID, intentID, branch.InsertedIDs, branch.InsertedKeys, branch.Renamed); err != nil {
		log.Printf("[provenance] tx: track pending branch failed intent_id=%s req_id=%s: %v", intentID, txResp.Result.ID, err)
		return
	}
	log.Printf("[provenance] tx: pending branch tracked ok intent_id=%s req_id=%s", intentID, txResp.Result.ID)
}

// rollbackTxBranch removes what an intent txn wrote when its /tx call failed.
func (h *Handler) rollbackTxBranch(branch *branchWriteResult, reason string) {
	if branch.isEmpty() {
		log.Printf("[provenance] tx: failed (%s) intent_id=%s but it was a fully duplicate replay — nothing to roll back", reason, branch.IntentID)
		return
	}
	interactionsDeleted, intentsDeleted, err := h.db.RollbackBranch(branch.IntentID, branch.InsertedKeys, branch.InsertedIDs)
	if err != nil {
		log.Printf("[provenance] tx: failed (%s), rollback failed intent_id=%s: %v", reason, branch.IntentID, err)
		return
	}
	log.Printf("[provenance] tx: failed (%s), rolled back intent_id=%s interactions_deleted=%d intents_deleted=%d",
		reason, branch.IntentID, interactionsDeleted, intentsDeleted)
}

// proxyError answers a request the Rubix node never responded to (connection
// refused or dropped). An intent txn's rows are rolled back first: with no
// result.id it can never be signed.
func (h *Handler) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("[proxy] %s %s: node error: %v", r.Method, r.URL.Path, err)
	if branch, _ := r.Context().Value(ctxIntentIDKey).(*branchWriteResult); branch != nil && r.URL.Path == rubixTxPath {
		h.rollbackTxBranch(branch, fmt.Sprintf("node unreachable: %v", err))
	}
	w.WriteHeader(http.StatusBadGateway)
}

// captureSignatureResponse handles POST /rubix/v1/signature: success just
// stops tracking the txn (the rows were already correct from insert time —
// intent_id is the nftId, not this txn's transactionID, so there's nothing to
// rewrite); failure rolls back whatever this txn wrote.
func (h *Handler) captureSignatureResponse(resp *http.Response) {
	reqID, _ := resp.Request.Context().Value(ctxSignatureIDKey).(string)
	if reqID == "" {
		log.Printf("[provenance] signature: no request id in context, skipping (request body id capture failed above?)")
		return
	}
	log.Printf("[provenance] signature: received hook req_id=%s", reqID)

	body, err := readAndRestoreBody(resp)
	if err != nil {
		log.Printf("[provenance] signature: read body failed id=%s: %v", reqID, err)
		return
	}

	var sigResp signatureResponse
	if err := json.Unmarshal(body, &sigResp); err != nil {
		log.Printf("[provenance] signature: parse failed id=%s: %v", reqID, err)
		return
	}
	if !sigResp.Status {
		log.Printf("[provenance] signature: status=false id=%s, rolling back", reqID)
		h.rollbackFailedProvenance(reqID, "status=false")
		return
	}
	if len(sigResp.Result.MintedNFTChildren) == 0 {
		log.Printf("[provenance] signature: no mintedNFTChildren req_id=%s, rolling back", reqID)
		h.rollbackFailedProvenance(reqID, "no mintedNFTChildren")
		return
	}

	childNFTId := sigResp.Result.MintedNFTChildren[0].ChildNFTId
	transactionID := sigResp.Result.TransactionID

	if childNFTId == "" {
		log.Printf("[provenance] signature: empty childNFTId req_id=%s, rolling back", reqID)
		h.rollbackFailedProvenance(reqID, "empty childNFTId")
		return
	}
	if transactionID == "" {
		log.Printf("[provenance] signature: empty transactionID req_id=%s, rolling back", reqID)
		h.rollbackFailedProvenance(reqID, "empty transactionID")
		return
	}

	// Confirmed: stop tracking the txn. A pending row left behind would later
	// be handed hops by other branches' rollbacks and never be resolved, so a
	// transient DB error gets a couple of retries.
	var err2 error
	for attempt, wait := range []time.Duration{0, 50 * time.Millisecond, 250 * time.Millisecond} {
		time.Sleep(wait)
		if err2 = h.db.DeletePendingBranch(reqID); err2 == nil {
			break
		}
		log.Printf("[provenance] signature: clearing pending branch failed req_id=%s attempt=%d: %v", reqID, attempt+1, err2)
	}
	if err2 != nil {
		log.Printf("[provenance] signature: confirmed req_id=%s transactionID=%s but its pending_branches row could not be cleared and is left stale: %v", reqID, transactionID, err2)
		return
	}
	log.Printf("[provenance] signature: confirmed ok req_id=%s transactionID=%s childNFTId=%s", reqID, transactionID, childNFTId)
}

// rollbackFailedProvenance rolls back exactly the rows tracked under reqID —
// called wherever /rubix/v1/signature makes it clear this txn will never be
// confirmed, so nothing lingers looking like a normal, successful branch.
func (h *Handler) rollbackFailedProvenance(reqID, reason string) {
	interactionsDeleted, intentsDeleted, found, err := h.db.RollbackPendingBranch(reqID)
	if err != nil {
		log.Printf("[provenance] signature: rollback failed req_id=%s reason=%q: %v", reqID, reason, err)
		return
	}
	if !found {
		// Nothing was ever tracked under this reqID — either the /tx hook never
		// ran for it, or this rollback fired twice (DeletePendingBranch/
		// RollbackPendingBranch already removed the row the first time).
		log.Printf("[provenance] signature: WARNING rollback req_id=%s matched no pending branch — nothing was tracked under this req_id", reqID)
		return
	}
	log.Printf("[provenance] signature: rollback complete req_id=%s reason=%q interactions_deleted=%d intents_deleted=%d",
		reqID, reason, interactionsDeleted, intentsDeleted)
}

func (h *Handler) handleAgentNFT(nftInfo NFTInfo) error {
	log.Printf("[agentNFT] received nft_id=%s", nftInfo.NFTId)
	data, err := parseAgentNFT(nftInfo.Data)
	if err != nil {
		return err
	}
	deployer := data.AgentMetadata.Deployer
	if deployer == "" {
		return fmt.Errorf("handleAgentNFT: missing deployer in nft_id=%s", nftInfo.NFTId)
	}
	orgID := data.AgentMetadata.OrgID
	if orgID == "" {
		return fmt.Errorf("handleAgentNFT: missing org_id in nft_id=%s", nftInfo.NFTId)
	}
	agentName := data.AgentMetadata.AgentName
	if agentName == "" {
		return fmt.Errorf("handleAgentNFT: missing agent_name in nft_id=%s", nftInfo.NFTId)
	}

	return h.db.UpsertAgentFromNFT(nftInfo.NFTId, data.AgentDID, deployer, orgID, data.Policy, agentName)
}

// handleIntentWorkflow stores the intent-workflow interactions and returns
// what this call wrote (intent id plus inserted/relabeled interaction ids) so
// the caller can correlate the /tx response for provenance and roll back
// precisely this call's contribution if the txn ultimately fails.
// data must already have passed validateIntentWorkflow (non-empty id, every
// envelope signed).
func (h *Handler) handleIntentWorkflow(nftInfo NFTInfo, data *intentWorkflowData) (*branchWriteResult, error) {
	// intent_id is the workflow's nft/content id (data.id) — the same value
	// across every txn belonging to this logical intent, including ones that
	// share a common hop prefix and then branch.
	intentID := data.Id
	orgID := h.orgID

	// All envelope nodes sorted oldest→newest.
	allEnvelopes := collectAllEnvelopes(data.Envelope)
	// Initiator is always the root (base, no-parent) envelope's From — the entity
	// that actually kicked off the chain — not the NFT payload's initiator field.
	// Found by walking to the envelope with no ParentEnvelope, not by assuming
	// allEnvelopes[0] is it: envelopes minted back-to-back can share the same
	// second-resolution epoch, and sort.Slice is unstable, so an epoch tie can put
	// a different envelope at index 0 (seen in practice: a delegate envelope tied
	// with the actual root and won the sort).
	var rootEnvelope *workflowEnvelope
	for _, e := range allEnvelopes {
		if len(e.ParentEnvelope) == 0 {
			rootEnvelope = e
			break
		}
	}
	if rootEnvelope == nil {
		// Defensive fallback — shouldn't happen since collectAllEnvelopes always
		// terminates at nodes with no parents.
		rootEnvelope = allEnvelopes[0]
	}
	initiatorDID := rootEnvelope.From
	initiatorName := h.resolveActorName(initiatorDID, "")
	// Executor is the NFT payload's initiator (the entity that submitted the
	// transaction) — distinct from initiatorDID. Used to close the provenance
	// line back to whoever actually submitted the tx.
	executor := nftInfo.Initiator
	if executor == "" {
		executor = initiatorName
	}
	if executor == "" {
		executor = initiatorDID
	}

	// ── Store a threat row per threat-signalling envelope ─────────────────────
	hashToThreatID := map[string]string{} // envelope hash → threat ID, for linking interactions
	// Guard/CBAC envelopes carry an interaction hash as their payload, not
	// text; their hops show the resolved reason instead (keyed by signature,
	// which every envelope has).
	guardMessageBySig := map[string]string{}
	for idx, env := range allEnvelopes {
		msg := extractPayloadText(env.Payload)
		threat := isTxnThreatCode(env.Code)

		// threats.interaction_id is keyed by the envelope's own hash rather
		// than idx: idx is only this call's local position in its own DAG
		// walk, and since intent_id is shared across every txn/branch of one
		// nftId, two different txns' envelopes can land on the same idx. A
		// hash-based id is stable and collision-free across calls.
		blockIDSuffix := env.Hash
		if blockIDSuffix == "" {
			blockIDSuffix = fmt.Sprintf("idx%d", idx)
		}
		blockID := fmt.Sprintf("%s-block-%s", intentID, blockIDSuffix)

		// If this envelope signals a threat, resolve the message and store it.
		if threat {
			var threatMsg string
			if cbacGuardCodes[env.Code] {
				// Guard/CBAC codes — the envelope's payload (msg, above) carries the
				// interaction hash for this decision, not env.Hash (that's the
				// envelope's own signature hash and doesn't match
				// cbac-decisions.interaction_hash). Fetch the specific reason. If
				// this comes back empty, fall straight through to the generic
				// seeded title below — msg here is a hash, not text, so it must
				// never be used as the displayed message.
				if msg != "" {
					threatMsg = h.fetchCbacDecisionReason(msg)
				}
			} else {
				// Non-guard codes (1001 whitelist, 2xxx COCA, 4001 MCP tool exec,
				// etc.) — the envelope's own payload already carries the specific
				// message for these (e.g. "Agent ... not whitelisted in Admin
				// server"), same text as what's stored as the interaction's message.
				threatMsg = msg
			}
			if threatMsg == "" {
				// Last resort — payload had no usable text either, fall back to
				// the code's error_code.json title (Unknown's for an untracked
				// code) so the field isn't blank.
				if rec, err := h.threatCodeInfo(env.Code); err == nil {
					threatMsg = rec.Title
				} else {
					log.Printf("[intentWorkflow] threat code %d lookup: %v", env.Code, err)
				}
			}
			if cbacGuardCodes[env.Code] {
				if threatMsg == "" {
					threatMsg = fmt.Sprintf("Threat code %d", env.Code)
				}
				guardMessageBySig[env.Signature] = threatMsg
			}
			// The DAG can legitimately contain two distinct envelope objects that
			// carry the same hash (e.g. the same signed message reachable via two
			// converging branches) — collectAllEnvelopes only dedupes by pointer
			// identity, not content. Downstream, extractInteractionsFromEnvelopes'
			// hash-based dedup collapses those into a single interaction, which
			// then links to only one threatID. Without this guard, the earlier
			// duplicate's threat row is stored too but never referenced by any
			// interaction — an orphaned row that inflates threat-count queries
			// that scan the threats table directly instead of joining through
			// new_interactions (e.g. GetTopThreats).
			if env.Hash != "" && hashToThreatID[env.Hash] != "" {
				log.Printf("[intentWorkflow] skipping duplicate threat idx=%d code=%d hash=%s (already recorded)", idx, env.Code, env.Hash)
			} else {
				threatID := fmt.Sprintf("%s-threat-%s", intentID, blockIDSuffix)
				if err := h.db.StoreThreat(threatID, intentID, blockID, env.Code, threatMsg, time.Unix(env.Epoch, 0).UTC()); err != nil {
					log.Printf("[intentWorkflow] StoreThreat idx=%d code=%d: %v", idx, env.Code, err)
				} else {
					log.Printf("[intentWorkflow] threat stored idx=%d code=%d msg=%q", idx, env.Code, threatMsg)
					if env.Hash != "" {
						hashToThreatID[env.Hash] = threatID
					}
				}
			}
		}
	}

	// ── Extract interactions from DAG edges ──────────────────────────────────
	rawInteractions := extractInteractionsFromEnvelopes(data.Envelope, initiatorDID, executor)

	// Deduplicate: drop only when signature + to are identical — the same
	// hop identity resolveBranchIDs matches on.
	type dedupKey struct{ signature, to string }
	seenKey := map[dedupKey]bool{}
	interactions := rawInteractions[:0]
	for _, ix := range rawInteractions {
		k := dedupKey{ix.Signature, ix.ToDID}
		if ix.Signature != "" && seenKey[k] {
			log.Printf("[intentWorkflow] dropping duplicate signature=%s from=%s to=%s", ix.Signature, ix.FromDID, ix.ToDID)
			continue
		}
		if ix.Signature != "" {
			seenKey[k] = true
		}
		interactions = append(interactions, ix)
	}

	// Guard hops display the resolved reason, never the raw hash payload.
	for i, ix := range interactions {
		if msg, ok := guardMessageBySig[ix.Signature]; ok {
			interactions[i].Message = msg
		}
	}

	// Resolve display names.
	for i, ix := range interactions {
		interactions[i].FromName = h.resolveActorName(ix.FromDID, ix.FromName)
		interactions[i].ToName = h.resolveActorName(ix.ToDID, ix.ToName)
	}

	log.Printf("[intentWorkflow] parsed ok — dag_envelopes=%d interactions=%d initiator=%s intentID=%s orgID=%s",
		len(allEnvelopes), len(interactions), initiatorDID, intentID, orgID)

	// ── Work out what's actually new in this txn ─────────────────────────────
	// intent_id is now shared across every txn/branch of one nftId, so a
	// second (or later) txn for the same intent may repeat a shared hop
	// prefix verbatim before diverging — resolveBranchIDs compares this txn's
	// hop sequence against what's already stored and decides: nothing new
	// (fully duplicate replay), a plain trunk extension, or a genuine fork
	// (optionally relabeling the existing trunk tail into branch "a" the
	// first time a fork is discovered at a given position).
	//
	// Everything from reading the existing hops through saving the intent row
	// runs in one transaction holding this intent's advisory lock. Without it,
	// two txns of the same nftId arriving close together (parallel agent
	// branches) both read "no hops yet", both mint "<id>-1..N", and the
	// second's rows are silently dropped by ON CONFLICT DO NOTHING — leaving
	// one straight line instead of a fork. With it, the later txn waits, then
	// sees the earlier one's rows and resolves a proper branch.
	var (
		branch            *branchWriteResult
		toolContacts      [][2]string // (tool, agent) pairs, applied after commit
		threatDetected    bool
		flowType          string
		allInteractionIDs []string
		insertedCount     int
	)
	err := h.db.WithIntentLock(intentID, func(tx *db.IntentTx) error {
		existingHops, err := tx.GetIntentHops(intentID)
		if err != nil {
			return fmt.Errorf("GetIntentHops: %v", err)
		}
		isNewIntent := len(existingHops) == 0
		assignment := resolveBranchIDs(intentID, existingHops, interactions)

		for _, r := range assignment.Renamed {
			if err := tx.RenameInteractionID(r.From, r.To); err != nil {
				return fmt.Errorf("RenameInteractionID %s->%s: %v", r.From, r.To, err)
			}
			log.Printf("[intentWorkflow] relabeled trunk row into branch %s -> %s", r.From, r.To)
		}

		// ── Store only the newly-discovered interactions ─────────────────────
		for i, iid := range assignment.InsertIDs {
			ix := interactions[assignment.FirstNew+i]
			if ix.Threat {
				threatDetected = true
			}
			eventTime := time.Unix(ix.Epoch, 0).UTC()
			threatID := hashToThreatID[ix.Hash]
			if err := tx.StoreNewInteraction(
				iid, ix.FromDID, ix.FromName, ix.ToDID, ix.ToName, ix.Type, "", ix.Threat, intentID, orgID, ix.Message, ix.Signature, ix.Hash, threatID, ix.RawData, eventTime,
			); err != nil {
				return fmt.Errorf("StoreNewInteraction: %v", err)
			}
			log.Printf("[intentWorkflow] interaction id=%s from=%s to=%s type=%s threat=%v", iid, ix.FromDID, ix.ToDID, ix.Type, ix.Threat)

			// If this interaction's target is a registered tool, record (afte

			if h.db.IsNewTool(ix.ToDID) && !h.db.IsNewTool(ix.FromDID) {
				toolContacts = append(toolContacts, [2]string{ix.ToDID, ix.FromDID})
			}
		}

		branch = &branchWriteResult{IntentID: intentID, InsertedIDs: assignment.InsertIDs, Renamed: assignment.Renamed}
		for i := range assignment.InsertIDs {
			ix := interactions[assignment.FirstNew+i]
			branch.InsertedKeys = append(branch.InsertedKeys, db.HopKey{Signature: ix.Signature, To: ix.ToDID})
		}
		if branch.isEmpty() {
			return nil
		}

		// ── Store/merge the intent row ───────────────────────────────────────
		// interaction_ids reflects every hop stored for this intent across
		// every branch — existing rows (with any rename applied) plus what
		// this call just inserted — not just this txn's own contribution.
		renameMap := make(map[string]string, len(assignment.Renamed))
		for _, r := range assignment.Renamed {
			renameMap[r.From] = r.To
		}
		allInteractionIDs = make([]string, 0, len(existingHops)+len(assignment.InsertIDs))
		for _, row := range existingHops {
			id := row.InteractionID
			if newID, ok := renameMap[id]; ok {
				id = newID
			}
			allInteractionIDs = append(allInteractionIDs, id)
		}
		allInteractionIDs = append(allInteractionIDs, assignment.InsertIDs...)
		insertedCount = len(assignment.InsertIDs)

		flowType = detectFlowTypeFromExtracts(interactions)
		if isNewIntent {
			if err := tx.StoreIntent(intentID, initiatorDID, initiatorName, orgID, flowType, executor, len(allEnvelopes), threatDetected, allInteractionIDs); err != nil {
				return fmt.Errorf("intent save: %v", err)
			}
		} else {
			if err := tx.MergeIntentBranch(intentID, len(allEnvelopes), threatDetected, allInteractionIDs); err != nil {
				return fmt.Errorf("intent merge: %v", err)
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("[intentWorkflow] intent_id=%s: branch write failed, rolled back: %v", intentID, err)
		return nil, fmt.Errorf("handleIntentWorkflow: %v", err)
	}

	for _, tc := range toolContacts {
		if err := h.db.AddAgentToToolList(tc[0], tc[1]); err != nil {
			log.Printf("[intentWorkflow] AddAgentToToolList tool=%s agent=%s: %v", tc[0], tc[1], err)
		}
	}

	// Server_out evidence for these hops usually arrived before them, when
	// there was no intent to record it against. Record it now.
	if branch != nil {
		signatures := make([]string, 0, len(branch.InsertedKeys))
		for _, k := range branch.InsertedKeys {
			if k.Signature == "" {
				continue
			}
			signatures = append(signatures, k.Signature)
			if n, err := h.db.RecordResourcesForRequest(k.Signature); err != nil {
				log.Printf("[resources] intent=%s signature=%s FAILED: %v", intentID, k.Signature, err)
			} else if n > 0 {
				log.Printf("[resources] intent=%s signature=%s recorded %d access(es)", intentID, k.Signature, n)
			}
		}
		// Same for warnings: evidence that arrived first is only matched now.
		if len(signatures) > 0 {
			h.recomputeWarnings(signatures, "", "")
		}
	}

	if branch.isEmpty() {
		log.Printf("[intentWorkflow] intent_id=%s: this txn was a fully duplicate replay of hops already stored, nothing new to save", intentID)
		return branch, nil
	}
	log.Printf("[intentWorkflow] saved intent_id=%s new_interactions=%d total_interactions=%d threat=%v flowType=%s",
		intentID, insertedCount, len(allInteractionIDs), threatDetected, flowType)
	return branch, nil
}

// userLoginData is the body a successful org-user login returns, shared by
// password login (/login) and OTP login (/login/verify-otp).
func userLoginData(user *db.OrgUserRecord) gin.H {
	return gin.H{
		"did":               user.DID,
		"email":             user.Email,
		"org_id":            user.OrganizationID,
		"api_key":           user.APIKey,
		"nft_id":            user.NFTID,
		"is_admin":          false,
		"agent_access_list": user.AgentAccessList,
	}
}

func (h *Handler) Login(c *gin.Context) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Email == "" || req.Password == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "email and password are required"})
		return
	}

	user, err := h.db.GetOrgUserByEmail(req.Email)
	log.Printf("[Login] GetOrgUserByEmail email=%q found=%v err=%v", req.Email, err == nil, err)
	if err == nil {
		log.Printf("[Login] user did=%q orgID=%q hasPasswordHash=%v", user.DID, user.OrganizationID, user.PasswordHash != "")
		if user.PasswordHash == "" || bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)) != nil {
			log.Printf("[Login] password mismatch for user email=%q", req.Email)
			c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid credentials"})
			return
		}
		log.Printf("[Login] user login success email=%q did=%q", req.Email, user.DID)
		if err := h.startSession(c, db.SessionAccountUser, user.Email); err != nil {
			log.Printf("[Login] create session failed email=%q err=%v", req.Email, err)
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to create session"})
			return
		}
		c.JSON(http.StatusOK, Response{Status: true, Data: userLoginData(user)})
		return
	}

	// Org users only. Admin passwords live on the admin server, so admins
	// sign in through /admin-login; the new_admins.password copy is stale.
	// Wrong credentials are 400, not 401: the dashboard reads 401 as
	// "session expired" and would hide this message.
	c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid credentials"})
}

func (h *Handler) RegisterAdminMiddleware(c *gin.Context) {
	var req struct {
		DID   string `json:"did"`
		OrgID string `json:"org_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.DID == "" || req.OrgID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "did and org_id are required"})
		return
	}

	if err := h.db.StoreAdmin(req.DID, req.OrgID, "", ""); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to register admin: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"did": req.DID, "org_id": req.OrgID}})
}

func (h *Handler) CreateUser(c *gin.Context) {
	if !c.GetBool(CtxIsAdmin) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "admin access required"})
		return
	}

	var req struct {
		DID      string `json:"did"`
		Name     string `json:"name"`
		Email    string `json:"email"`
		Password string `json:"password"`
		OrgID    string `json:"orgID"`
	}

	if err := c.ShouldBindJSON(&req); err != nil || req.DID == "" || req.Email == "" || req.Password == "" || req.OrgID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "did, email, password and orgID are required"})
		return
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to hash password"})
		return
	}

	if err := h.db.StoreOrgUser(req.OrgID, req.Name, req.Email, string(passwordHash)); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to create user: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{
		"did":   req.DID,
		"name":  req.Name,
		"email": req.Email,
		"orgID": req.OrgID,
	}})
}

func (h *Handler) CreateAdmin(c *gin.Context) {

	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
		OrgID    string `json:"orgID"`
		OTP      string `json:"otp"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Username == "" || req.Email == "" || req.Password == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "username, email and password are required"})
		return
	}
	if req.OrgID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "orgID is required"})
		return
	}
	if req.OTP == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "otp is required"})
		return
	}
	if !h.verifyOTP(req.Email, req.OTP) {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid or expired OTP"})
		return
	}

	// Call external agent service to register admin and get DID.
	log.Printf("[CreateAdmin] calling agent service username=%q orgID=%q email=%q", req.Username, req.OrgID, req.Email)
	did, err := h.callRegisterAdmin(req.Username, req.OrgID, req.Email, req.Password)
	if err != nil {
		log.Printf("[CreateAdmin] agent service error: %v", err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("agent service error: %v", err)})
		return
	}
	log.Printf("[CreateAdmin] agent service returned did=%q", did)

	// The password went to the admin server only; no local copy is kept.
	apiKey := uuid.New().String()
	if err := h.db.StoreAdmin(did, req.OrgID, apiKey, req.Email); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to store admin: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{
		"did":    did,
		"email":  req.Email,
		"orgID":  req.OrgID,
		"apiKey": apiKey,
	}})
}

func (h *Handler) UserProfile(c *gin.Context) {
	email := c.GetString(CtxEmail)
	if email == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing auth context"})
		return
	}
	profile, err := h.db.GetUserProfile(email)
	if err != nil {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "user not found"})
		return
	}
	c.JSON(http.StatusOK, Response{Status: true, Data: profile})
}

func (h *Handler) AdminProfile(c *gin.Context) {
	did := c.GetString(CtxDID)
	if did == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing auth context"})
		return
	}
	profile, err := h.db.GetAdminProfile(did)
	if err != nil {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "admin not found"})
		return
	}
	c.JSON(http.StatusOK, Response{Status: true, Data: profile})
}

func (h *Handler) GlobalStats(c *gin.Context) {
	stats, err := h.db.GetGlobalStats()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: err.Error()})
		return
	}
	c.JSON(http.StatusOK, Response{Status: true, Data: stats})
}

func (h *Handler) HomeMetrics(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	isAdmin := c.GetBool(CtxIsAdmin)
	userDID := c.GetString(CtxDID)
	log.Printf("[HomeMetrics v2-started-at-fix] isAdmin=%v userDID=%q orgID=%q", isAdmin, userDID, orgID)

	var metrics *db.OrgMetrics
	var agents []*db.AgentVolumeRecord
	var unacknowledgedTotal int
	var err error

	if isAdmin {
		metrics, err = h.db.GetOrgMetrics(orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch metrics: %v", err)})
			return
		}
		unacknowledgedTotal, err = h.db.CountUnacknowledgedThreatIntentsByOrg(orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count unacknowledged intents: %v", err)})
			return
		}
		agents, err = h.db.GetTopAgentsByOrg(orgID, 5, 0)
	} else {
		metrics, err = h.db.GetUserMetrics(userDID, orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch metrics: %v", err)})
			return
		}
		unacknowledgedTotal, err = h.db.CountUnacknowledgedThreatIntentsByUser(userDID, orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count unacknowledged intents: %v", err)})
			return
		}
		agents, err = h.db.GetTopAgentsByUser(userDID, orgID, 5, 0)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch agents: %v", err)})
		return
	}

	agentList := make([]gin.H, 0, len(agents))
	for _, a := range agents {
		agentList = append(agentList, gin.H{
			"agentName":         a.AgentName,
			"agentID":           a.AgentDID,
			"totalInteractions": a.TotalInteractions,
			"totalThreats":      a.TotalThreats,
		})
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"agentCount":                 metrics.AgentCount,
			"intentCount":                metrics.IntentCount,
			"interactionsCount":          metrics.InteractionsCount,
			"threatCount":                metrics.ThreatCount,
			"appCount":                   metrics.AppCount,
			"agentCount24hChange":        metrics.AgentCount24hChange,
			"intentCount24hChange":       metrics.IntentCount24hChange,
			"interactionsCount24hChange": metrics.InteractionsCount24hChange,
			"threatCount24hChange":       metrics.ThreatCount24hChange,
			"appCount24hChange":          metrics.AppCount24hChange,
			"agentList":                  agentList,
			"flowEnabled":                metrics.AgentCount > 0,
			"unacknowledgedTotal":        unacknowledgedTotal,
		},
	})
}

func (h *Handler) InteractionsList(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	isAdmin := c.GetBool(CtxIsAdmin)
	userDID := c.GetString(CtxDID)
	intentID := c.Query("intentID")

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	var total int
	var interactions []*db.InteractionRecord
	var err error

	if intentID != "" {
		// The queries below already filter by org; this adds the per-user check.
		if !h.authorizeIntent(c, intentID, orgID) {
			return
		}
		total, err = h.db.CountInteractionsByOrgAndIntent(orgID, intentID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count interactions: %v", err)})
			return
		}
		interactions, err = h.db.GetInteractionsByOrgAndIntent(orgID, intentID, pageSize, offset)
	} else if isAdmin {
		total, err = h.db.CountInteractionsByOrg(orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count interactions: %v", err)})
			return
		}
		interactions, err = h.db.GetInteractionsByOrg(orgID, pageSize, offset)
	} else {
		total, err = h.db.CountInteractionsByUser(c.Request.Context(), userDID, orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count interactions: %v", err)})
			return
		}
		interactions, err = h.db.GetInteractionsByUser(c.Request.Context(), userDID, orgID, pageSize, offset)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch interactions: %v", err)})
		return
	}

	list := make([]gin.H, 0, len(interactions))
	for _, i := range interactions {
		list = append(list, gin.H{
			"interactionID": i.InteractionID,
			"from":          i.From,
			"fromName":      i.FromName,
			"to":            i.To,
			"toName":        i.ToName,
			"type":          i.Type,
			"direction":     i.Direction,
			"threat":        i.Threat,
			"threatID":      i.ThreatID,
			"warnings":      h.warningsJSON(i.WarningCodes),
			"intentID":      i.IntentID,
			"time":          i.Time,
			"message":       i.Message,
		})
	}

	totalPages := (total + pageSize - 1) / pageSize

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"interactionList": list,
			"total":           total,
			"page":            page,
			"pageSize":        pageSize,
			"totalPages":      totalPages,
		},
	})
}

func (h *Handler) ThreatsList(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	isAdmin := c.GetBool(CtxIsAdmin)
	userDID := c.GetString(CtxDID)

	var total int
	var threats []*db.InteractionRecord
	var err error

	if isAdmin {
		total, err = h.db.CountThreatsByOrg(orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count threats: %v", err)})
			return
		}
		threats, err = h.db.GetThreatsByOrg(orgID, pageSize, offset)
	} else {
		total, err = h.db.CountThreatsByUser(c.Request.Context(), userDID, orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count threats: %v", err)})
			return
		}
		threats, err = h.db.GetThreatsByUser(c.Request.Context(), userDID, orgID, pageSize, offset)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch threats: %v", err)})
		return
	}

	list := make([]gin.H, 0, len(threats))
	for _, t := range threats {
		list = append(list, gin.H{
			"interactionID": t.InteractionID,
			"from":          t.From,
			"fromName":      t.FromName,
			"to":            t.To,
			"toName":        t.ToName,
			"type":          t.Type,
			"direction":     t.Direction,
			"threat":        t.Threat,
			"threatID":      t.ThreatID,
			"warnings":      h.warningsJSON(t.WarningCodes),
			"threatCode":    t.ThreatCode,
			"threatTitle":   t.ThreatTitle,
			"intentID":      t.IntentID,
			"reviewStatus":  t.ReviewStatus,
			"time":          t.Time,
			"message":       t.Message,
		})
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"threatsList": list,
			"total":       total,
			"page":        page,
			"pageSize":    pageSize,
			"totalPages":  (total + pageSize - 1) / pageSize,
		},
	})
}

func (h *Handler) AgentsAppsMetrics(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	isAdmin := c.GetBool(CtxIsAdmin)
	userDID := c.GetString(CtxDID)

	var data *db.AgentsAppsMetrics
	var err error
	if isAdmin {
		data, err = h.db.GetAgentsAppsMetrics(orgID)
	} else {
		data, err = h.db.GetAgentsAppsMetricsByUser(userDID, orgID)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: err.Error()})
		return
	}

	type agentOut struct {
		Name              string `json:"name"`
		TotalInteractions int    `json:"totalInteractions"`
		TotalThreats      int    `json:"totalThreats"`
	}
	type appOut struct {
		Name              string `json:"name"`
		TotalInteractions int    `json:"totalInteractions"`
		TotalThreats      int    `json:"totalThreats"`
	}

	agents := make([]agentOut, 0, len(data.TopAgents))
	for _, a := range data.TopAgents {
		agents = append(agents, agentOut{
			Name:              a.AgentName,
			TotalInteractions: a.TotalInteractions,
			TotalThreats:      a.TotalThreats,
		})
	}
	apps := make([]appOut, 0, len(data.TopApps))
	for _, a := range data.TopApps {
		apps = append(apps, appOut{
			Name:              a.Name,
			TotalInteractions: a.TotalInteractions,
			TotalThreats:      a.TotalThreats,
		})
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"topAgents": agents,
			"topApps":   apps,
			"metrics": gin.H{
				"totalInteractions": data.TotalInteractions,
				"totalThreats":      data.TotalThreats,
				"totalAgents":       data.TotalAgents,
				"totalApps":         data.TotalApps,
				"avgReliability":    data.AvgReliability,
			},
		},
	})
}

func (h *Handler) Search(c *gin.Context) {
	q := strings.TrimSpace(c.Query("q"))
	if q == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "q is required"})
		return
	}

	orgID := c.GetString(CtxOrgID)
	results, err := h.db.Search(q, orgID, callerScope(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: err.Error()})
		return
	}

	type agentOut struct {
		DID   string `json:"did"`
		Name  string `json:"name"`
		OrgID string `json:"orgID"`
	}
	type appOut struct {
		DID  string `json:"did"`
		Name string `json:"name"`
	}
	type intentOut struct {
		IntentID       string  `json:"intentID"`
		FlowType       string  `json:"flowType"`
		Status         string  `json:"status"`
		ThreatDetected bool    `json:"threatDetected"`
		Warnings       []gin.H `json:"warnings"`
		StartedAt      string  `json:"startedAt"`
	}

	agents := make([]agentOut, 0, len(results.Agents))
	for _, a := range results.Agents {
		agents = append(agents, agentOut{DID: a.DID, Name: a.Name, OrgID: a.OrgID})
	}
	apps := make([]appOut, 0, len(results.Apps))
	for _, a := range results.Apps {
		apps = append(apps, appOut{DID: a.DID, Name: a.Name})
	}
	intentIDs := make([]string, 0, len(results.Intents))
	for _, i := range results.Intents {
		intentIDs = append(intentIDs, i.IntentID)
	}
	warnings := h.intentWarnings(intentIDs)
	intents := make([]intentOut, 0, len(results.Intents))
	for _, i := range results.Intents {
		intents = append(intents, intentOut{
			IntentID:       i.IntentID,
			FlowType:       i.FlowType,
			Status:         i.Status,
			ThreatDetected: i.ThreatDetected,
			Warnings:       warnings[i.IntentID],
			StartedAt:      i.StartedAt.UTC().Format("2006-01-02T15:04:05.000Z"),
		})
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"agents":  agents,
			"apps":    apps,
			"intents": intents,
		},
	})
}

func (h *Handler) InteractionSeries(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	rangeParam := c.DefaultQuery("range", "24h")
	if rangeParam != "24h" && rangeParam != "7d" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "range must be 24h or 7d"})
		return
	}

	buckets, err := h.db.GetInteractionSeries(orgID, rangeParam)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to fetch series"})
		return
	}

	safe := make([]int, len(buckets))
	threats := make([]int, len(buckets))
	for i, b := range buckets {
		safe[i] = b.Safe
		threats[i] = b.Threats
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"safe":    safe,
			"threats": threats,
		},
	})
}

func (h *Handler) TopThreatAgents(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	const pageSize = 5
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	total, err := h.db.CountTopThreatAgentsByOrg(orgID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count threat agents: %v", err)})
		return
	}

	agents, err := h.db.GetTopThreatAgentsByOrg(orgID, pageSize, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch threat agents: %v", err)})
		return
	}

	list := make([]gin.H, 0, len(agents))
	for _, a := range agents {
		list = append(list, gin.H{
			"agentDID":          a.AgentDID,
			"agentName":         a.AgentName,
			"totalInteractions": a.TotalInteractions,
			"totalThreats":      a.TotalThreats,
		})
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"agentsList": list,
			"total":      total,
			"page":       page,
			"pageSize":   pageSize,
			"totalPages": (total + pageSize - 1) / pageSize,
		},
	})
}

func (h *Handler) IntentList(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	// filter=threats: intents with at least one incident; filter=safe: none.
	// Applied before paging, so total and totalPages count the filtered set.
	filter, ok := db.ParseIntentFilter(c.Query("filter"))
	if !ok {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "filter must be threats, safe or all"})
		return
	}

	isAdmin := c.GetBool(CtxIsAdmin)
	userDID := c.GetString(CtxDID)
	ctx := c.Request.Context()

	log.Printf("[IntentList] isAdmin=%v userDID=%q orgID=%q page=%d filter=%q", isAdmin, userDID, orgID, page, filter)

	var counts db.IntentCounts
	var intents []*db.IntentRecord
	var err error

	if isAdmin {
		counts, err = h.db.IntentCountsByOrg(ctx, orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count intents: %v", err)})
			return
		}
		intents, err = h.db.GetIntentsByOrg(ctx, orgID, filter, pageSize, offset)
	} else {
		if userDID == "" {
			log.Printf("[IntentList] userDID is empty — user will see 0 intents")
		}
		counts, err = h.db.IntentCountsByUser(ctx, userDID, orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count intents: %v", err)})
			return
		}
		log.Printf("[IntentList] user query returned total=%d for userDID=%q orgID=%q", counts.All, userDID, orgID)
		intents, err = h.db.GetIntentsByUser(ctx, userDID, orgID, filter, pageSize, offset)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch intents: %v", err)})
		return
	}

	total := counts.Total(filter)
	filterName := string(filter)
	if filterName == "" {
		filterName = "all"
	}
	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"intentsList": h.buildIntentList(intents),
			"filter":      filterName,
			"total":       total,
			"page":        page,
			"pageSize":    pageSize,
			"totalPages":  (total + pageSize - 1) / pageSize,
			// Whole scope (org for an admin, the user's intents otherwise),
			// not affected by filter or page: tab badges and the
			// Incidents Flagged card.
			"counts": gin.H{
				"all":       counts.All,
				"threats":   counts.WithIncidents,
				"safe":      counts.All - counts.WithIncidents,
				"incidents": counts.Incidents,
			},
		},
	})
}

func (h *Handler) AgentMetrics(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	const pageSize = 5

	bestPage := 1
	if p, err := strconv.Atoi(c.Query("bestPage")); err == nil && p > 0 {
		bestPage = p
	}
	worstPage := 1
	if p, err := strconv.Atoi(c.Query("worstPage")); err == nil && p > 0 {
		worstPage = p
	}

	metrics, err := h.db.GetOrgMetrics(orgID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch metrics: %v", err)})
		return
	}

	bestAgents, err := h.db.GetTopAgentsByOrg(orgID, pageSize, (bestPage-1)*pageSize)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch best agents: %v", err)})
		return
	}

	worstAgents, err := h.db.GetBottomAgentsByOrg(orgID, pageSize, (worstPage-1)*pageSize)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch worst agents: %v", err)})
		return
	}

	toAgentList := func(agents []*db.AgentVolumeRecord) []gin.H {
		list := make([]gin.H, 0, len(agents))
		for _, a := range agents {
			list = append(list, gin.H{
				"agentName":         a.AgentName,
				"agentID":           a.AgentDID,
				"totalInteractions": a.TotalInteractions,
				"totalThreats":      a.TotalThreats,
			})
		}
		return list
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"agentCount":            metrics.AgentCount,
			"interactionCount":      metrics.InteractionsCount,
			"threatCount":           metrics.ThreatCount,
			"bestPerformingAgents":  toAgentList(bestAgents),
			"worstPerformingAgents": toAgentList(worstAgents),
			"bestPage":              bestPage,
			"worstPage":             worstPage,
			"pageSize":              pageSize,
		},
	})
}

func (h *Handler) AgentsList(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	isAdmin := c.GetBool(CtxIsAdmin)
	userDID := c.GetString(CtxDID)

	log.Printf("[AgentsList] isAdmin=%v userDID=%q orgID=%q", isAdmin, userDID, orgID)

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	var (
		total  int
		agents []*db.AgentDetailRecord
		err    error
	)

	if isAdmin {
		total, err = h.db.CountAgentsByOrg(orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count agents: %v", err)})
			return
		}
		agents, err = h.db.GetAgentsByOrg(orgID, pageSize, offset)
	} else {
		total, err = h.db.CountAgentsByUser(userDID, orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count agents: %v", err)})
			return
		}
		agents, err = h.db.GetAgentsByUser(userDID, orgID, pageSize, offset)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch agents: %v", err)})
		return
	}

	log.Printf("[AgentsList] total=%d returned=%d", total, len(agents))
	for _, a := range agents {
		log.Printf("[AgentsList] agent did=%q name=%q deployer=%q", a.AgentDID, a.AgentName, a.DeployerDID)
	}

	list := make([]gin.H, 0, len(agents))
	for _, a := range agents {
		list = append(list, gin.H{
			"agentID":           a.AgentDID,
			"agentName":         a.AgentName,
			"createdAt":         a.CreatedAt,
			"deployer":          a.DeployerDID,
			"policy":            a.Policy,
			"totalInteractions": a.TotalInteractions,
			"totalThreats":      a.TotalThreats,
			"score":             a.Score,
		})
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"agentsList": list,
			"total":      total,
			"page":       page,
			"pageSize":   pageSize,
			"totalPages": (total + pageSize - 1) / pageSize,
		},
	})
}

func (h *Handler) UsersList(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	total, err := h.db.CountUsersByOrg(orgID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count users: %v", err)})
		return
	}

	users, err := h.db.GetUsersByOrg(orgID, pageSize, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch users: %v", err)})
		return
	}

	list := make([]gin.H, 0, len(users))
	for _, u := range users {
		list = append(list, gin.H{
			"userID":           u.UserDID,
			"email":            u.Email, // pass to /user-info?email=
			"userName":         u.UserName,
			"createdAt":        u.CreatedAt,
			"totalIntents":     u.TotalIntents,
			"totalThreats":     u.TotalThreats,
			"accessAgentCount": u.AccessAgentCount,
		})
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"usersList":  list,
			"total":      total,
			"page":       page,
			"pageSize":   pageSize,
			"totalPages": (total + pageSize - 1) / pageSize,
		},
	})
}

func (h *Handler) AgentInteractions(c *gin.Context) {
	agentDID := c.Query("agentDID")
	if agentDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agentDID is required"})
		return
	}

	if !h.authorizeAgent(c, agentDID) {
		return
	}

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	total, err := h.db.CountInteractionsByAgent(agentDID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count interactions: %v", err)})
		return
	}

	interactions, err := h.db.GetInteractionsByAgent(agentDID, pageSize, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch interactions: %v", err)})
		return
	}

	list := make([]gin.H, 0, len(interactions))
	for _, i := range interactions {
		list = append(list, gin.H{
			"interactionID": i.InteractionID,
			"from":          i.From,
			"fromName":      i.FromName,
			"to":            i.To,
			"toName":        i.ToName,
			"type":          i.Type,
			"direction":     i.Direction,
			"threat":        i.Threat,
			"threatID":      i.ThreatID,
			"warnings":      h.warningsJSON(i.WarningCodes),
			"intentID":      i.IntentID,
			"time":          i.Time,
			"message":       i.Message,
		})
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"interactionsList": list,
			"total":            total,
			"page":             page,
			"pageSize":         pageSize,
			"totalPages":       (total + pageSize - 1) / pageSize,
		},
	})
}

func (h *Handler) AgentIntents(c *gin.Context) {
	agentDID := c.Query("agentDID")
	orgID := c.GetString(CtxOrgID)
	if agentDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agentDID is required"})
		return
	}

	if !h.authorizeAgent(c, agentDID) {
		return
	}

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	total, err := h.db.CountAgentIntents(agentDID, orgID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count intents: %v", err)})
		return
	}

	intents, err := h.db.GetAgentIntents(agentDID, orgID, pageSize, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch intents: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"intentsList": h.buildIntentList(intents),
			"total":       total,
			"page":        page,
			"pageSize":    pageSize,
			"totalPages":  (total + pageSize - 1) / pageSize,
		},
	})
}

func (h *Handler) UserIntents(c *gin.Context) {
	userDID := c.GetString(CtxDID)
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing auth context"})
		return
	}

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	total, err := h.db.CountIntentsByUser(c.Request.Context(), userDID, orgID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count intents: %v", err)})
		return
	}

	intents, err := h.db.GetIntentsByUser(c.Request.Context(), userDID, orgID, db.IntentFilterAll, pageSize, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch intents: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"intentsList": h.buildIntentList(intents),
			"total":       total,
			"page":        page,
			"pageSize":    pageSize,
			"totalPages":  (total + pageSize - 1) / pageSize,
		},
	})
}

func firstNWords(s string, n int) string {
	words := strings.Fields(s)
	if len(words) <= n {
		return s
	}
	return strings.Join(words[:n], " ") + "..."
}

func (h *Handler) buildIntentList(intents []*db.IntentRecord) []gin.H {
	ids := make([]string, 0, len(intents))
	for _, i := range intents {
		ids = append(ids, i.IntentID)
	}
	warnings := h.intentWarnings(ids)

	list := make([]gin.H, 0, len(intents))
	for _, i := range intents {
		entry := gin.H{
			"warnings":           warnings[i.IntentID],
			"intentID":           i.IntentID,
			"title":              firstNWords(i.Title, 5),
			"titleFull":          i.Title,
			"initiatorDID":       i.InitiatorDID,
			"initiatorName":      i.InitiatorName,
			"startedAt":          i.StartedAt,
			"status":             i.Status,
			"reviewStatus":       i.ReviewStatus,
			"threatDetected":     i.ThreatDetected,
			"flowType":           i.FlowType,
			"executor":           i.Executor,
			"chainDepth":         i.ChainDepth,
			"interactionsCount":  i.InteractionsCount,
			"agentsCount":        i.AgentsCount,
			"toolsCount":         i.ToolsCount,
			"appDIDs":            i.Apps.DIDs(),
			"apps":               orEmptyApps(i.Apps),
			"threatCount":        i.ThreatCount,
			"firstInteractionAt": i.FirstInteractionAt,
			"lastInteractionAt":  i.LastInteractionAt,
			"runtimeSeconds":     i.RuntimeSeconds,
		}
		if i.EndedAt != nil {
			entry["endedAt"] = i.EndedAt
		}
		list = append(list, entry)
	}
	return list
}

func (h *Handler) IntentDiagram(c *gin.Context) {
	intentID := c.Query("intentID")
	if intentID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "intentID is required"})
		return
	}

	intent, err := h.db.GetIntentInfo(intentID)
	if err != nil {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "intent not found"})
		return
	}
	if !h.authorizeIntent(c, intentID, intent.OrgID) {
		return
	}

	interactions, err := h.db.GetInteractionsByIntent(intentID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch interactions: %v", err)})
		return
	}

	type interactionOut struct {
		InteractionID string  `json:"interactionID"`
		Initiator     string  `json:"initiator"`
		InitiatorName string  `json:"initiatorName"`
		To            string  `json:"to"`
		ToName        string  `json:"toName"`
		Type          string  `json:"type"`
		Message       string  `json:"message"`
		IntentID      string  `json:"intentID"`
		Threat        bool    `json:"threat"`
		ThreatID      string  `json:"threatID"`
		Warnings      []gin.H `json:"warnings"`
		Epoch         int64   `json:"epoch"`
		Signature     string  `json:"signature"`
	}

	list := make([]interactionOut, 0, len(interactions))
	for _, ix := range interactions {
		list = append(list, interactionOut{
			InteractionID: ix.InteractionID,
			Initiator:     ix.From,
			InitiatorName: ix.FromName,
			To:            ix.To,
			ToName:        ix.ToName,
			Type:          ix.Type,
			Message:       ix.Message,
			IntentID:      ix.IntentID,
			Threat:        ix.Threat,
			ThreatID:      ix.ThreatID,
			Warnings:      h.warningsJSON(ix.WarningCodes),
			Epoch:         ix.Time.Unix(),
			Signature:     ix.Signature,
		})
	}

	basicInfo := gin.H{
		"intentID":          intent.IntentID,
		"initiatorDID":      intent.InitiatorDID,
		"initiatorName":     intent.InitiatorName,
		"flowType":          intent.FlowType,
		"status":            intent.Status,
		"threatDetected":    intent.ThreatDetected,
		"warnings":          h.intentWarnings([]string{intent.IntentID})[intent.IntentID],
		"chainDepth":        intent.ChainDepth,
		"interactionsCount": intent.InteractionsCount,
		"agentsCount":       intent.AgentsCount,
		"toolsCount":        intent.ToolsCount,
		"appDIDs":           intent.Apps.DIDs(),
		"apps":              orEmptyApps(intent.Apps),
		"startedAt":         intent.StartedAt.UTC().Format("2006-01-02T15:04:05.000Z"),
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"basicInfo":    basicInfo,
			"interactions": list,
		},
	})
}

func (h *Handler) UpdateProfile(c *gin.Context) {
	var req struct {
		Name  *string `json:"name,omitempty"`
		Email *string `json:"email,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid request body"})
		return
	}
	if req.Name == nil && req.Email == nil {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "name or email is required"})
		return
	}

	callerEmail := c.GetString(CtxEmail)
	isAdmin := c.GetString(CtxAccountType) == db.SessionAccountAdmin

	// An admin's name is their admin server username, which /admin-login and
	// /update-password depend on — it can't be changed from the dashboard.
	if isAdmin && req.Name != nil {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "admin username is managed by the admin server and cannot be changed here"})
		return
	}

	if req.Name != nil {
		if err := h.db.UpdateUserName(callerEmail, *req.Name); err != nil {
			log.Printf("[UpdateProfile] update name email=%s err=%v", callerEmail, err)
			c.JSON(http.StatusBadRequest, Response{Status: false, Message: err.Error()})
			return
		}
	}

	if req.Email != nil {
		if *req.Email == "" {
			c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid email format"})
			return
		}
		var err error
		if isAdmin {
			err = h.db.UpdateAdminEmail(c.GetString(CtxAccountID), *req.Email)
		} else {
			err = h.db.UpdateUserEmail(callerEmail, *req.Email)
		}
		if err != nil {
			log.Printf("[UpdateProfile] update email from=%s to=%s err=%v", callerEmail, *req.Email, err)
			c.JSON(http.StatusBadRequest, Response{Status: false, Message: err.Error()})
			return
		}
	}

	log.Printf("[UpdateProfile] profile updated email=%s isAdmin=%v", callerEmail, isAdmin)
	c.JSON(http.StatusOK, Response{Status: true, Message: "Profile updated successfully"})
}

func (h *Handler) AppRegistration(c *gin.Context) {
	var req struct {
		ToolName string `json:"tool_name"`
		ToolID   string `json:"tool_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.ToolName == "" || req.ToolID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "tool_name and tool_id are required"})
		return
	}
	// A tool already stored locally is not re-sent to the admin server.
	// (IsNewTool reports whether the DID is already in new_tools.)
	if h.db.IsNewTool(req.ToolID) {
		log.Printf("[AppRegistration] tool already registered tool_id=%s", req.ToolID)
		c.JSON(http.StatusOK, Response{Status: true, Message: "app registered successfully"})
		return
	}

	// Register with the admin server first; the tool is only stored locally
	// once the admin server has accepted it. The admin server accepts
	// duplicates, so if the local insert below fails a retry recovers.
	if err := h.callRegisterTool(req.ToolID, req.ToolName); err != nil {
		var rejected *adminRejectedError
		if errors.As(err, &rejected) {
			log.Printf("[AppRegistration] admin server rejected tool_id=%s: %s", req.ToolID, rejected.message)
			c.JSON(http.StatusConflict, Response{Status: false, Message: rejected.message})
			return
		}
		log.Printf("[AppRegistration] admin server error tool_id=%s err=%v", req.ToolID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to register app: %v", err)})
		return
	}

	if err := h.db.StoreNewTool(req.ToolID, req.ToolName, h.orgID); err != nil {
		log.Printf("[AppRegistration] local store error tool_id=%s err=%v", req.ToolID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to register app: %v", err)})
		return
	}
	log.Printf("[AppRegistration] registered app tool_id=%s tool_name=%s", req.ToolID, req.ToolName)
	c.JSON(http.StatusOK, Response{Status: true, Message: "app registered successfully"})
}

func (h *Handler) RevokeAgent(c *gin.Context) {
	if !c.GetBool(CtxIsAdmin) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "admin access required"})
		return
	}

	var req struct {
		AgentDID string `json:"agent_did" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.AgentDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agent_did is required"})
		return
	}

	// Call admin server first to flip is_active = false on the agent — the local DB
	// is only written once we know the admin server (the real enforcement point)
	// actually accepted the revocation, so the two never disagree.
	endpoint, err := joinURL(h.adminServiceURL, "agent-admin", "v1", "revoke-agent")
	if err != nil {
		log.Printf("[RevokeAgent] admin server url error agent_did=%s err=%v", req.AgentDID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to reach admin server: %v", err)})
		return
	}
	b, _ := json.Marshal(map[string]string{"agent_id": req.AgentDID})
	resp, err := http.Post(endpoint, "application/json", bytes.NewReader(b))
	if err != nil {
		log.Printf("[RevokeAgent] admin server http error agent_did=%s err=%v", req.AgentDID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to reach admin server: %v", err)})
		return
	}
	defer resp.Body.Close()

	var adminResp struct {
		Status  bool   `json:"status"`
		Message string `json:"message"`
	}
	rawBody, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(rawBody, &adminResp); err != nil {
		log.Printf("[RevokeAgent] failed to parse admin server response agent_did=%s body=%s", req.AgentDID, string(rawBody))
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "invalid response from admin server"})
		return
	}
	if !adminResp.Status {
		log.Printf("[RevokeAgent] admin server rejected revocation agent_did=%s message=%s", req.AgentDID, adminResp.Message)
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: adminResp.Message})
		return
	}

	// Admin server confirmed — now mark revoked locally.
	if err := h.db.RevokeAgent(req.AgentDID); err != nil {
		log.Printf("[RevokeAgent] db error agent_did=%s err=%v (admin server already revoked it — states now out of sync)", req.AgentDID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("admin server revoked the agent but local update failed: %v", err)})
		return
	}

	log.Printf("[RevokeAgent] agent revoked agent_did=%s", req.AgentDID)
	c.JSON(http.StatusOK, Response{Status: true, Message: adminResp.Message})
}

// UnrevokeAgent mirrors RevokeAgent exactly — same request/response shape — except
// it flips the local revoked flag back to FALSE and calls the admin server's.
func (h *Handler) UnrevokeAgent(c *gin.Context) {
	if !c.GetBool(CtxIsAdmin) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "admin access required"})
		return
	}

	var req struct {
		AgentDID string `json:"agent_did" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.AgentDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agent_did is required"})
		return
	}

	// Call admin server first to flip is_active = true on the agent — the local DB
	// is only written once we know the admin server (the real enforcement point)
	// actually accepted the whitelist, so the two never disagree.
	endpoint, err := joinURL(h.adminServiceURL, "agent-admin", "v1", "whitelist")
	if err != nil {
		log.Printf("[UnrevokeAgent] admin server url error agent_did=%s err=%v", req.AgentDID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to reach admin server: %v", err)})
		return
	}
	b, _ := json.Marshal(map[string]string{"agent_id": req.AgentDID})
	resp, err := http.Post(endpoint, "application/json", bytes.NewReader(b))
	if err != nil {
		log.Printf("[UnrevokeAgent] admin server http error agent_did=%s err=%v", req.AgentDID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to reach admin server: %v", err)})
		return
	}
	defer resp.Body.Close()

	var adminResp struct {
		Status  bool   `json:"status"`
		Message string `json:"message"`
	}
	rawBody, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(rawBody, &adminResp); err != nil {
		log.Printf("[UnrevokeAgent] failed to parse admin server response agent_did=%s body=%s", req.AgentDID, string(rawBody))
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "invalid response from admin server"})
		return
	}
	if !adminResp.Status {
		log.Printf("[UnrevokeAgent] admin server rejected whitelist agent_did=%s message=%s", req.AgentDID, adminResp.Message)
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: adminResp.Message})
		return
	}

	// Admin server confirmed — now mark unrevoked locally.
	if err := h.db.UnrevokeAgent(req.AgentDID); err != nil {
		log.Printf("[UnrevokeAgent] db error agent_did=%s err=%v (admin server already whitelisted it — states now out of sync)", req.AgentDID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("admin server whitelisted the agent but local update failed: %v", err)})
		return
	}

	log.Printf("[UnrevokeAgent] agent unrevoked agent_did=%s", req.AgentDID)
	c.JSON(http.StatusOK, Response{Status: true, Message: adminResp.Message})
}

// UpdateUserStatus revokes (is_active=false) or whitelists (is_active=true) a
// user by email. The admin server applies it to every DID the user holds and
// to DIDs they register later. User status lives only on the admin server, so
// nothing is written locally.
func (h *Handler) UpdateUserStatus(c *gin.Context) {
	if !c.GetBool(CtxIsAdmin) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "admin access required"})
		return
	}

	var req struct {
		Email    string `json:"email"`
		IsActive *bool  `json:"is_active"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid request body"})
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if req.Email == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "email is required"})
		return
	}
	if req.IsActive == nil {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "is_active is required"})
		return
	}

	found, err := h.setAdminUserStatus(req.Email, *req.IsActive)
	if err != nil {
		var rejected *adminRejectedError
		if errors.As(err, &rejected) {
			log.Printf("[UpdateUserStatus] admin server rejected email=%s is_active=%t: %s", req.Email, *req.IsActive, rejected.message)
			c.JSON(http.StatusBadRequest, Response{Status: false, Message: rejected.message})
			return
		}
		log.Printf("[UpdateUserStatus] error email=%s err=%v", req.Email, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to update user status: %v", err)})
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "user not found on admin server"})
		return
	}

	msg := "user revoked"
	if *req.IsActive {
		msg = "user whitelisted"
	}
	log.Printf("[UpdateUserStatus] email=%s is_active=%t", req.Email, *req.IsActive)
	c.JSON(http.StatusOK, Response{Status: true, Message: msg, Data: gin.H{"email": req.Email, "is_active": *req.IsActive}})
}

func (h *Handler) AgentInfo(c *gin.Context) {
	agentDID := c.Query("agentDID")
	orgID := c.GetString(CtxOrgID)
	if agentDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agentDID is required"})
		return
	}

	if !h.authorizeAgent(c, agentDID) {
		return
	}

	agent, err := h.db.GetAgentInfo(agentDID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch agent info: %v", err)})
		return
	}

	deployerName, _ := h.db.GetOrgUserNameByDID(agent.DeployerDID)

	interactedApps, err := h.db.GetAgentInteractedApps(agentDID)
	if err != nil {
		log.Printf("[AgentInfo] failed to fetch interacted apps agentDID=%s err=%v", agentDID, err)
		interactedApps = []string{}
	}
	if interactedApps == nil {
		interactedApps = []string{}
	}
	applicationsAccessed, err := h.db.GetApplicationsAccessedByAgent(c.Request.Context(), agentDID, orgID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch application access: %v", err)})
		return
	}
	applicationAccessList := make([]gin.H, 0, len(applicationsAccessed))
	for _, app := range applicationsAccessed {
		credentialList := make([]gin.H, 0, len(app.Credentials))
		for _, credential := range app.Credentials {
			var firstUsedAt, lastUsedAt interface{}
			if credential.FirstUsedAt.Valid {
				firstUsedAt = credential.FirstUsedAt.Time.UTC().Format(time.RFC3339)
			}
			if credential.LastUsedAt.Valid {
				lastUsedAt = credential.LastUsedAt.Time.UTC().Format(time.RFC3339)
			}
			credentialList = append(credentialList, gin.H{
				"credentialID": credential.CredentialID,
				"authMethods":  credential.AuthMethods,
				"status":       credential.Status,
				"requestCount": credential.RequestCount,
				"intentCount":  credential.IntentCount,
				"firstUsedAt":  firstUsedAt,
				"lastUsedAt":   lastUsedAt,
			})
		}
		applicationAccessList = append(applicationAccessList, gin.H{
			"applicationName": app.ApplicationName,
			"intentCount":     app.IntentCount,
			"intentIDs":       app.IntentIDs,
			"credentials":     credentialList,
		})
	}

	// Credentials this agent presented: the same rule as the agents list on
	// /credential-info, so the two pages agree.
	credentialsPage, credentialsPageSize := listPage(c, "credentialsPage", "credentialsPageSize")
	totalCredentials, err := h.db.CountCredentialsByAgent(c.Request.Context(), agentDID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count agent credentials: %v", err)})
		return
	}
	credentials, err := h.db.GetCredentialsByAgent(c.Request.Context(), agentDID, credentialsPageSize, (credentialsPage-1)*credentialsPageSize)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch agent credentials: %v", err)})
		return
	}

	// Warnings on the interactions this agent initiated, the same set
	// totalThreats counts over.
	warningCounts, err := h.db.GetWarningCountsByInitiator(agentDID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch agent warnings: %v", err)})
		return
	}
	totalWarnings := 0
	for _, w := range warningCounts {
		totalWarnings += w.Count
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"warnings": gin.H{
				"total": totalWarnings,
				"list":  h.warningCountsJSON(warningCounts),
			},
			"agentDID":               agent.AgentDID,
			"agentName":              agent.AgentName,
			"createdAt":              agent.CreatedAt,
			"deployerDID":            agent.DeployerDID,
			"deployerName":           deployerName,
			"policy":                 agent.Policy,
			"orgID":                  orgID,
			"totalInteractions":      agent.TotalInteractions,
			"totalThreats":           agent.TotalThreats,
			"score":                  agent.Score,
			"revoked":                agent.Revoked,
			"appsInteracted":         len(interactedApps),
			"appsList":               interactedApps,
			"applicationsInteracted": applicationAccessList,
			"credentials":            presentedCredentialsJSON(credentials, totalCredentials, credentialsPage, credentialsPageSize),
		},
	})
}

func (h *Handler) IntentInfo(c *gin.Context) {
	intentID := c.Query("intentID")
	if intentID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "intentID is required"})
		return
	}

	intent, err := h.db.GetIntentInfo(intentID)
	if err != nil {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "intent not found"})
		return
	}
	if !h.authorizeIntent(c, intentID, intent.OrgID) {
		return
	}

	interactions, err := h.db.GetInteractionsByIntent(intentID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch interactions: %v", err)})
		return
	}
	rawByID, err := h.db.GetInteractionRawDataByIntent(intentID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch interaction raw data: %v", err)})
		return
	}

	// How each request authenticated, and what the run shows as a whole.
	// Derived on every read from the stored evidence, never cached as a verdict.
	hopEvidence, continuity := h.authEvidenceForIntent(intentID, interactions)

	// Every destination a server called while serving this intent, with the
	// trust status an admin has given it (Unreviewed until reviewed).
	intentResources, err := h.db.GetIntentResources(intentID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch intent resources: %v", err)})
		return
	}
	resources := make([]gin.H, 0, len(intentResources))
	for _, r := range intentResources {
		urls := r.URLs
		if urls == nil {
			urls = []string{}
		}
		resources = append(resources, gin.H{
			"resourceID":  r.ID,
			"name":        r.Name,
			"url":         r.ID,
			"trustStatus": r.TrustStatus,
			// The full URLs this intent actually hit under this resource.
			"urls": urls,
		})
	}

	// new_intents.threat_detected is written once by handleIntentWorkflow at
	// intent-creation time and never recomputed, so it can drift stale
	// relative to the interactions' own threat flags (the same bug fixed in
	// observability-paths). Derive it live from the interactions below
	// instead of trusting that stored column.
	threatDetected := false
	txns := make([]gin.H, 0, len(interactions))
	for _, i := range interactions {
		if i.Threat {
			threatDetected = true
		}
		raw := rawByID[i.InteractionID]
		if len(raw) == 0 {
			raw = json.RawMessage("{}")
		}
		txns = append(txns, gin.H{
			"authEvidence":  hopEvidence[i.InteractionID],
			"interactionID": i.InteractionID,
			"from":          i.From,
			"fromName":      i.FromName,
			"to":            i.To,
			"toName":        i.ToName,
			"type":          i.Type,
			"direction":     i.Direction,
			"threat":        i.Threat,
			"threatID":      i.ThreatID,
			"warnings":      h.warningsJSON(i.WarningCodes),
			"time":          i.Time,
			"message":       i.Message,
			"signature":     i.Signature,
			"rawData":       raw,
		})
	}

	data := gin.H{
		"intentID":           intent.IntentID,
		"initiatorDID":       intent.InitiatorDID,
		"initiatorName":      intent.InitiatorName,
		"startedAt":          intent.StartedAt,
		"status":             intent.Status,
		"reviewStatus":       intent.ReviewStatus,
		"threatDetected":     threatDetected,
		"warnings":           h.intentWarnings([]string{intent.IntentID})[intent.IntentID],
		"flowType":           intent.FlowType,
		"executor":           intent.Executor,
		"chainDepth":         intent.ChainDepth,
		"interactionsCount":  intent.InteractionsCount,
		"agentsCount":        intent.AgentsCount,
		"toolsCount":         intent.ToolsCount,
		"appDIDs":            intent.Apps.DIDs(),
		"apps":               orEmptyApps(intent.Apps),
		"firstInteractionAt": intent.FirstInteractionAt,
		"lastInteractionAt":  intent.LastInteractionAt,
		"runtimeSeconds":     intent.RuntimeSeconds,
		"continuity":         continuity,
		"resources":          resources,
		"interactions":       txns,
	}
	if intent.EndedAt != nil {
		data["endedAt"] = intent.EndedAt
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: data})
}

var validIntentReviewStatuses = map[string]bool{
	"Unreviewed":   true,
	"Acknowledged": true,
	"Flagged":      true,
}

// POST /dashboard/v1/update-intent-status
// Body: {"intentID": "...", "status": "Acknowledged" | "Flagged" | "Unreviewed"}
func (h *Handler) UpdateIntentStatus(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	var req struct {
		IntentID string `json:"intentID"`
		Status   string `json:"status"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid request body"})
		return
	}
	if req.IntentID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "intentID is required"})
		return
	}
	if !validIntentReviewStatuses[req.Status] {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "status must be one of Unreviewed, Acknowledged, Flagged"})
		return
	}
	// UpdateIntentReviewStatus filters by org; this adds the per-user check.
	if !h.authorizeIntent(c, req.IntentID, orgID) {
		return
	}

	if err := h.db.UpdateIntentReviewStatus(req.IntentID, orgID, req.Status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, Response{Status: false, Message: "intent not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to update status: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{
		"intentID":     req.IntentID,
		"reviewStatus": req.Status,
	}})
}

func (h *Handler) ToolsList(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	total, err := h.db.CountToolsByOrg(orgID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count tools: %v", err)})
		return
	}

	tools, err := h.db.GetToolsByOrg(orgID, pageSize, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch tools: %v", err)})
		return
	}

	list := make([]gin.H, 0, len(tools))
	for _, t := range tools {
		list = append(list, gin.H{
			"toolDID":           t.DID,
			"toolName":          t.Name,
			"totalInteractions": t.TotalInteractions,
			"totalThreats":      t.TotalThreats,
			"totalIntents":      t.TotalIntents,
			"score":             t.Score,
		})
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"toolsList":  list,
			"total":      total,
			"page":       page,
			"pageSize":   pageSize,
			"totalPages": (total + pageSize - 1) / pageSize,
		},
	})
}

func agentStatus(score float64, totalInteractions int) string {
	if totalInteractions == 0 {
		return "inactive"
	}
	if score >= 80 {
		return "active"
	}
	if score >= 50 {
		return "warn"
	}
	return "inactive"
}

// userInfoTimeout is how long GET /user-info may take, its database queries
// and the admin server's status call together. A slow database answers 504
// and an admin server that doesn't answer leaves the user shown as not
// active, instead of either keeping the request pending.
const userInfoTimeout = 7 * time.Second

// UserInfo is an org user's profile, addressed by email (?email=), which
// every user has, even before their first DID. ?userID= (any one of their
// DIDs) still works for links that only have a DID. Admins may open any user
// in the org, and a user only their own profile.
func (h *Handler) UserInfo(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)

	email := strings.TrimSpace(c.Query("email"))
	userDID := strings.TrimSpace(c.Query("userID"))
	if email == "" && userDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "email is required"})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), userInfoTimeout)
	defer cancel()

	if email == "" {
		e, err := h.db.GetUserEmailByDID(ctx, userDID)
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, Response{Status: false, Message: "user not found"})
			return
		}
		if err != nil {
			accountInfoError(ctx, c, "user", err)
			return
		}
		email = e
	}

	if !c.GetBool(CtxIsAdmin) && email != c.GetString(CtxEmail) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "not authorized"})
		return
	}

	user, err := h.db.GetUserDetail(ctx, email, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "user not found"})
		return
	}
	if err != nil {
		accountInfoError(ctx, c, "user", err)
		return
	}

	// Revoked / whitelisted state lives on the admin server, keyed by the
	// user's DID. It is asked while the queries below run. If it can't be
	// reached in time the profile still renders, with the user shown as not
	// active. A user with no DID yet was never registered there, so is not
	// active either.
	status := make(chan bool, 1)
	if user.UserDID == "" {
		status <- false
	} else {
		go func() {
			active, err := h.adminUserStatus(ctx, user.UserDID)
			if err != nil {
				log.Printf("[UserInfo] admin user status user_id=%s err=%v", user.UserDID, err)
			}
			status <- active
		}()
	}
	h.writeAccountInfo(ctx, c, orgID, user.UserDID, user, status)
}

// AdminInfo is UserInfo for an admin, addressed by DID in the path. The
// response has the same shape as /user-info so the profile page can share it.

func (h *Handler) AdminInfo(c *gin.Context) {
	adminID := c.Param("id")
	if adminID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "id is required"})
		return
	}

	admin, err := h.db.GetAdminDetail(adminID)
	if errors.Is(err, sql.ErrNoRows) {
		log.Printf("[AdminInfo] no admin did=%q", adminID)
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "admin not found"})
		return
	}
	if err != nil {
		log.Printf("[AdminInfo] loading admin did=%q failed: %v", adminID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to load admin"})
		return
	}
	h.writeAccountInfo(c.Request.Context(), c, "", adminID, admin, nil)
}

// writeAccountInfo renders an account's detail record plus its paginated
// interactions, intents, threats, agents and apps. An empty orgID lists them
// across every org. A non-nil status delivers the admin server's is_active for
// the account, reported as user.status. The queries stop when ctx ends, and
// the reply is then 504.
func (h *Handler) writeAccountInfo(ctx context.Context, c *gin.Context, orgID, userID string, user *db.UserInfoRecord, status <-chan bool) {
	const pageSize = 10

	interactionsPage := 1
	if p, err := strconv.Atoi(c.Query("interactionsPage")); err == nil && p > 0 {
		interactionsPage = p
	}
	intentsPage := 1
	if p, err := strconv.Atoi(c.Query("intentsPage")); err == nil && p > 0 {
		intentsPage = p
	}
	threatsPage := 1
	if p, err := strconv.Atoi(c.Query("threatsPage")); err == nil && p > 0 {
		threatsPage = p
	}
	agentsPage := 1
	if p, err := strconv.Atoi(c.Query("agentsPage")); err == nil && p > 0 {
		agentsPage = p
	}
	appsPage := 1
	if p, err := strconv.Atoi(c.Query("appsPage")); err == nil && p > 0 {
		appsPage = p
	}
	// Credentials page like /agent-info's, so one client component pages both.
	credentialsPage, credentialsPageSize := listPage(c, "credentialsPage", "credentialsPageSize")

	// Interactions
	totalInteractions, _ := h.db.CountInteractionsByUser(ctx, userID, orgID)
	interactions, err := h.db.GetInteractionsByUser(ctx, userID, orgID, pageSize, (interactionsPage-1)*pageSize)
	if err != nil {
		accountInfoError(ctx, c, "interactions", err)
		return
	}
	interactionList := make([]gin.H, 0, len(interactions))
	for _, i := range interactions {
		interactionList = append(interactionList, gin.H{
			"interactionID": i.InteractionID,
			"from":          i.From,
			"fromName":      i.FromName,
			"to":            i.To,
			"toName":        i.ToName,
			"type":          i.Type,
			"threat":        i.Threat,
			"threatID":      i.ThreatID,
			"warnings":      h.warningsJSON(i.WarningCodes),
			"intentID":      i.IntentID,
			"message":       i.Message,
			"signature":     i.Signature,
			"time":          i.Time.UTC().Format("2006-01-02T15:04:05.000Z"),
		})
	}

	// Intents — same scope and per-intent stats as /user-intents, so the
	// interactions and threats below belong to exactly these intents.
	totalIntents, _ := h.db.CountIntentsByUser(ctx, userID, orgID)
	intents, err := h.db.GetIntentsByUser(ctx, userID, orgID, db.IntentFilterAll, pageSize, (intentsPage-1)*pageSize)
	if err != nil {
		accountInfoError(ctx, c, "intents", err)
		return
	}

	// Threats
	totalThreats, _ := h.db.CountThreatsByUser(ctx, userID, orgID)
	threats, err := h.db.GetThreatsByUser(ctx, userID, orgID, pageSize, (threatsPage-1)*pageSize)
	if err != nil {
		accountInfoError(ctx, c, "threats", err)
		return
	}
	threatList := make([]gin.H, 0, len(threats))
	for _, i := range threats {
		threatList = append(threatList, gin.H{
			"interactionID": i.InteractionID,
			"from":          i.From,
			"fromName":      i.FromName,
			"to":            i.To,
			"toName":        i.ToName,
			"type":          i.Type,
			"threat":        i.Threat,
			"warnings":      h.warningsJSON(i.WarningCodes),
			"intentID":      i.IntentID,
			"message":       i.Message,
			"signature":     i.Signature,
			"time":          i.Time.UTC().Format("2006-01-02T15:04:05.000Z"),
		})
	}

	// Owned agents
	totalAgents, _ := h.db.CountAgentsByOwner(ctx, userID, orgID)
	agents, err := h.db.GetAgentsByOwner(ctx, userID, orgID, pageSize, (agentsPage-1)*pageSize)
	if err != nil {
		accountInfoError(ctx, c, "agents", err)
		return
	}
	agentList := make([]gin.H, 0, len(agents))
	for _, a := range agents {
		agentList = append(agentList, gin.H{
			"agentDID":          a.AgentDID,
			"agentName":         a.AgentName,
			"status":            agentStatus(a.Score, a.TotalInteractions),
			"created":           a.CreatedAt.Unix(),
			"totalInteractions": a.TotalInteractions,
			"totalThreats":      a.TotalThreats,
		})
	}

	// Apps reached in the user's intents, from any of their DIDs.
	totalApps, _ := h.db.CountAppsByUser(ctx, userID, orgID)
	apps, err := h.db.GetAppsByUser(ctx, userID, orgID, pageSize, (appsPage-1)*pageSize)
	if err != nil {
		accountInfoError(ctx, c, "apps", err)
		return
	}
	applicationsAccessed, err := h.db.GetApplicationsAccessedByUser(ctx, userID, orgID)
	if err != nil {
		accountInfoError(ctx, c, "application access", err)
		return
	}
	applicationAccessList := make([]gin.H, 0, len(applicationsAccessed))
	for _, app := range applicationsAccessed {
		credentialList := make([]gin.H, 0, len(app.Credentials))
		for _, credential := range app.Credentials {
			var firstUsedAt, lastUsedAt interface{}
			if credential.FirstUsedAt.Valid {
				firstUsedAt = credential.FirstUsedAt.Time.UTC().Format(time.RFC3339)
			}
			if credential.LastUsedAt.Valid {
				lastUsedAt = credential.LastUsedAt.Time.UTC().Format(time.RFC3339)
			}
			credentialList = append(credentialList, gin.H{
				"credentialID": credential.CredentialID,
				"authMethods":  credential.AuthMethods,
				"status":       credential.Status,
				"requestCount": credential.RequestCount,
				"intentCount":  credential.IntentCount,
				"firstUsedAt":  firstUsedAt,
				"lastUsedAt":   lastUsedAt,
			})
		}
		applicationAccessList = append(applicationAccessList, gin.H{
			"applicationName": app.ApplicationName,
			"intentCount":     app.IntentCount,
			"intentIDs":       app.IntentIDs,
			"credentials":     credentialList,
		})
	}
	appList := make([]gin.H, 0, len(apps))
	for _, a := range apps {
		appList = append(appList, gin.H{
			"appDID":            a.AppDID,
			"appName":           a.AppName,
			"totalInteractions": a.TotalInteractions,
			"totalThreats":      a.TotalThreats,
			"intentsCount":      a.IntentsCount,
			"lastUsed":          a.LastUsed.UTC().Format(time.RFC3339),
		})
	}

	// Credentials this user presented, from any of their DIDs: the same rule
	// as the users list on /credential-info, so the two pages agree.
	totalCredentials, err := h.db.CountCredentialsByUser(ctx, userID)
	if err != nil {
		accountInfoError(ctx, c, "credentials", err)
		return
	}
	credentials, err := h.db.GetCredentialsByUser(ctx, userID, credentialsPageSize, (credentialsPage-1)*credentialsPageSize)
	if err != nil {
		accountInfoError(ctx, c, "credentials", err)
		return
	}

	var lastActive interface{}
	if user.LastActive != nil {
		lastActive = user.LastActive.UTC().Format(time.RFC3339)
	}

	userData := gin.H{
		"userID":              user.UserDID,
		"dids":                user.DIDs,
		"email":               user.UserName, // UserName holds the account's email
		"userName":            user.UserName,
		"displayName":         user.DisplayName,
		"createdAt":           user.CreatedAt.UTC().Format(time.RFC3339),
		"lastActive":          lastActive,
		"isActive":            user.IsActive,
		"accessAgentCount":    user.AccessAgentCount,
		"totalInteractions":   totalInteractions,
		"totalThreats":        totalThreats,
		"totalIntents":        totalIntents,
		"totalAgentsDeployed": user.TotalAgentsOwned,
	}
	// A cancelled query can stop returning rows without an error, so don't
	// answer with what was read once ctx has ended.
	if ctx.Err() != nil {
		accountInfoError(ctx, c, "account info", ctx.Err())
		return
	}
	if status != nil {
		userData["status"] = <-status
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"user": userData,
			"interactions": gin.H{
				"list":       interactionList,
				"total":      totalInteractions,
				"page":       interactionsPage,
				"pageSize":   pageSize,
				"totalPages": (totalInteractions + pageSize - 1) / pageSize,
			},
			"intents": gin.H{
				"list":       h.buildIntentList(intents),
				"total":      totalIntents,
				"page":       intentsPage,
				"pageSize":   pageSize,
				"totalPages": (totalIntents + pageSize - 1) / pageSize,
			},
			"threats": gin.H{
				"list":       threatList,
				"total":      totalThreats,
				"page":       threatsPage,
				"pageSize":   pageSize,
				"totalPages": (totalThreats + pageSize - 1) / pageSize,
			},
			"agents": gin.H{
				"list":       agentList,
				"total":      totalAgents,
				"page":       agentsPage,
				"pageSize":   pageSize,
				"totalPages": (totalAgents + pageSize - 1) / pageSize,
			},
			"apps": gin.H{
				"list":       appList,
				"total":      totalApps,
				"page":       appsPage,
				"pageSize":   pageSize,
				"totalPages": (totalApps + pageSize - 1) / pageSize,
			},
			"applicationsInteracted": applicationAccessList,
			"credentials":            presentedCredentialsJSON(credentials, totalCredentials, credentialsPage, credentialsPageSize),
		},
	})
}

// accountInfoError answers a failed account-info query: 504 when ctx ended
// (the query was cut off, not broken), 500 otherwise.
func accountInfoError(ctx context.Context, c *gin.Context, what string, err error) {
	if ctx.Err() != nil {
		log.Printf("[accountInfo] %s: gave up: %v (%v)", what, ctx.Err(), err)
		c.JSON(http.StatusGatewayTimeout, Response{Status: false, Message: "user info took too long to load, try again"})
		return
	}
	c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("%s: %v", what, err)})
}

func (h *Handler) ToolInfo(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)

	// Accept either ?toolDID= or ?name= — whichever is provided.
	query := c.Query("toolDID")
	if query == "" {
		query = c.Query("name")
	}
	if query == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "toolDID or name is required"})
		return
	}

	tool, err := h.db.GetToolByNameOrDID(query, orgID)
	if err != nil {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "tool not found"})
		return
	}

	const pageSize = 10

	interactionsPage := 1
	if p, err := strconv.Atoi(c.Query("interactionsPage")); err == nil && p > 0 {
		interactionsPage = p
	}
	intentsPage := 1
	if p, err := strconv.Atoi(c.Query("intentsPage")); err == nil && p > 0 {
		intentsPage = p
	}

	// Interactions
	totalInteractions, err := h.db.CountInteractionsByTool(tool.DID, orgID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count interactions: %v", err)})
		return
	}
	interactions, err := h.db.GetInteractionsByTool(tool.DID, orgID, pageSize, (interactionsPage-1)*pageSize)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch interactions: %v", err)})
		return
	}
	interactionList := make([]gin.H, 0, len(interactions))
	for _, i := range interactions {
		interactionList = append(interactionList, gin.H{
			"interactionID": i.InteractionID,
			"from":          i.From,
			"fromName":      i.FromName,
			"to":            i.To,
			"toName":        i.ToName,
			"type":          i.Type,
			"threat":        i.Threat,
			"threatID":      i.ThreatID,
			"warnings":      h.warningsJSON(i.WarningCodes),
			"intentID":      i.IntentID,
			"message":       i.Message,
			"signature":     i.Signature,
			"time":          i.Time.UTC().Format("2006-01-02T15:04:05.000Z"),
		})
	}

	// Intents
	totalIntents, err := h.db.CountIntentsByTool(tool.DID, orgID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count intents: %v", err)})
		return
	}
	intents, err := h.db.GetIntentsByTool(tool.DID, orgID, pageSize, (intentsPage-1)*pageSize)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch intents: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"toolDID":           tool.DID,
			"toolName":          tool.Name,
			"totalInteractions": tool.TotalInteractions,
			"totalThreats":      tool.TotalThreats,
			"totalIntents":      tool.TotalIntents,
			"totalAgents":       tool.TotalAgents,
			"score":             tool.Score,
			"lastInteractedAt":  tool.LastInteractedAt,
			"interactions": gin.H{
				"list":       interactionList,
				"total":      totalInteractions,
				"page":       interactionsPage,
				"pageSize":   pageSize,
				"totalPages": (totalInteractions + pageSize - 1) / pageSize,
			},
			"intents": gin.H{
				"list":       h.buildIntentList(intents),
				"total":      totalIntents,
				"page":       intentsPage,
				"pageSize":   pageSize,
				"totalPages": (totalIntents + pageSize - 1) / pageSize,
			},
		},
	})
}

// callRegisterUser registers a user's DID, email and api_key with the admin
// server. It fails when the admin server rejects the user (e.g. the email or
// user ID is already registered there).
func (h *Handler) callRegisterUser(userID, email, apiKey string) error {
	return h.postAdmin("callRegisterUser",
		map[string]string{"user_id": userID, "email": email, "api_key": apiKey},
		"agent-admin", "v1", "users")
}

// callRegisterTool registers a tool's DID and name with the admin server. It
// fails when the admin server rejects the tool.
func (h *Handler) callRegisterTool(toolID, toolName string) error {
	return h.postAdmin("callRegisterTool",
		map[string]string{"tool_id": toolID, "tool_name": toolName},
		"agent-admin", "v1", "tools", "register")
}

// adminUserStatus reports whether a user ID is active (whitelisted) on the
// admin server. The admin server answers false for a user ID it doesn't know.
func (h *Handler) adminUserStatus(ctx context.Context, userID string) (bool, error) {
	var active bool
	err := h.callAdmin(ctx, "adminUserStatus", http.MethodGet, nil, &active,
		"agent-admin", "v1", "users", userID, "status")
	return active, err
}

// setAdminUserStatus whitelists (isActive=true) or revokes (isActive=false) a
// user, addressed by email, on the admin server. found is false when the
// admin server has no such user.
func (h *Handler) setAdminUserStatus(email string, isActive bool) (found bool, err error) {
	err = h.callAdmin(context.Background(), "setAdminUserStatus", http.MethodPatch, map[string]bool{"is_active": isActive}, &found,
		"agent-admin", "v1", "users", email, "status_by_email")
	return found, err
}

// callAdmin sends payload (nil for none) as JSON to the admin server at path
// with method and expects a {"status": bool, "message": string, "data": any}
// reply, decoding data into out when out is non-nil. It gives up when ctx
// ends. Errors are reported as in postAdmin.
func (h *Handler) callAdmin(ctx context.Context, tag, method string, payload, out any, path ...string) error {
	endpoint, err := joinURL(h.adminServiceURL, path...)
	if err != nil {
		return fmt.Errorf("%s: %v", tag, err)
	}
	log.Printf("[%s] %s %s payload=%v", tag, method, endpoint, payload)

	var body io.Reader
	if payload != nil {
		b, _ := json.Marshal(payload)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return fmt.Errorf("%s: %v", tag, err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := adminHTTP.Do(req)
	if err != nil {
		log.Printf("[%s] http error: %v", tag, err)
		return fmt.Errorf("failed to reach admin server: %v", err)
	}
	defer resp.Body.Close()

	rawBody, _ := io.ReadAll(resp.Body)
	log.Printf("[%s] status=%d body=%s", tag, resp.StatusCode, string(rawBody))

	var result struct {
		Status  bool            `json:"status"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rawBody, &result); err != nil {
		return fmt.Errorf("invalid response from admin server: %v", err)
	}
	if !result.Status {
		return &adminRejectedError{message: result.Message}
	}
	if out != nil && len(result.Data) > 0 && string(result.Data) != "null" {
		if err := json.Unmarshal(result.Data, out); err != nil {
			return fmt.Errorf("invalid data from admin server: %v", err)
		}
	}
	return nil
}

// postAdmin POSTs payload as JSON to the admin server at path and expects a
// {"status": bool, "message": string} reply. A status=false reply returns an
// *adminRejectedError carrying the admin's message; anything else that goes
// wrong (bad URL, transport error, timeout, non-JSON body) is a plain error.
// Callers run it inside a DB transaction just before commit, so adminHTTP's
// 10s timeout bounds how long that transaction (and its locks) stays open.
func (h *Handler) postAdmin(tag string, payload map[string]string, path ...string) error {
	endpoint, err := joinURL(h.adminServiceURL, path...)
	if err != nil {
		return fmt.Errorf("%s: %v", tag, err)
	}
	log.Printf("[%s] POST %s payload=%v", tag, endpoint, redactAPIKey(payload))

	b, _ := json.Marshal(payload)
	resp, err := adminHTTP.Post(endpoint, "application/json", bytes.NewReader(b))
	if err != nil {
		log.Printf("[%s] http error: %v", tag, err)
		return fmt.Errorf("failed to reach admin server: %v", err)
	}
	defer resp.Body.Close()

	rawBody, _ := io.ReadAll(resp.Body)
	log.Printf("[%s] status=%d body=%s", tag, resp.StatusCode, string(rawBody))

	var result struct {
		Status  bool   `json:"status"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(rawBody, &result); err != nil {
		return fmt.Errorf("invalid response from admin server: %v", err)
	}
	if !result.Status {
		return &adminRejectedError{message: result.Message}
	}
	return nil
}

// redactAPIKey returns payload with any api_key value hidden, for logging.
func redactAPIKey(payload map[string]string) map[string]string {
	if _, ok := payload["api_key"]; !ok {
		return payload
	}
	out := make(map[string]string, len(payload))
	for k, v := range payload {
		out[k] = v
	}
	out["api_key"] = "<redacted>"
	return out
}

// adminRejectedError carries the admin server's message when it answers
// status=false, so callers can tell a rejection from a transport failure.
type adminRejectedError struct{ message string }

func (e *adminRejectedError) Error() string { return e.message }

// callRegisterAdmin calls the external agent service to register an admin and get their DID.
func (h *Handler) callRegisterAdmin(username, org, email, password string) (string, error) {
	endpoint, err := h.agentServiceURL(h.createAgentEndpoint, "CREATE_AGENT_ENDPOINT", "agent-admin", "v1", "register-admin")
	if err != nil {
		return "", fmt.Errorf("callRegisterAdmin: %v", err)
	}
	log.Printf("[callRegisterAdmin] POST %s username=%q org=%q email=%q", endpoint, username, org, email)

	b, _ := json.Marshal(map[string]string{"username": username, "org": org, "email": email, "password": password})
	resp, err := http.Post(endpoint, "application/json", bytes.NewReader(b))
	if err != nil {
		log.Printf("[callRegisterAdmin] http error: %v", err)
		return "", fmt.Errorf("callRegisterAdmin: http post: %v", err)
	}
	defer resp.Body.Close()

	rawBody, _ := io.ReadAll(resp.Body)
	log.Printf("[callRegisterAdmin] status=%d body=%s", resp.StatusCode, string(rawBody))

	var result struct {
		Status  bool   `json:"status"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(rawBody, &result); err != nil {
		log.Printf("[callRegisterAdmin] failed to parse response: %v", err)
		return "", fmt.Errorf("callRegisterAdmin: parse response: %v", err)
	}

	if !result.Status {
		log.Printf("[callRegisterAdmin] agent service returned failure: %s", result.Message)
		return "", fmt.Errorf("register admin failed: %s", result.Message)
	}
	log.Printf("[callRegisterAdmin] success did=%s", result.Message)
	return result.Message, nil // message = admin DID on success
}

// callCreateAgent POSTs multipart form-data to CREATE_AGENT_ENDPOINT.
// The agent DID is known upfront; the API returns the NFT ID for that agent.
func (h *Handler) callCreateAgent(agentName, policy, creatorDID, orgID, agentDID string) (nftID string, err error) {
	if policy == "" {
		policy = "default policy"
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("creator_did", creatorDID)
	mw.WriteField("org_id", orgID)
	mw.WriteField("agent_name", agentName)
	mw.WriteField("agent_id", agentDID)
	fw, fwErr := mw.CreateFormFile("policy", "policy.txt")
	if fwErr != nil {
		return "", fmt.Errorf("callCreateAgent: create form file: %v", fwErr)
	}
	if _, fwErr = fw.Write([]byte(policy)); fwErr != nil {
		return "", fmt.Errorf("callCreateAgent: write policy: %v", fwErr)
	}
	mw.Close()

	endpoint, err := h.agentServiceURL(h.createAgentEndpoint, "CREATE_AGENT_ENDPOINT", "agent-admin", "v1", "create-agent")
	if err != nil {
		return "", fmt.Errorf("callCreateAgent: %v", err)
	}
	resp, err := http.Post(endpoint, mw.FormDataContentType(), &buf)
	if err != nil {
		return "", fmt.Errorf("callCreateAgent: http post: %v", err)
	}
	defer resp.Body.Close()

	rawBody, _ := io.ReadAll(resp.Body)
	log.Printf("[callCreateAgent] response status=%d body=%s", resp.StatusCode, string(rawBody))

	var result struct {
		Status      bool   `json:"status"`
		Message     string `json:"message"`
		AgentID     string `json:"agent_id"`
		AgentCardID string `json:"agent_card_id"`
	}
	json.Unmarshal(rawBody, &result)

	if !result.Status {
		return "", fmt.Errorf("create agent failed: %s", result.Message)
	}
	return result.AgentCardID, nil
}

// callUpdateAgent POSTs multipart form-data to UPDATE_AGENT_ENDPOINT.
func (h *Handler) callUpdateAgent(agentName, agentID, policy, adminDID, orgID string) error {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)

	mw.WriteField("creator_did", adminDID)
	mw.WriteField("org_id", orgID)
	mw.WriteField("agent_name", agentName)
	mw.WriteField("agent_id", agentID)

	fw, err := mw.CreateFormFile("policy", "policy.txt")
	if err != nil {
		return fmt.Errorf("callUpdateAgent: create form file: %v", err)
	}
	if _, err = fw.Write([]byte(policy)); err != nil {
		return fmt.Errorf("callUpdateAgent: write policy: %v", err)
	}
	mw.Close()

	endpoint, err := h.agentServiceURL(h.updateAgentEndpoint, "UPDATE_AGENT_ENDPOINT", "agent-admin", "v1", "update-agent-policies")
	if err != nil {
		return fmt.Errorf("callUpdateAgent: %v", err)
	}
	resp, err := http.Post(endpoint, mw.FormDataContentType(), &buf)
	if err != nil {
		return fmt.Errorf("callUpdateAgent: http post: %v", err)
	}
	defer resp.Body.Close()

	var result struct {
		Status  bool   `json:"status"`
		Message string `json:"message"`
	}
	json.NewDecoder(resp.Body).Decode(&result)

	if !result.Status {
		return fmt.Errorf("update agent failed: %s", result.Message)
	}
	return nil
}

func (h *Handler) buildRequestList(requests []*db.RequestRecord) []gin.H {
	list := make([]gin.H, 0, len(requests))
	for _, r := range requests {
		list = append(list, gin.H{
			"requestID":   r.RequestID,
			"requestType": r.RequestType,
			"policy":      r.Policy,
			"creatorDID":  r.CreatorDID,
			"agentDID":    r.AgentDID,
			"agentName":   r.AgentName,
			"requestInfo": r.RequestInfo,
			"status":      r.Status,
			"createdAt":   r.CreatedAt,
		})
	}
	return list
}

func (h *Handler) SearchUser(c *gin.Context) {
	c.JSON(http.StatusNotImplemented, gin.H{"message": "not implemented"})
}

// UploadUserPolicy accepts a multipart .md or .txt file and stores its
// content as the authenticated user's policy.
func (h *Handler) UploadUserPolicy(c *gin.Context) {
	userDID := c.GetString(CtxDID)
	if userDID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing auth context"})
		return
	}

	content, ok := readPolicyFile(c)
	if !ok {
		return
	}

	if err := h.db.UpdateUserPolicy(userDID, content); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to save policy: %v", err)})
		return
	}
	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"message": "user policy updated"}})
}

// GetUserPolicy returns the authenticated user's stored policy content.
func (h *Handler) GetUserPolicy(c *gin.Context) {
	userDID := c.GetString(CtxDID)
	if userDID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing auth context"})
		return
	}

	policy, err := h.db.GetUserPolicy(userDID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch policy: %v", err)})
		return
	}
	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"policy": policy}})
}

// UploadAgentPolicy accepts a multipart .md or .txt file and stores its
// content as the given agent's policy. Admin only.
func (h *Handler) UploadAgentPolicy(c *gin.Context) {
	if !c.GetBool(CtxIsAdmin) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "admin access required"})
		return
	}
	agentDID := c.PostForm("agentDID")
	if agentDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agentDID is required"})
		return
	}
	content, ok := readPolicyFile(c)
	if !ok {
		return
	}
	agentInfo, err := h.db.GetAgentInfo(agentDID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "agent not found"})
		return
	}
	orgID, _ := h.db.GetAgentOrgID(agentDID)
	if err := h.callUpdateAgent(agentInfo.AgentName, agentDID, content, c.GetString(CtxDID), orgID); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("agent service error: %v", err)})
		return
	}
	if err := h.db.UpdateAgentPolicy(agentDID, content); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to save policy: %v", err)})
		return
	}
	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"message": "agent policy updated", "agentDID": agentDID}})
}

// GetAgentPolicy returns the stored policy content for a given agent.
func (h *Handler) GetAgentPolicy(c *gin.Context) {
	agentDID := c.Query("agentDID")
	if agentDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agentDID is required"})
		return
	}

	if !h.authorizeAgent(c, agentDID) {
		return
	}

	policy, err := h.db.GetAgentPolicy(agentDID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch policy: %v", err)})
		return
	}
	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"agentDID": agentDID, "policy": policy}})
}

// fetchAgentChain is a shared helper that calls the Rubix node and returns
// all chain entries (skipping index 0 which is the initial deployment).
func (h *Handler) fetchAgentChain(nftID string) ([]struct {
	TransactionID string
	Initiator     string
	Epoch         int64
	Data          string
}, error) {
	chainURL := fmt.Sprintf("%s://%s/rubix/v1/nfts/%s/chain", h.baseURL.Scheme, h.baseURL.Host, nftID)
	resp, err := http.Get(chainURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var chainResp struct {
		Result []struct {
			TransactionID string `json:"transactionId"`
			Initiator     string `json:"initiator"`
			Epoch         int64  `json:"epoch"`
			Data          string `json:"data"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&chainResp); err != nil {
		return nil, err
	}

	if len(chainResp.Result) <= 0 {
		return nil, nil
	}

	var out []struct {
		TransactionID string
		Initiator     string
		Epoch         int64
		Data          string
	}
	for _, e := range chainResp.Result {
		out = append(out, struct {
			TransactionID string
			Initiator     string
			Epoch         int64
			Data          string
		}{e.TransactionID, e.Initiator, e.Epoch, e.Data})
	}
	return out, nil
}

// GetAgentPolicyHistory returns only updateID + time for each policy update.
// Call GetAgentPolicyUpdate with a specific updateID to get the full policy text.
func (h *Handler) GetAgentPolicyHistory(c *gin.Context) {
	agentDID := c.Query("agentDID")
	if agentDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agentDID is required"})
		return
	}

	if !h.authorizeAgent(c, agentDID) {
		return
	}

	nftID, err := h.db.GetAgentNFTID(agentDID)
	if err != nil || nftID == "" {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "agent NFT not found"})
		return
	}

	entries, err := h.fetchAgentChain(nftID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch chain: %v", err)})
		return
	}

	type historyItem struct {
		UpdateID string `json:"updateID"`
		Time     int64  `json:"time"`
	}
	var history []historyItem
	for _, e := range entries {
		history = append(history, historyItem{UpdateID: e.TransactionID, Time: e.Epoch})
	}
	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"agentDID": agentDID, "nftID": nftID, "history": history}})
}

// GetAgentPolicyUpdate returns the full decoded policy for a specific updateID.
func (h *Handler) GetAgentPolicyUpdate(c *gin.Context) {
	agentDID := c.Query("agentDID")
	updateID := c.Query("updateID")
	if agentDID == "" || updateID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agentDID and updateID are required"})
		return
	}

	if !h.authorizeAgent(c, agentDID) {
		return
	}

	nftID, err := h.db.GetAgentNFTID(agentDID)
	if err != nil || nftID == "" {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "agent NFT not found"})
		return
	}

	entries, err := h.fetchAgentChain(nftID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch chain: %v", err)})
		return
	}

	for _, e := range entries {
		if e.TransactionID != updateID {
			continue
		}
		var data struct {
			Policy string `json:"policy"`
		}
		if err := json.Unmarshal([]byte(e.Data), &data); err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to parse entry data"})
			return
		}
		policyText := data.Policy
		if decoded, decErr := base64.StdEncoding.DecodeString(data.Policy); decErr == nil {
			policyText = string(decoded)
		}
		c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"updateID": updateID, "time": e.Epoch, "policy": policyText}})
		return
	}

	c.JSON(http.StatusNotFound, Response{Status: false, Message: "updateID not found in chain"})
}

// readPolicyFile reads a multipart "file" field from the request,
// validates it is .md or .txt, and returns the content as a string.
func readPolicyFile(c *gin.Context) (string, bool) {
	fileHeader, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "file is required"})
		return "", false
	}

	name := fileHeader.Filename
	if len(name) < 4 {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "file must be .md or .txt"})
		return "", false
	}
	ext := name[len(name)-3:]
	if ext != ".md" && name[len(name)-4:] != ".txt" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "only .md and .txt files are accepted"})
		return "", false
	}

	const maxSize = 1 << 20 // 1 MB
	if fileHeader.Size > maxSize {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "file too large (max 1 MB)"})
		return "", false
	}

	f, err := fileHeader.Open()
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to open file"})
		return "", false
	}
	defer f.Close()

	raw, err := io.ReadAll(f)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to read file"})
		return "", false
	}
	return string(raw), true
}

// AgentsCreationRequestsList returns every request row (any request_type —
// deploy_agent, agent_access, ...), scoped to the whole org for an admin
// caller or to just the caller's own requests otherwise.
func (h *Handler) AgentsCreationRequestsList(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	isAdmin := c.GetBool(CtxIsAdmin)
	creatorDID := c.GetString(CtxDID)
	email := c.GetString(CtxEmail)
	if !isAdmin && creatorDID == "" && email != "" {
		if u, err := h.db.GetOrgUserByEmail(email); err == nil && u.DID != "" {
			creatorDID = u.DID
		}
	}
	log.Printf("[AgentsCreationRequestsList v2-all-types] isAdmin=%v creatorDID=%q orgID=%q page=%s", isAdmin, creatorDID, orgID, c.Query("page"))
	if !isAdmin && creatorDID == "" {
		c.JSON(http.StatusOK, Response{Status: false, Message: "no_did", Data: map[string]string{"email": email}})
		return
	}

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	var (
		total    int
		requests []*db.RequestRecord
		err      error
	)
	if isAdmin {
		total, err = h.db.CountAllRequestsByOrg(orgID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count requests: %v", err)})
			return
		}
		requests, err = h.db.GetAllRequestsByOrg(orgID, pageSize, offset)
	} else {
		total, err = h.db.CountAllRequestsByUser(creatorDID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count requests: %v", err)})
			return
		}
		requests, err = h.db.GetAllRequestsByUser(creatorDID, pageSize, offset)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch requests: %v", err)})
		return
	}
	log.Printf("[AgentsCreationRequestsList v2-all-types] total=%d returned=%d isAdmin=%v", total, len(requests), isAdmin)

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"requestsList": h.buildRequestList(requests),
			"total":        total,
			"page":         page,
			"pageSize":     pageSize,
			"totalPages":   (total + pageSize - 1) / pageSize,
		},
	})
}

func (h *Handler) AgentsCreationRequestsListUser(c *gin.Context) {
	creatorDID := c.GetString(CtxDID)
	email := c.GetString(CtxEmail)
	log.Printf("[AgentsCreationRequestsListUser] ctx did=%q email=%q org_id=%q", creatorDID, email, c.GetString(CtxOrgID))
	if creatorDID == "" && email != "" {
		if u, err := h.db.GetOrgUserByEmail(email); err == nil && u.DID != "" {
			creatorDID = u.DID
			log.Printf("[AgentsCreationRequestsListUser] resolved did=%q from email=%q", creatorDID, email)
		}
	}
	if creatorDID == "" {
		log.Printf("[AgentsCreationRequestsListUser] rejecting — could not resolve DID")
		c.JSON(http.StatusOK, Response{Status: false, Message: "no_did", Data: map[string]string{"email": email}})
		return
	}

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	log.Printf("[AgentsCreationRequestsListUser] querying creator_did=%q request_type=deploy_agent page=%d pageSize=%d offset=%d", creatorDID, page, pageSize, offset)

	total, err := h.db.CountRequestsByUser(creatorDID, "deploy_agent")
	if err != nil {
		log.Printf("[AgentsCreationRequestsListUser] count failed creator_did=%q err=%v", creatorDID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count requests: %v", err)})
		return
	}
	log.Printf("[AgentsCreationRequestsListUser] total matching rows=%d creator_did=%q", total, creatorDID)

	requests, err := h.db.GetRequestsByUser(creatorDID, "deploy_agent", pageSize, offset)
	if err != nil {
		log.Printf("[AgentsCreationRequestsListUser] fetch failed creator_did=%q err=%v", creatorDID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch requests: %v", err)})
		return
	}
	ids := make([]string, 0, len(requests))
	for _, r := range requests {
		ids = append(ids, r.RequestID)
	}
	log.Printf("[AgentsCreationRequestsListUser] returning %d row(s) creator_did=%q request_ids=%v", len(requests), creatorDID, ids)

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"requestsList": h.buildRequestList(requests),
			"total":        total,
			"page":         page,
			"pageSize":     pageSize,
			"totalPages":   (total + pageSize - 1) / pageSize,
		},
	})
}

func (h *Handler) AgentsCreationRequestsCreate(c *gin.Context) {
	creatorDID := c.GetString(CtxDID)
	orgID := c.GetString(CtxOrgID)
	if creatorDID == "" || orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing auth context"})
		return
	}

	// Support both JSON and multipart/form-data.
	agentName := c.PostForm("agentName")
	agentID := c.PostForm("agentID")
	requestInfo := c.PostForm("requestInfo")
	policy := ""

	contentType := c.GetHeader("Content-Type")
	if strings.Contains(contentType, "application/json") {
		var body struct {
			AgentName   string `json:"agentName"`
			AgentID     string `json:"agentID"`
			RequestInfo string `json:"requestInfo"`
			Policy      string `json:"policy"`
		}
		if err := c.ShouldBindJSON(&body); err == nil {
			agentName = body.AgentName
			agentID = body.AgentID
			requestInfo = body.RequestInfo
			policy = body.Policy
		}
	} else {
		// Multipart: try file upload first, then plain form field.
		if fh, err := c.FormFile("policy"); err == nil {
			f, err := fh.Open()
			if err == nil {
				defer f.Close()
				raw, _ := io.ReadAll(f)
				policy = string(raw)
			}
		}
		if policy == "" {
			policy = c.PostForm("policy")
		}
	}

	if agentName == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agentName is required"})
		return
	}

	if agentID != "" {
		if exists, err := h.db.ActiveRequestExistsForAgent(agentID); err != nil {
			log.Printf("[AgentsCreationRequestsCreate] ActiveRequestExistsForAgent check failed agentID=%q err=%v", agentID, err)
		} else if exists {
			log.Printf("[AgentsCreationRequestsCreate] duplicate request blocked agentID=%q", agentID)

			// c.JSON(http.StatusConflict, Response{Status: false, Message: "an active request for this agent is already pending or approved"})
			c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"requestID": "duplicate"}})

			return
		}
	}

	id := uuid.New().String()
	if err := h.db.CreateRequest(id, "deploy_agent", policy, creatorDID, agentID, agentName, requestInfo, orgID); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to create request: %v", err)})
		return
	}

	// Notify all admins in the org.
	log.Printf("[AgentsCreationRequestsCreate] looking up all admins for orgID=%q", orgID)
	adminEmails, adminErr := h.db.GetAllAdminEmailsByOrgID(orgID)
	if adminErr != nil {
		log.Printf("[AgentsCreationRequestsCreate] GetAllAdminEmailsByOrgID failed orgID=%q err=%v", orgID, adminErr)
	} else if len(adminEmails) == 0 {
		log.Printf("[AgentsCreationRequestsCreate] no admin emails found for orgID=%q — check new_admins table has email column populated", orgID)
	} else {
		requesterName, _, _ := h.db.GetOrgUserEmailByDID(creatorDID)
		log.Printf("[AgentsCreationRequestsCreate] found %d admin email(s)=%v requester=%q agentName=%q requestID=%q", len(adminEmails), adminEmails, requesterName, agentName, id)
		for _, adminEmail := range adminEmails {
			if strings.TrimSpace(adminEmail) == "" {
				log.Printf("[AgentsCreationRequestsCreate] skipping admin with empty email")
				continue
			}
			log.Printf("[AgentsCreationRequestsCreate] sending email to admin=%q", adminEmail)
			h.sendMail(email.AgentCreationRequestNew(adminEmail, agentName, requesterName, id))
		}
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"requestID": id}})
}

func (h *Handler) AgentsCreationRequestsEdit(c *gin.Context) {
	creatorDID := c.GetString(CtxDID)
	if creatorDID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing auth context"})
		return
	}

	var req struct {
		RequestID   string `json:"requestID"`
		AgentName   string `json:"agentName"`
		Policy      string `json:"policy"`
		RequestInfo string `json:"requestInfo"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.RequestID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "requestID is required"})
		return
	}

	existing, err := h.db.GetRequestByID(req.RequestID)
	if err != nil {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "request not found"})
		return
	}
	if !h.db.SameUserDID(existing.CreatorDID, creatorDID) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "not authorized to edit this request"})
		return
	}
	if existing.Status != "pending" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "can only edit pending requests"})
		return
	}

	if err := h.db.UpdateRequest(req.RequestID, req.AgentName, req.Policy, req.RequestInfo); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to update request: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"requestID": req.RequestID}})
}

func (h *Handler) AgentCreationRequestSubmit(c *gin.Context) {
	if !c.GetBool(CtxIsAdmin) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "admin access required"})
		return
	}

	var req struct {
		RequestID string `json:"requestID"`
		Status    string `json:"status"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.RequestID == "" || req.Status == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "requestID and status are required"})
		return
	}
	if req.Status != "approved" && req.Status != "rejected" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "status must be 'approved' or 'rejected'"})
		return
	}

	existing, err := h.db.GetRequestByID(req.RequestID)
	if err != nil {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "request not found"})
		return
	}

	submitStart := time.Now()
	if req.Status == "approved" {
		policy := existing.Policy
		if policy == "" {
			policy = "default policy"
		}
		adminDID := c.GetString(CtxDID)
		agentDID := existing.AgentDID
		log.Printf("[AgentCreationRequestSubmit] calling create-agent requestID=%s agentDID=%s agentName=%s adminDID=%s", req.RequestID, existing.AgentDID, existing.AgentName, adminDID)
		callStart := time.Now()
		nftID, err := h.callCreateAgent(existing.AgentName, policy, adminDID, existing.OrgID, agentDID)
		log.Printf("[AgentCreationRequestSubmit] create-agent call took %s", time.Since(callStart))
		if err != nil {
			log.Printf("[AgentCreationRequestSubmit] create-agent error after %s: %v", time.Since(callStart), err)
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("agent service error: %v", err)})
			return
		}
		log.Printf("[AgentCreationRequestSubmit] create-agent returned nftID=%s", nftID)
		if nftID == "" {
			nftID = uuid.New().String()
		}
		dbStart := time.Now()
		if err := h.db.UpsertAgentFromNFT(nftID, existing.AgentDID, existing.CreatorDID, existing.OrgID, policy, existing.AgentName); err != nil {
			log.Printf("[AgentCreationRequestSubmit] StoreNewAgent error: %v", err)
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to store agent: %v", err)})
			return
		}
		log.Printf("[AgentCreationRequestSubmit] agent stored agentDID=%s nftID=%s (db took %s)", existing.AgentDID, nftID, time.Since(dbStart))
	}

	if err := h.db.UpdateRequestStatus(req.RequestID, req.Status); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to update status: %v", err)})
		return
	}

	// Notify the request creator.
	if userName, userEmail, err := h.db.GetOrgUserEmailByDID(existing.CreatorDID); err == nil {
		h.sendMail(email.AgentCreationRequestStatus(userEmail, userName, existing.AgentName, req.Status))
	}

	log.Printf("[AgentCreationRequestSubmit] total request took %s requestID=%s status=%s", time.Since(submitStart), req.RequestID, req.Status)
	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"requestID": req.RequestID, "status": req.Status}})
}

func (h *Handler) AgentInfoEdit(c *gin.Context) {
	if !c.GetBool(CtxIsAdmin) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "admin access required"})
		return
	}

	var req struct {
		AgentDID  string `json:"agentDID"`
		AgentName string `json:"agentName"`
		Policy    string `json:"policy"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.AgentDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agentDID is required"})
		return
	}

	// Look up org and NFT ID for the agent to pass to the update endpoint.
	orgID, _ := h.db.GetAgentOrgID(req.AgentDID)
	nftID, _ := h.db.GetAgentNFTID(req.AgentDID)
	if err := h.callUpdateAgent(req.AgentName, nftID, req.Policy, c.GetString(CtxDID), orgID); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("agent service error: %v", err)})
		return
	}

	if err := h.db.UpdateAgentInfo(req.AgentDID, req.AgentName, req.Policy); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to update agent info: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"agentDID": req.AgentDID}})
}

func (h *Handler) AgentAccessRequestsListOrg(c *gin.Context) {
	if !c.GetBool(CtxIsAdmin) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "admin access required"})
		return
	}

	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	total, err := h.db.CountRequestsByOrg(orgID, "agent_access")
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count requests: %v", err)})
		return
	}

	requests, err := h.db.GetRequestsByOrg(orgID, "agent_access", pageSize, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch requests: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"requestsList": h.buildRequestList(requests),
			"total":        total,
			"page":         page,
			"pageSize":     pageSize,
			"totalPages":   (total + pageSize - 1) / pageSize,
		},
	})
}

func (h *Handler) AgentAccessRequestsListUser(c *gin.Context) {
	userDID := c.GetString(CtxDID)
	if userDID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing auth context"})
		return
	}

	const pageSize = 10
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * pageSize

	total, err := h.db.CountRequestsByUser(userDID, "agent_access")
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count requests: %v", err)})
		return
	}

	requests, err := h.db.GetRequestsByUser(userDID, "agent_access", pageSize, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch requests: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{
		Status: true,
		Data: gin.H{
			"requestsList": h.buildRequestList(requests),
			"total":        total,
			"page":         page,
			"pageSize":     pageSize,
			"totalPages":   (total + pageSize - 1) / pageSize,
		},
	})
}

func (h *Handler) AgentAccessRequestSubmit(c *gin.Context) {
	if !c.GetBool(CtxIsAdmin) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "admin access required"})
		return
	}

	var req struct {
		RequestID string `json:"requestID"`
		Status    string `json:"status"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.RequestID == "" || req.Status == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "requestID and status are required"})
		return
	}
	if req.Status != "approved" && req.Status != "rejected" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "status must be 'approved' or 'rejected'"})
		return
	}

	existing, err := h.db.GetRequestByID(req.RequestID)
	if err != nil {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "request not found"})
		return
	}

	if req.Status == "approved" {
		if existing.CreatorDID == "" || existing.AgentDID == "" {
			c.JSON(http.StatusBadRequest, Response{Status: false, Message: "request missing user or agent info"})
			return
		}
		if err := h.db.AddAgentToUserAccessList(existing.CreatorDID, existing.AgentDID); err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to grant agent access: %v", err)})
			return
		}
	}

	if err := h.db.UpdateRequestStatus(req.RequestID, req.Status); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to update status: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"requestID": req.RequestID, "status": req.Status}})
}

func (h *Handler) RegisterUser(c *gin.Context) {
	var req struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		Password string `json:"password"`
		OrgID    string `json:"orgID"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Email == "" || req.Password == "" || req.OrgID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "email, password and orgID are required"})
		return
	}

	passwordHash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: "failed to hash password"})
		return
	}

	// Generate a unique api_key.
	apiKey := uuid.New().String()

	if err := h.db.RegisterOrgUser(apiKey, req.OrgID, req.Name, req.Email, string(passwordHash)); err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to register user: %v", err)})
		return
	}

	h.sendMail(email.UserRegistration(req.Email, req.Name))

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{
		"api_key": apiKey,
		"name":    req.Name,
		"email":   req.Email,
		"orgID":   req.OrgID,
	}})
}

// GET /dashboard/v1/threat-by-id?threat_id=intent-abc-threat-3
func (h *Handler) ThreatByID(c *gin.Context) {
	threatID := c.Query("threat_id")
	if threatID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "threat_id is required"})
		return
	}

	threat, err := h.db.GetThreatByID(threatID)
	if err != nil {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: fmt.Sprintf("threat %s not found", threatID)})
		return
	}
	// A threat is visible to whoever may see its intent.
	if !h.authorizeIntent(c, threat.IntentID, c.GetString(CtxOrgID)) {
		return
	}

	codeInfo, err := h.threatCodeInfo(threat.ThreatCode)
	if err != nil {
		log.Printf("[ThreatByID] threat code %d lookup: %v", threat.ThreatCode, err)
	}

	data := gin.H{
		"id":             threat.ID,
		"intent_id":      threat.IntentID,
		"interaction_id": threat.InteractionID,
		"time":           threat.Time.UTC().Format(time.RFC3339),
		"threat_code":    threat.ThreatCode,
		"message":        threat.Message,
	}
	if codeInfo != nil {
		data["title"] = codeInfo.Title
		data["severity"] = codeInfo.Severity
		data["description"] = codeInfo.Description
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: data})
}

// cbacGuardCodes are the guard/CBAC pipeline codes whose seeded threat_codes
// title is only a generic fallback — the cbac-decisions service holds the
// specific reason for these, so fetchCbacDecisionReason is preferred for them.
var cbacGuardCodes = map[int]bool{
	3001: true, // Guard: Intended Action Empty
	3002: true, // Guard: Policy Lookup Failed
	3003: true, // Guard: No Policy Available
	3004: true, // Guard: Policy Index Failed
	3005: true, // Guard: Policy No Content
	3101: true, // Check 1: Drift Deny
	3201: true, // Tier 1: Gap Allow
	3202: true, // Tier 1: Gap Deny
	3301: true, // Tier 2: No Allowed Chunks
	3302: true, // Tier 2: Entailment Allow
	3303: true, // Tier 2: Contradiction Deny
	3401: true, // Tier 3: No Backend
	3402: true, // Tier 3: LLM Error
	3403: true, // Tier 3: LLM Keyword Deny
	3404: true, // Tier 3: LLM Keyword Allow
	3405: true, // Tier 3: LLM Inconclusive
	3406: true, // Tier 3: LLM Allow
	3407: true, // Tier 3: LLM Deny
	3408: true, // Tier 3: LLM Advise
	3409: true, // Tier 3: LLM Malformed
}

// fetchCbacDecisionReason calls the cbac-decisions service for the given envelope hash
// and returns the "reason" field from the response. Returns empty string on any error.
func (h *Handler) fetchCbacDecisionReason(hash string) string {
	if h.cbacServiceURL == "" || hash == "" {
		log.Printf("[cbac] skipping lookup — cbacServiceURL=%q hash=%q", h.cbacServiceURL, hash)
		return ""
	}
	url, err := joinURL(h.cbacServiceURL, "decisions", "by-hash", hash)
	if err != nil {
		log.Printf("[cbac] decision reason: %v", err)
		return ""
	}
	log.Printf("[cbac] GET %s", url)
	resp, err := http.Get(url)
	if err != nil {
		log.Printf("[cbac] GET %s: request error: %v", url, err)
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("[cbac] GET %s: status %d", url, resp.StatusCode)
		return ""
	}
	// Responses are wrapped: {"success": bool, "message": string, "data": {...}}.
	var body struct {
		Success bool `json:"success"`
		Data    struct {
			Reason string `json:"reason"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		log.Printf("[cbac] GET %s: decode response for hash=%s: %v", url, hash, err)
		return ""
	}
	if !body.Success {
		log.Printf("[cbac] GET %s: success=false", url)
		return ""
	}
	log.Printf("[cbac] GET %s: status %d reason=%q", url, resp.StatusCode, body.Data.Reason)
	return body.Data.Reason
}

// LHIScoreEntry is one trust-edge record returned by the cbac-service
// lhi-scores endpoint — an agent's observed trust score against one callee
// (tool/agent) it has interacted with.
type LHIScoreEntry struct {
	CalleeName         string  `json:"callee_name"`
	CalleeType         string  `json:"callee_type"`
	MCPDID             string  `json:"mcp_did"`
	IntentScore        float64 `json:"intent_score"`
	PolicyScore        float64 `json:"policy_score"`
	HallucinationScore float64 `json:"hallucination_score"`
	Trust              float64 `json:"trust"`
	CreatedAt          string  `json:"created_at"`
}

// fetchAgentLHIScores calls the cbac-service lhi-scores endpoint for the given
// batch of agent DIDs and returns the per-agent score lists it reports.
func (h *Handler) fetchAgentLHIScores(agentIDs []string) (map[string][]LHIScoreEntry, error) {
	if h.cbacServiceURL == "" {
		return nil, fmt.Errorf("cbac service url not configured")
	}
	if len(agentIDs) == 0 {
		return map[string][]LHIScoreEntry{}, nil
	}

	reqBody, err := json.Marshal(struct {
		AgentIDs []string `json:"agent_ids"`
	}{AgentIDs: agentIDs})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %v", err)
	}

	url, err := joinURL(h.cbacServiceURL, "lhi-scores")
	if err != nil {
		return nil, err
	}
	log.Printf("[cbac] POST %s agent_ids=%v", url, agentIDs)
	resp, err := http.Post(url, "application/json", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("request error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	// Wrapped the same way as /decisions/by-hash: {success, message, data}.
	var body struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Data    struct {
			Agents map[string][]LHIScoreEntry `json:"agents"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("decode response: %v", err)
	}
	if !body.Success {
		return nil, fmt.Errorf("cbac service reported failure: %s", body.Message)
	}
	log.Printf("[cbac] POST %s: %s", url, body.Message)
	return body.Data.Agents, nil
}

// GET /dashboard/v1/agent-lhi-scores?agentDID=...
// Calls the cbac-service lhi-scores endpoint for a single agent (scoped to
// the caller's org) and returns its trust-edge scores as-is.
func (h *Handler) AgentLHIScores(c *gin.Context) {
	agentDID := c.Query("agentDID")
	if agentDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "agentDID is required"})
		return
	}

	if !h.authorizeAgent(c, agentDID) {
		return
	}

	agents, err := h.fetchAgentLHIScores([]string{agentDID})
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch lhi scores: %v", err)})
		return
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{
		"agentDID": agentDID,
		"scores":   agents[agentDID],
	}})
}

// GET /dashboard/v1/tool-agent-scores?toolDID=...
// Returns, for every agent that has ever contacted this tool (new_tools.agents_list,
// populated in handleIntentWorkflow), that agent's name plus its intent/policy/
// hallucination/trust scores against this specific tool — sourced from the
// cbac-service lhi-scores endpoint and filtered down to the entry matching
// this tool's name.
func (h *Handler) ToolAgentScores(c *gin.Context) {
	toolDID := c.Query("toolDID")
	orgID := c.GetString(CtxOrgID)
	if toolDID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "toolDID is required"})
		return
	}

	toolName, agentDIDs, err := h.db.GetToolAgentsList(toolDID, orgID)
	if err != nil {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "tool not found"})
		return
	}

	type toolAgentScore struct {
		AgentDID           string  `json:"agentDID"`
		AgentName          string  `json:"agentName"`
		IntentScore        float64 `json:"intentScore"`
		PolicyScore        float64 `json:"policyScore"`
		HallucinationScore float64 `json:"hallucinationScore"`
		Trust              float64 `json:"trust"`
	}
	result := make([]toolAgentScore, 0, len(agentDIDs))

	if len(agentDIDs) > 0 {
		agentScores, err := h.fetchAgentLHIScores(agentDIDs)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch lhi scores: %v", err)})
			return
		}
		for _, agentDID := range agentDIDs {
			item := toolAgentScore{
				AgentDID:  agentDID,
				AgentName: h.resolveActorName(agentDID, ""),
			}
			// Each agent's score list covers every callee it has talked to —
			// pick the entry for this tool specifically. Match on the tool's
			// DID (mcp_did) rather than its display name: the cbac-service's
			// callee_name isn't guaranteed to line up with new_tools.name.
			// Note: DID-tagged entries come back with callee_type "mcp_tool"
			// (not "tool"), so key off mcp_did alone rather than also
			// requiring callee_type == "tool".
			for _, s := range agentScores[agentDID] {
				if s.MCPDID != "" && s.MCPDID == toolDID {
					item.IntentScore = s.IntentScore
					item.PolicyScore = s.PolicyScore
					item.HallucinationScore = s.HallucinationScore
					item.Trust = s.Trust
					break
				}
			}
			result = append(result, item)
		}
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{
		"toolDID":  toolDID,
		"toolName": toolName,
		"agents":   result,
	}})
}

// GET /dashboard/v1/threat-events?page=1&limit=10
func (h *Handler) ThreatEvents(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	limit := 10
	if l, err := strconv.Atoi(c.Query("limit")); err == nil && l > 0 {
		limit = l
	}
	page := 1
	if p, err := strconv.Atoi(c.Query("page")); err == nil && p > 0 {
		page = p
	}
	offset := (page - 1) * limit

	threats, total, err := h.db.GetThreats(orgID, callerScope(c), limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch threats: %v", err)})
		return
	}

	type threatItem struct {
		ID            string `json:"id"`
		IntentID      string `json:"intent_id"`
		InteractionID string `json:"interaction_id"`
		Time          string `json:"time"`
		ThreatCode    int    `json:"threat_code"`
		Message       string `json:"message"`
	}
	items := make([]threatItem, 0, len(threats))
	for _, t := range threats {
		items = append(items, threatItem{
			ID:            t.ID,
			IntentID:      t.IntentID,
			InteractionID: t.InteractionID,
			Time:          t.Time.UTC().Format(time.RFC3339),
			ThreatCode:    t.ThreatCode,
			Message:       t.Message,
		})
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{
		"threats": items,
		"total":   total,
		"page":    page,
		"limit":   limit,
	}})
}

// GET /dashboard/v1/top-threats
func (h *Handler) TopThreats(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	isAdmin := c.GetBool(CtxIsAdmin)
	userDID := c.GetString(CtxDID)

	var top []*db.TopThreatRecord
	var err error
	if isAdmin {
		top, err = h.db.GetTopThreats(orgID)
	} else {
		top, err = h.db.GetTopThreatsByUser(userDID, orgID)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch top threats: %v", err)})
		return
	}

	type topItem struct {
		ThreatCode string `json:"threat_code"`
		Title      string `json:"title"`
		Severity   string `json:"severity"`
		Count      int    `json:"count"`
	}
	items := make([]topItem, 0, len(top))
	for _, t := range top {
		item := topItem{ThreatCode: strconv.Itoa(t.ThreatCode), Title: t.Title, Severity: t.Severity, Count: t.Count}
		if t.ThreatCode == db.UnknownThreatCode {
			item.ThreatCode = unknownThreatCodeParam
			item.Title, item.Severity = h.unknownThreat.Title, h.unknownThreat.Severity
		}
		items = append(items, item)
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: items})
}

// threatCodeInfo returns code's title, severity and description, or the
// Unknown entry from error_code.json when code is not a tracked code. Other
// lookup failures are returned as errors.
func (h *Handler) threatCodeInfo(code int) (*db.ThreatCodeRecord, error) {
	rec, err := h.db.GetThreatCodeDetail(code)
	if errors.Is(err, sql.ErrNoRows) {
		unknown := h.unknownThreat
		return &unknown, nil
	}
	return rec, err
}

// unknownThreatCodeParam is how the Unknown bucket's threat_code appears in
// /top-threats and is passed back to /threat-detail. Internally the bucket is
// db.UnknownThreatCode; 0 is reserved for it and may not be a tracked code.
const unknownThreatCodeParam = "0"

// GET /dashboard/v1/threat-detail?threat_code=2001
// threat_code=0 lists every threat whose code is not in error_code.json
// (including threats stored with no code).
func (h *Handler) ThreatDetail(c *gin.Context) {
	orgID := c.GetString(CtxOrgID)
	if orgID == "" {
		c.JSON(http.StatusUnauthorized, Response{Status: false, Message: "missing org context"})
		return
	}

	var codeInfo *db.ThreatCodeRecord
	code := db.UnknownThreatCode
	if param := c.Query("threat_code"); param == unknownThreatCodeParam || param == "0000" || param == "unknown" {
		unknown := h.unknownThreat
		codeInfo = &unknown
	} else {
		var err error
		if code, err = strconv.Atoi(param); err != nil || code == db.UnknownThreatCode {
			c.JSON(http.StatusBadRequest, Response{Status: false, Message: "threat_code is required"})
			return
		}
		if codeInfo, err = h.db.GetThreatCodeDetail(code); err != nil {
			c.JSON(http.StatusNotFound, Response{Status: false, Message: fmt.Sprintf("threat code %d not found", code)})
			return
		}
	}

	threats, total, err := h.db.GetThreatsByCode(orgID, code, callerScope(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch threats: %v", err)})
		return
	}

	type threatItem struct {
		ID            string `json:"id"`
		IntentID      string `json:"intent_id"`
		InteractionID string `json:"interaction_id"`
		Time          string `json:"time"`
		Message       string `json:"message"`
	}
	items := make([]threatItem, 0, len(threats))
	for _, t := range threats {
		items = append(items, threatItem{
			ID:            t.ID,
			IntentID:      t.IntentID,
			InteractionID: t.InteractionID,
			Time:          t.Time.UTC().Format(time.RFC3339),
			Message:       t.Message,
		})
	}

	var threatCode any = codeInfo.Code
	if codeInfo.Code == db.UnknownThreatCode {
		threatCode = unknownThreatCodeParam
	}
	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{
		"threat_code": threatCode,
		"title":       codeInfo.Title,
		"severity":    codeInfo.Severity,
		"description": codeInfo.Description,
		"count":       total,
		"threats":     items,
	}})
}
