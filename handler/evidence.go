package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"agentdna-ratelimit-auth/db"

	"github.com/gin-gonic/gin"
)

// authEvidenceInput is one record as an observation point sends it.
type authEvidenceInput struct {
	RequestID    string  `json:"request_id"`
	Source       string  `json:"source"`
	RunID        string  `json:"run_id"`
	AuthMethod   string  `json:"auth_method"`
	CredentialID string  `json:"credential_id"`
	IdentityID   *string `json:"identity_id"`
	IdentityName *string `json:"identity_name"`
	AuthStatus   string  `json:"auth_status"`
	KeyVersion   string  `json:"key_version"`
	Destination  string  `json:"destination"`

	// Seconds since 1970, from the observer's own clock. A pointer so a
	// record that leaves it out is stored with the database's time instead.
	ObservedAt *float64 `json:"observed_at"`

	// The intent the request ran under, as the observer knows it.
	IntentID string         `json:"intent_id"`
	Checks   []db.AuthCheck `json:"checks"`
	// The API / MCP gateway or server that saw the request.
	ResInfo *struct {
		Name    string `json:"name"`
		KeyHash string `json:"key_hash"`
	} `json:"res_info"`

	// Any of these can be missing, null or empty.
	StatusCode         *int     `json:"status_code"`
	SealedCredentialID string   `json:"sealed_credential_id"`
	Audience           []string `json:"audience"`
	// Seconds since 1970, copied from an unverified token. A float so that a
	// nonsense value can't fail the whole batch; see expiresAt.
	ExpiresAt *float64 `json:"expires_at"`
	Scopes    []string `json:"scopes"`
	Roles     []string `json:"roles"`
}

// maxExpiresAt is the end of the year 9999, the last a timestamp can show in JSON.
const maxExpiresAt = 253402300799

// expiresAt is expires_at in whole seconds, or nil when it is missing or not a
// usable time.
func (in *authEvidenceInput) expiresAt() *int64 {
	if in.ExpiresAt == nil || *in.ExpiresAt < 0 || *in.ExpiresAt > maxExpiresAt {
		return nil
	}
	s := int64(*in.ExpiresAt)
	return &s
}

// StoreAuthEvidence takes authentication evidence from an observation point.
//
//	POST /core/v1/auth-evidence
//	Header: X-Admin-Service-Key or X-API-Key
//	Body:   {"records": [ ... ]}
//
// The AgentDNA gateway has no API key: it sends its admin service key, and its
// records belong to this middleware's organization.
//
// A batch, because one run makes many calls and a request per call from inside
// a request path is a lot of connections.
//
// Nothing is checked against a workflow here: the signed chain only arrives
// when the run finishes. Records are stored as they come and matched at read
// time, which is also what quarantines records naming a request we never saw.
func (h *Handler) StoreAuthEvidence(c *gin.Context) {
	orgID := h.orgID
	if !h.validAdminServiceKey(c) {
		user, ok := h.userFromAPIKey(c)
		if !ok {
			log.Printf("[auth-evidence] store: rejected, no valid admin service key or API key status=%d", c.Writer.Status())
			return
		}
		orgID = user.OrgID
	}

	raw, err := io.ReadAll(c.Request.Body)
	if err != nil {
		log.Printf("[auth-evidence] store: read body failed org=%s err=%v", orgID, err)
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid body"})
		return
	}
	// The body exactly as the observer sent it, before any field is dropped
	// by the struct below.
	log.Printf("[auth-evidence] store: raw body org=%s: %s", orgID, raw)

	var body struct {
		Records []authEvidenceInput `json:"records"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		log.Printf("[auth-evidence] store: invalid body org=%s err=%v", orgID, err)
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid body"})
		return
	}
	log.Printf("[auth-evidence] store: received %d record(s) org=%s", len(body.Records), orgID)

	stored := 0
	var storedRequests []string // for one warnings recompute after the batch
	var rejectedCreds []string  // keys with a newly stored rejection, checked for auto-flagging
	for idx, in := range body.Records {
		log.Printf("[auth-evidence] store: record[%d] request_id=%q source=%q run_id=%q auth_method=%q credential_id=%q identity_id=%s identity_name=%s auth_status=%q key_version=%q destination=%q observed_at=%s",
			idx, in.RequestID, in.Source, in.RunID, in.AuthMethod, in.CredentialID, logStrPtr(in.IdentityID), logStrPtr(in.IdentityName),
			in.AuthStatus, in.KeyVersion, in.Destination, logFloatPtr(in.ObservedAt))
		log.Printf("[auth-evidence] store: record[%d] intent_id=%q checks=%v res_info=%s",
			idx, in.IntentID, in.Checks, logResInfo(in.ResInfo != nil, in.resName(), in.resKeyHash()))
		if in.RequestID == "" || in.Source == "" {
			log.Printf("[auth-evidence] store: record[%d] SKIPPED: request_id and source are required", idx)
			continue
		}
		record := &db.AuthEvidenceRecord{
			RequestID:    in.RequestID,
			Source:       in.Source,
			RunID:        in.RunID,
			AuthMethod:   in.AuthMethod,
			CredentialID: in.CredentialID,
			IdentityID:   in.IdentityID,
			IdentityName: in.IdentityName,
			AuthStatus:   in.AuthStatus,
			KeyVersion:   in.KeyVersion,
			Destination:  in.Destination,
			ObservedAt:   in.ObservedAt,
			IntentID:     strings.TrimSpace(in.IntentID),
			Checks:       in.Checks,
			ResName:      in.resName(),
			ResKeyHash:   in.resKeyHash(),

			StatusCode:         in.StatusCode,
			SealedCredentialID: in.SealedCredentialID,
			Audience:           in.Audience,
			ExpiresAt:          in.expiresAt(),
			Scopes:             in.Scopes,
			Roles:              in.Roles,
		}
		inserted, err := h.db.StoreAuthEvidence(record, orgID)
		switch {
		case err != nil:
			log.Printf("[auth-evidence] store: record[%d] request_id=%q FAILED: %v", idx, in.RequestID, err)
		case !inserted:
			log.Printf("[auth-evidence] store: record[%d] request_id=%q source=%q destination=%q already stored, ignored", idx, in.RequestID, in.Source, in.Destination)
		default:
			log.Printf("[auth-evidence] store: record[%d] request_id=%q stored", idx, in.RequestID)
			stored++
			storedRequests = append(storedRequests, record.RequestID)
			if record.CredentialID != "" && strings.EqualFold(strings.TrimSpace(record.AuthStatus), "rejected") {
				rejectedCreds = append(rejectedCreds, record.CredentialID)
			}
			if record.Source == SourceServerOut {
				h.recordResourceAccess(idx, record)
			}
		}
	}
	log.Printf("[auth-evidence] store: stored %d of %d record(s) org=%s", stored, len(body.Records), orgID)

	// A key over the rejection limit is flagged first, so the recompute below
	// already sees it as flagged (5107).
	h.flagCredentialsOnRejections(rejectedCreds)

	h.syncTools(storedRequests)

	// Any source, not only server_out: credential rules need every record.
	// When the interaction has not landed yet this finds nothing, and the
	// intent-side recompute covers it.
	if len(storedRequests) > 0 {
		h.recomputeWarnings(storedRequests, "", "")
	}

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{"stored": stored}})
}

// syncTools registers the tools named in these requests' evidence and links
// them to their interactions (see db.SyncTools). A failure is logged, not
// returned: the evidence and the interactions are already stored.
func (h *Handler) syncTools(signatures []string) {
	if err := h.db.SyncTools(signatures); err != nil {
		log.Printf("[tools] sync of %d request(s) FAILED: %v", len(signatures), err)
	}
}

// recordResourceAccess adds a stored server_out record to resources. When the
// request's interaction has not landed yet nothing is written here; the
// interaction side picks it up (RecordResourcesForRequest).
//
// A failure is logged, not returned: the evidence itself is already stored.
func (h *Handler) recordResourceAccess(idx int, r *db.AuthEvidenceRecord) {
	n, err := h.db.RecordResourceAccess(r.RequestID, r.Destination, r.CredentialID, r.AuthMethod)
	switch {
	case err != nil:
		log.Printf("[resources] record[%d] request_id=%q destination=%q FAILED: %v", idx, r.RequestID, r.Destination, err)
	case n == 0:
		log.Printf("[resources] record[%d] request_id=%q destination=%q no interaction yet, will record when it lands", idx, r.RequestID, r.Destination)
	default:
		log.Printf("[resources] record[%d] request_id=%q destination=%q credential_id=%q recorded", idx, r.RequestID, r.Destination, r.CredentialID)
	}
}

func (in *authEvidenceInput) resName() string {
	if in.ResInfo == nil {
		return ""
	}
	return strings.TrimSpace(in.ResInfo.Name)
}

func (in *authEvidenceInput) resKeyHash() string {
	if in.ResInfo == nil {
		return ""
	}
	return strings.TrimSpace(in.ResInfo.KeyHash)
}

func logResInfo(present bool, name, keyHash string) string {
	if !present {
		return "<none>"
	}
	return fmt.Sprintf("{name=%q key_hash=%q}", name, keyHash)
}

// AuthCheckEntry is one check the observer ran on a request, as the API
// returns it.
type AuthCheckEntry struct {
	CheckType string `json:"checkType"`
	Status    string `json:"status"`
	Message   string `json:"message"`
}

// ResInfoEntry is the API / MCP gateway or server that saw a request.
type ResInfoEntry struct {
	Name    string `json:"name"`
	KeyHash string `json:"keyHash"`
}

func authCheckEntries(checks []db.AuthCheck) []AuthCheckEntry {
	out := make([]AuthCheckEntry, 0, len(checks))
	for _, c := range checks {
		out = append(out, AuthCheckEntry{CheckType: c.CheckType, Status: c.Status, Message: c.Message})
	}
	return out
}

// TokenFacts are the evidence fields that can be unknown, as the API returns
// them: null when the observer could not tell, never "none" or "no limits".
type TokenFacts struct {
	StatusCode         *int       `json:"statusCode"`
	SealedCredentialID *string    `json:"sealedCredentialID"`
	Audience           []string   `json:"audience"`
	ExpiresAt          *time.Time `json:"expiresAt"`
	Scopes             []string   `json:"scopes"`
	Roles              []string   `json:"roles"`
}

func tokenFacts(r *db.AuthEvidenceRecord) TokenFacts {
	f := TokenFacts{StatusCode: r.StatusCode, Audience: r.Audience, Scopes: r.Scopes, Roles: r.Roles}
	if r.SealedCredentialID != "" {
		f.SealedCredentialID = &r.SealedCredentialID
	}
	if r.ExpiresAt != nil {
		t := time.Unix(*r.ExpiresAt, 0).UTC()
		f.ExpiresAt = &t
	}
	return f
}

// authEvidenceRow is one stored auth_evidence row as the dashboard sees it.
type authEvidenceRow struct {
	RequestID    string     `json:"requestID"`
	Source       string     `json:"source"`
	RunID        string     `json:"runID"`
	AuthMethod   string     `json:"authMethod"`
	CredentialID string     `json:"credentialID"`
	IdentityID   *string    `json:"identityID"`
	IdentityName *string    `json:"identityName"`
	AuthStatus   string     `json:"authStatus"`
	KeyVersion   string     `json:"keyVersion"`
	Destination  string     `json:"destination"`
	ObservedAt   *time.Time `json:"observedAt"`

	IntentID string           `json:"intentID"`
	Checks   []AuthCheckEntry `json:"checks"`
	ResInfo  ResInfoEntry     `json:"resInfo"`
	TokenFacts
}

// interactionAuthEvidence is one interaction of the intent with the evidence
// rows whose request_id matches its signature.
type interactionAuthEvidence struct {
	// Branch is the txn's branch number ("1", "2", ...) and Position the hop's
	// place in that branch, so two branches can share a Position. The order of
	// the list itself is branch by branch (see interactionOrder).
	Position      int               `json:"position"`
	Branch        string            `json:"branch"`
	InteractionID string            `json:"interactionID"`
	Signature     string            `json:"signature"`
	From          string            `json:"from"`
	FromName      string            `json:"fromName"`
	To            string            `json:"to"`
	ToName        string            `json:"toName"`
	Type          string            `json:"type"`
	Time          time.Time         `json:"time"`
	Evidence      []authEvidenceRow `json:"evidence"`
}

// buildIntentAuthEvidence lines evidence up with the intent's interactions in
// hop order (see interactionOrder), keeping only interactions that have at least one evidence row.
// Rows within a hop are ordered by observation time, then source, then
// destination, so the same evidence always reads the same way.
func buildIntentAuthEvidence(
	interactions []*db.InteractionRecord,
	byRequest map[string][]*db.AuthEvidenceRecord,
) []interactionAuthEvidence {
	byID := make(map[string]*db.InteractionRecord, len(interactions))
	for _, i := range interactions {
		byID[i.InteractionID] = i
	}

	out := make([]interactionAuthEvidence, 0)
	for _, ref := range interactionOrder(interactions) {
		records := byRequest[ref.Signature]
		if ref.Signature == "" || len(records) == 0 {
			continue
		}

		rows := make([]authEvidenceRow, 0, len(records))
		for _, r := range records {
			row := authEvidenceRow{
				RequestID:    r.RequestID,
				Source:       r.Source,
				RunID:        r.RunID,
				AuthMethod:   r.AuthMethod,
				CredentialID: r.CredentialID,
				IdentityID:   r.IdentityID,
				IdentityName: r.IdentityName,
				AuthStatus:   r.AuthStatus,
				KeyVersion:   r.KeyVersion,
				Destination:  r.Destination,
				IntentID:     r.IntentID,
				Checks:       authCheckEntries(r.Checks),
				ResInfo:      ResInfoEntry{Name: r.ResName, KeyHash: r.ResKeyHash},
				TokenFacts:   tokenFacts(r),
			}
			if r.ObservedAt != nil {
				t := time.UnixMicro(int64(*r.ObservedAt * 1e6)).UTC()
				row.ObservedAt = &t
			}
			rows = append(rows, row)
		}
		sort.SliceStable(rows, func(a, b int) bool {
			ta, tb := rows[a].ObservedAt, rows[b].ObservedAt
			if ta != nil && tb != nil && !ta.Equal(*tb) {
				return ta.Before(*tb)
			}
			if rows[a].Source != rows[b].Source {
				return rows[a].Source < rows[b].Source
			}
			return rows[a].Destination < rows[b].Destination
		})

		i := byID[ref.InteractionID]
		out = append(out, interactionAuthEvidence{
			Position:      ref.Position,
			Branch:        ref.Branch,
			InteractionID: i.InteractionID,
			Signature:     i.Signature,
			From:          i.From,
			FromName:      i.FromName,
			To:            i.To,
			ToName:        i.ToName,
			Type:          i.Type,
			Time:          i.Time,
			Evidence:      rows,
		})
	}
	return out
}

// IntentAuthEvidence returns the auth_evidence rows recorded for one intent,
// grouped under the interaction whose signature they match, in hop order.
// Interactions without any evidence are left out.
//
//	GET /dashboard/v1/intent-auth-evidence?intentID=<intentID>
func (h *Handler) IntentAuthEvidence(c *gin.Context) {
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
	byRequest, err := h.db.GetAuthEvidenceByIntent(intentID)
	if err != nil {
		log.Printf("[auth-evidence] serve: intent=%s fetch FAILED: %v", intentID, err)
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch auth evidence: %v", err)})
		return
	}
	logEvidenceForIntent("serve", intentID, interactions, byRequest)

	hops := buildIntentAuthEvidence(interactions, byRequest)
	log.Printf("[auth-evidence] serve: intent=%s responding with %d of %d interaction(s)", intentID, len(hops), len(interactions))
	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{
		"intentID":          intentID,
		"totalInteractions": len(interactions),
		"count":             len(hops),
		"interactions":      hops,
	}})
}

// logEvidenceForIntent logs, per interaction, which evidence rows matched its
// signature and the credential fields each row carries, so a null in a
// response can be traced to the row (or the missing row) behind it.
func logEvidenceForIntent(tag, intentID string, interactions []*db.InteractionRecord, byRequest map[string][]*db.AuthEvidenceRecord) {
	rows := 0
	for _, recs := range byRequest {
		rows += len(recs)
	}
	log.Printf("[auth-evidence] %s: intent=%s interactions=%d matched_requests=%d evidence_rows=%d",
		tag, intentID, len(interactions), len(byRequest), rows)

	for _, i := range interactions {
		recs := byRequest[i.Signature]
		if i.Signature == "" {
			log.Printf("[auth-evidence] %s: intent=%s interaction=%s has NO signature, nothing can match", tag, intentID, i.InteractionID)
			continue
		}
		if len(recs) == 0 {
			log.Printf("[auth-evidence] %s: intent=%s interaction=%s signature=%s no evidence rows", tag, intentID, i.InteractionID, i.Signature)
			continue
		}
		for _, r := range recs {
			log.Printf("[auth-evidence] %s: intent=%s interaction=%s source=%q auth_method=%q credential_id=%q identity_id=%s identity_name=%s auth_status=%q key_version=%q destination=%q observed_at=%s",
				tag, intentID, i.InteractionID, r.Source, r.AuthMethod, r.CredentialID, logStrPtr(r.IdentityID), logStrPtr(r.IdentityName),
				r.AuthStatus, r.KeyVersion, r.Destination, logFloatPtr(r.ObservedAt))
		}
	}
}

// logStrPtr and logFloatPtr print a nil pointer as NULL, so a stored NULL is
// told apart from an empty value in the logs.
func logStrPtr(p *string) string {
	if p == nil {
		return "NULL"
	}
	return fmt.Sprintf("%q", *p)
}

func logFloatPtr(p *float64) string {
	if p == nil {
		return "NULL"
	}
	return fmt.Sprintf("%f", *p)
}
