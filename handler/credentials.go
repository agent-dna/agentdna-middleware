package handler

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"strings"

	"agentdna-ratelimit-auth/db"

	"github.com/gin-gonic/gin"
)

// timeOrNil renders a nullable timestamp as JSON null when unset.
func timeOrNil(t sql.NullTime) any {
	if t.Valid {
		return t.Time
	}
	return nil
}

func credentialSummaryJSON(c *db.CredentialSummary) gin.H {
	sources := c.Sources
	if sources == nil {
		sources = []string{}
	}
	return gin.H{
		"credentialID": c.CredentialID,
		"authMethod":   c.AuthMethod,
		"identityID":   c.IdentityID,
		"identityName": c.IdentityName,
		"sources":      sources,
		"requestCount": c.RequestCount,
		"intentCount":  c.IntentCount,
		"userCount":    c.UserCount,
		"agentCount":   c.AgentCount,
		"toolCount":    c.ToolCount,
		"firstUsedAt":  timeOrNil(c.FirstUsedAt),
		"lastUsedAt":   timeOrNil(c.LastUsedAt),
		"status":       credentialStatusJSON(&c.CredentialStatus),
	}
}

// presentedCredentialsJSON renders a page of the credentials a user or agent
// presented, in the section shape the account and agent pages use.
func presentedCredentialsJSON(list []*db.PresentedCredential, total, page, pageSize int) gin.H {
	items := make([]gin.H, 0, len(list))
	for _, cr := range list {
		sources := cr.Sources
		if sources == nil {
			sources = []string{}
		}
		items = append(items, gin.H{
			"credentialID": cr.CredentialID,
			"authMethod":   cr.AuthMethod,
			"sources":      sources,
			"requestCount": cr.RequestCount,
			"intentCount":  cr.IntentCount,
			"firstUsedAt":  timeOrNil(cr.FirstUsedAt),
			"lastUsedAt":   timeOrNil(cr.LastUsedAt),
			"status":       credentialStatusJSON(&cr.CredentialStatus),
		})
	}
	data := pageInfo(total, page, pageSize)
	data["list"] = items
	return data
}

func credentialStatusJSON(cs *db.CredentialStatus) gin.H {
	return gin.H{
		"value":     cs.Status,
		"reason":    cs.StatusReason,
		"updatedBy": cs.StatusUpdatedBy,
		"updatedAt": timeOrNil(cs.StatusUpdatedAt),
	}
}

// CredentialsList handles GET /dashboard/v1/credentials-list?page=&pageSize=
// &status=: the credentials seen in auth evidence, most recently used first.
// An admin gets every one; a user only those used in intents they may see
// (the intent-info rule), with counts over those uses only. status (active,
// flagged, compromised) is optional and narrows the list.
func (h *Handler) CredentialsList(c *gin.Context) {
	status := c.Query("status")
	if status != "" && !db.ValidCredentialStatuses[status] {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "status must be one of active, flagged, compromised"})
		return
	}
	page, pageSize := listPage(c, "page", "pageSize")
	scope := callerScope(c)

	total, err := h.db.CountCredentials(status, scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to count credentials: %v", err)})
		return
	}
	credentials, err := h.db.ListCredentials(status, scope, pageSize, (page-1)*pageSize)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch credentials: %v", err)})
		return
	}

	list := make([]gin.H, 0, len(credentials))
	for _, cr := range credentials {
		list = append(list, credentialSummaryJSON(cr))
	}
	data := pageInfo(total, page, pageSize)
	data["credentialsList"] = list
	c.JSON(http.StatusOK, Response{Status: true, Data: data})
}

// CredentialInfo handles GET /dashboard/v1/credential-info?credentialID=
// &intentsPage=&intentsPageSize=: one credential, a page of the intents it was
// used in, every user, agent and tool that presented it (users also include
// each intent's initiator), the resources (apps) it was used against, and the
// raw destinations it was sent to.
//
// An admin sees every credential. A user sees one only when it was used in an
// intent they may see (the same rule as /credentials-list), and every section
// then covers only those intents; any other credential is 403.
func (h *Handler) CredentialInfo(c *gin.Context) {
	credentialID := c.Query("credentialID")
	if credentialID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "credentialID is required"})
		return
	}
	scope := callerScope(c)

	credential, err := h.db.GetCredential(credentialID, scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch credential: %v", err)})
		return
	}
	if credential == nil {
		h.credentialNotVisible(c, credentialID, scope)
		return
	}

	intentsPage, intentsPageSize := listPage(c, "intentsPage", "intentsPageSize")
	intents, err := h.db.GetCredentialIntents(credentialID, scope, intentsPageSize, (intentsPage-1)*intentsPageSize)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch credential intents: %v", err)})
		return
	}
	actors, err := h.db.GetCredentialActors(credentialID, scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch credential users: %v", err)})
		return
	}
	resources, err := h.db.GetCredentialResources(credentialID, scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch credential resources: %v", err)})
		return
	}
	destinations, err := h.db.GetCredentialDestinations(credentialID, scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to fetch credential destinations: %v", err)})
		return
	}

	resourceList := make([]gin.H, 0, len(resources))
	for _, r := range resources {
		urls := r.URLs
		if urls == nil {
			urls = []string{}
		}
		resourceList = append(resourceList, gin.H{
			"resourceID":  r.ResourceID,
			"name":        r.Name,
			"trustStatus": r.TrustStatus,
			"intentCount": r.IntentCount,
			"urls":        urls,
			"firstSeenAt": timeOrNil(r.FirstSeenAt),
			"lastSeenAt":  timeOrNil(r.LastSeenAt),
		})
	}
	destinationList := make([]gin.H, 0, len(destinations))
	for _, d := range destinations {
		urls := d.URLs
		if urls == nil {
			urls = []string{}
		}
		destinationList = append(destinationList, gin.H{
			"resourceID":   d.ResourceID,
			"name":         d.Name,
			"trustStatus":  d.TrustStatus,
			"urls":         urls,
			"requestCount": d.RequestCount,
			"intentCount":  d.IntentCount,
			"lastUsedAt":   timeOrNil(d.LastUsedAt),
		})
	}

	intentIDs := make([]string, 0, len(intents))
	for _, i := range intents {
		intentIDs = append(intentIDs, i.IntentID)
	}
	warnings := h.intentWarnings(intentIDs)
	intentList := make([]gin.H, 0, len(intents))
	for _, i := range intents {
		intentList = append(intentList, gin.H{
			"intentID":       i.IntentID,
			"initiatorDID":   i.InitiatorDID,
			"initiatorName":  i.InitiatorName,
			"status":         i.Status,
			"reviewStatus":   i.ReviewStatus,
			"threatDetected": i.ThreatDetected,
			"warnings":       warnings[i.IntentID],
			"startedAt":      timeOrNil(i.StartedAt),
			"requestCount":   i.RequestCount,
			"lastUsedAt":     timeOrNil(i.LastUsedAt),
		})
	}
	byType := map[string][]gin.H{"user": {}, "agent": {}, "tool": {}, "unknown": {}}
	for _, a := range actors {
		byType[a.Type] = append(byType[a.Type], gin.H{
			"did":          a.DID,
			"name":         a.Name,
			"requestCount": a.RequestCount,
			"intentCount":  a.IntentCount,
			"lastUsedAt":   timeOrNil(a.LastUsedAt),
		})
	}

	intentsData := pageInfo(credential.IntentCount, intentsPage, intentsPageSize)
	intentsData["list"] = intentList
	data := credentialSummaryJSON(credential)
	data["intents"] = intentsData
	data["users"] = byType["user"]
	data["agents"] = byType["agent"]
	data["tools"] = byType["tool"]
	data["unknown"] = byType["unknown"]
	data["resources"] = resourceList
	data["destinations"] = destinationList
	c.JSON(http.StatusOK, Response{Status: true, Data: data})
}

// credentialNotVisible answers for a credential GetCredential found nothing
// for: 404 when it was never observed (or the caller is an admin, who sees
// every observed one), 403 when it exists but the user may not see it.
func (h *Handler) credentialNotVisible(c *gin.Context, credentialID string, scope db.Scope) {
	if !scope.AllOrg {
		observed, err := h.db.CredentialObserved(credentialID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to look up credential: %v", err)})
			return
		}
		if observed {
			log.Printf("[authz] credential-info credential_id=%q user=%q blocked: not in any intent they may see", credentialID, scope.UserDID)
			c.JSON(http.StatusForbidden, Response{Status: false, Message: "not authorized"})
			return
		}
	}
	c.JSON(http.StatusNotFound, Response{Status: false, Message: "credential not found"})
}

const maxCredentialStatusReason = 1000

// UpdateCredentialStatus handles POST /dashboard/v1/update-credential-status
// {credentialID, status, reason}: sets a credential's status. Admins only.
func (h *Handler) UpdateCredentialStatus(c *gin.Context) {
	if !c.GetBool(CtxIsAdmin) {
		c.JSON(http.StatusForbidden, Response{Status: false, Message: "admin access required"})
		return
	}

	var req struct {
		CredentialID string `json:"credentialID"`
		Status       string `json:"status"`
		Reason       string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "invalid request body"})
		return
	}
	req.CredentialID = strings.TrimSpace(req.CredentialID)
	req.Reason = strings.TrimSpace(req.Reason)
	if req.CredentialID == "" {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "credentialID is required"})
		return
	}
	if !db.ValidCredentialStatuses[req.Status] {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: "status must be one of active, flagged, compromised"})
		return
	}
	if len(req.Reason) > maxCredentialStatusReason {
		c.JSON(http.StatusBadRequest, Response{Status: false, Message: fmt.Sprintf("reason must be at most %d characters", maxCredentialStatusReason)})
		return
	}

	observed, err := h.db.CredentialObserved(req.CredentialID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to look up credential: %v", err)})
		return
	}
	if !observed {
		c.JSON(http.StatusNotFound, Response{Status: false, Message: "credential not found"})
		return
	}

	updatedBy := c.GetString(CtxEmail)
	if updatedBy == "" {
		updatedBy = c.GetString(CtxDID)
	}
	cs, err := h.db.SetCredentialStatus(req.CredentialID, req.Status, req.Reason, updatedBy)
	if err != nil {
		c.JSON(http.StatusInternalServerError, Response{Status: false, Message: fmt.Sprintf("failed to update credential status: %v", err)})
		return
	}
	log.Printf("[credentials] status credential_id=%q status=%s by=%q reason=%q", req.CredentialID, cs.Status, updatedBy, cs.StatusReason)
	h.recomputeWarnings(nil, "", req.CredentialID)

	c.JSON(http.StatusOK, Response{Status: true, Data: gin.H{
		"credentialID": req.CredentialID,
		"status":       credentialStatusJSON(cs),
	}})
}
