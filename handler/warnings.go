package handler

import (
	"fmt"
	"log"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"agentdna-ratelimit-auth/db"

	"github.com/gin-gonic/gin"
)

// Warning codes (51xx) are computed by the middleware from auth evidence,
// destination trust status and credential status. They are never read from
// a transaction envelope; see isTxnThreatCode.
const (
	warnUntrustedDestination = 5101 // destination is Unreviewed or Flagged
	warnTokenRejected        = 5102 // token_activity: not implemented yet
	warnIdentitySwitched     = 5103 // token_activity: not implemented yet
	warnWeakAuth             = 5104 // a call to a destination with Basic auth or no auth
	warnSharedKey            = 5105 // credential sent to more than one resource: DISABLED for now, see ComputeWarnings
	warnPersonalToken        = 5106 // not implemented yet
	warnBadCredential        = 5107 // credential is flagged or compromised
	warnKeyNeverRotated      = 5108 // credential older than DURATION_CREDENTIAL

	warningCodeMin = 5100
	warningCodeMax = 5199
)

// weakAuthMethods are the auth_method values that give 5104 on a call to a
// destination, compared lower-cased and trimmed. Basic auth sends a reusable
// password with every request, and "none" means no auth at all. An empty
// auth_method was not reported, which is not the same as "none", so it does
// not warn.
var weakAuthMethods = []string{"basic", "none"}

func isWeakAuth(method string) bool {
	return slices.Contains(weakAuthMethods, strings.ToLower(strings.TrimSpace(method)))
}

// isTxnThreatCode reports whether an envelope's code marks a threat. 0 and
// 1000 are success, as are the CBAC allow codes; 51xx are warnings the middleware computes itself, so an
// envelope carrying one is ignored rather than recorded twice.
func isTxnThreatCode(code int) bool {
	if code == 0 || code == 1000 || cbacAllowCodes[code] {
		return false
	}
	return code < warningCodeMin || code > warningCodeMax
}

// ComputeWarnings returns the sorted warning codes for one interaction, given
// its facts (one per auth evidence row). Each rule is checked on its own: an
// interaction can carry several codes. maxAge 0 turns 5108 off.
func ComputeWarnings(facts []db.WarningFact, maxAge time.Duration) []int64 {
	set := map[int64]bool{}
	for _, f := range facts {
		if f.Destination != "" && (f.TrustStatus == "Unreviewed" || f.TrustStatus == "Flagged") {
			set[warnUntrustedDestination] = true
		}
		// Destination is only set on server_out rows, so the plumbing
		// (client_out to 127.0.0.1, server_in at the tool) never counts here.
		if f.Destination != "" && isWeakAuth(f.AuthMethod) {
			set[warnWeakAuth] = true
		}
		// 5102 / 5103: from token_activity in auth evidence, later.
		// 5106: no logic yet.
		if f.CredentialID == "" {
			continue
		}
		// 5105 is disabled for now: not tracked, so never set and never
		// counted in an intent's warnings. db.New also strips any 5105
		// stored before. To turn it back on, restore this rule and drop that
		// cleanup in db.New.
		//
		// if f.CredentialResourceCount > 1 {
		// 	set[warnSharedKey] = true
		// }
		if f.CredentialStatus == "flagged" || f.CredentialStatus == "compromised" {
			set[warnBadCredential] = true
		}
		if maxAge > 0 && f.CredentialFirstUse.Valid && f.Time.Sub(f.CredentialFirstUse.Time) > maxAge {
			set[warnKeyNeverRotated] = true
		}
	}
	codes := make([]int64, 0, len(set))
	for c := range set {
		codes = append(codes, c)
	}
	sort.Slice(codes, func(i, j int) bool { return codes[i] < codes[j] })
	return codes
}

// recomputeWarnings rebuilds warning_codes for the interactions in scope (see
// db.RecomputeWarnings). Call it only after the triggering write has
// committed. A failure is logged, not returned: the triggering write already
// succeeded, and the next recompute touching these interactions fixes it.
func (h *Handler) recomputeWarnings(signatures []string, resourceID, credentialID string) {
	maxAge := h.credentialMaxAge
	n, err := h.db.RecomputeWarnings(signatures, resourceID, credentialID, func(facts []db.WarningFact) []int64 {
		return ComputeWarnings(facts, maxAge)
	})
	if err != nil {
		log.Printf("[warnings] recompute signatures=%d resource=%q credential=%q FAILED: %v", len(signatures), resourceID, credentialID, err)
		return
	}
	if n > 0 {
		log.Printf("[warnings] recompute signatures=%d resource=%q credential=%q: %d interaction(s) changed", len(signatures), resourceID, credentialID, n)
	}
}

// backfillWeakAuthWarnings gives 5104 to interactions stored before the rule
// existed: those whose request called a destination with a weak auth method
// but which don't carry the code yet. Run at startup, in its own goroutine.
// RecomputeWarnings works through them in chunks, each its own short
// transaction, so live recomputes interleave with it instead of waiting for
// all of it. Once they are recomputed it finds nothing, so later startups do
// no work.
func (h *Handler) backfillWeakAuthWarnings() {
	sigs, err := h.db.SignaturesMissingAuthWarning(weakAuthMethods, warnWeakAuth)
	if err != nil {
		log.Printf("[warnings] 5104 backfill lookup FAILED: %v", err)
		return
	}
	if len(sigs) == 0 {
		return
	}
	log.Printf("[warnings] 5104 backfill: recomputing %d request(s) with Basic or no auth", len(sigs))
	h.recomputeWarnings(sigs, "", "")
}

// ParseCredentialMaxAge reads DURATION_CREDENTIAL: a number of days ("90d")
// or a Go duration ("2160h"). Unset means 0, which turns 5108 off.
func ParseCredentialMaxAge(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	if days, ok := strings.CutSuffix(raw, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("DURATION_CREDENTIAL %q: want days like 90d or a duration like 2160h", raw)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("DURATION_CREDENTIAL %q: want days like 90d or a duration like 2160h", raw)
	}
	return d, nil
}

// ParseCredentialRejectionLimit reads CREDENTIAL_REJECTION_LIMIT: a key with
// more rejected requests than this is flagged automatically (and so gets
// 5107). Unset or 0 turns auto-flagging off.
func ParseCredentialRejectionLimit(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("CREDENTIAL_REJECTION_LIMIT %q: want a whole number like 5 (0 or empty turns it off)", raw)
	}
	return n, nil
}

func credentialRejectionLimitFromEnv() int {
	n, err := ParseCredentialRejectionLimit(os.Getenv("CREDENTIAL_REJECTION_LIMIT"))
	if err != nil {
		log.Fatalf("[warnings] %v", err)
	}
	if n == 0 {
		log.Printf("[warnings] CREDENTIAL_REJECTION_LIMIT unset, keys are not flagged automatically")
	}
	return n
}

// flagCredentialsOnRejections flags each key that has gone over the rejection
// limit, then recomputes its warnings so 5107 lands on every interaction that
// used it. A failure is logged, not returned: the evidence is already stored.
func (h *Handler) flagCredentialsOnRejections(credentialIDs []string) {
	if h.credentialRejectionLimit <= 0 {
		return
	}
	seen := map[string]bool{}
	for _, id := range credentialIDs {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		flagged, n, err := h.db.FlagCredentialOnRejections(id, h.credentialRejectionLimit)
		switch {
		case err != nil:
			log.Printf("[credentials] auto-flag credential_id=%q FAILED: %v", id, err)
		case flagged:
			log.Printf("[credentials] auto-flagged credential_id=%q rejections=%d limit=%d", id, n, h.credentialRejectionLimit)
			h.recomputeWarnings(nil, "", id)
		}
	}
}

func credentialMaxAgeFromEnv() time.Duration {
	d, err := ParseCredentialMaxAge(os.Getenv("DURATION_CREDENTIAL"))
	if err != nil {
		log.Fatalf("[warnings] %v", err)
	}
	if d == 0 {
		log.Printf("[warnings] DURATION_CREDENTIAL unset, warning 5108 is off")
	}
	return d
}

// warningInfo is code's title and severity from error_code.json.
func (h *Handler) warningInfo(code int64) db.ThreatCodeRecord {
	if rec, ok := h.threatCodes[int(code)]; ok {
		return rec
	}
	return h.unknownThreat
}

// warningsJSON renders an interaction's warning codes with their titles and
// severities from error_code.json.
func (h *Handler) warningsJSON(codes []int64) []gin.H {
	out := make([]gin.H, 0, len(codes))
	for _, c := range codes {
		rec := h.warningInfo(c)
		out = append(out, gin.H{"code": c, "title": rec.Title, "severity": rec.Severity})
	}
	return out
}

// warningCountsJSON renders warning counts as [{code, title, severity,
// count}], count being how many interactions carry the code.
func (h *Handler) warningCountsJSON(counts []db.WarningCount) []gin.H {
	out := make([]gin.H, 0, len(counts))
	for _, w := range counts {
		rec := h.warningInfo(w.Code)
		out = append(out, gin.H{"code": w.Code, "title": rec.Title, "severity": rec.Severity, "count": w.Count})
	}
	return out
}

// intentWarnings returns each intent's warnings in warningCountsJSON's shape,
// with an empty list for intents that have none. A lookup failure is logged
// and gives empty lists, so a list page still renders.
func (h *Handler) intentWarnings(intentIDs []string) map[string][]gin.H {
	out := make(map[string][]gin.H, len(intentIDs))
	counts, err := h.db.GetWarningCountsByIntent(intentIDs)
	if err != nil {
		log.Printf("[warnings] counts for %d intent(s) FAILED: %v", len(intentIDs), err)
	}
	for _, id := range intentIDs {
		out[id] = h.warningCountsJSON(counts[id])
	}
	return out
}


