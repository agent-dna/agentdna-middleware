package db

import (
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"
)

// TimeWindow is a span of time: Start is included, End is not. A zero Start or
// End leaves that side open.
type TimeWindow struct {
	Start, End time.Time
}

// sql is the condition keeping column within w, starting with AND ("" when
// both sides are open). It appends its values to args.
func (w TimeWindow) sql(column string, args *[]any) string {
	cond := ""
	if !w.Start.IsZero() {
		*args = append(*args, w.Start)
		cond += fmt.Sprintf(" AND %s >= $%d", column, len(*args))
	}
	if !w.End.IsZero() {
		*args = append(*args, w.End)
		cond += fmt.Sprintf(" AND %s < $%d", column, len(*args))
	}
	return cond
}

// ObsHop is one interaction row resolved to its threat code/title, for the
// observability page's hop classification and gate logic. Same threat join
// GetThreatsByOrg uses (threats.id = new_interactions.threat_id) — note
// threats.interaction_id holds the block id, not the interaction id, so it
// must never be joined on directly.
type ObsHop struct {
	IntentID string
	From     string
	To       string
	Time     time.Time
	Threat   bool
	Code     int
	Title    string
}

// GetObservabilityHops returns every interaction for the org within window. One that reached a tool goes to that tool's key_hash: tools
// don't sign, so the stored receiver is whoever signed next. Unless allIntents (the admin view), results are restricted to
// the intents any of scopeDIDs may see (user_intent_ids, which expands each
// DID to its user's other DIDs) — with no real DID among them, nothing, never
// the whole org.
func (d *DB) GetObservabilityHops(orgID string, window TimeWindow, allIntents bool, scopeDIDs []string) ([]*ObsHop, error) {
	query := `
		SELECT ni.intent_id, ni.initiator_did, COALESCE(tool.key_hash, ni.interacted_to_did), ni.time, ni.threat,
		       COALESCE(t.threat_code, 0), COALESCE(tc.title, '')
		FROM new_interactions ni
		LEFT JOIN threats t ON t.id = ni.threat_id
		LEFT JOIN threat_codes tc ON tc.code = t.threat_code
		LEFT JOIN LATERAL unnest(ni.tool_keys) AS tool(key_hash) ON TRUE
		WHERE ni.time >= $1`
	// Start is always compared, zero included, so rows without a time are
	// never returned.
	args := []any{window.Start}
	query += TimeWindow{End: window.End}.sql("ni.time", &args)
	if !allIntents {
		args = append(args, pq.Array(scopeDIDs))
		query += fmt.Sprintf(` AND ni.intent_id IN (
			SELECT s.intent_id FROM unnest($%d::text[]) AS u(did), LATERAL user_intent_ids(u.did) AS s(intent_id))`, len(args))
	}
	query += ` ORDER BY ni.time ASC`

	rows, err := d.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*ObsHop
	for rows.Next() {
		h := &ObsHop{}
		var threatInt int
		if err := rows.Scan(&h.IntentID, &h.From, &h.To, &h.Time, &threatInt, &h.Code, &h.Title); err != nil {
			return nil, err
		}
		h.Threat = threatInt == 1
		result = append(result, h)
	}
	return result, nil
}

// ObsUser/ObsAgent/ObsApp are the lightweight org-scoped registries the
// observability page uses to classify a hop by lookup, never by DID prefix.

type ObsUser struct {
	Name  string
	Email string
}

// GetOrgUserRegistry returns the people who can start an intent, by DID: org
// users under every DID they hold, and the org's admins (new_admins), who call
// agents too. A DID held by both is the user's.
func (d *DB) GetOrgUserRegistry(orgID string) (map[string]*ObsUser, error) {
	rows, err := d.conn.Query(
		`SELECT unnest(ud.dids), COALESCE(u.name,''), u.email
		 FROM user_dids ud JOIN new_org_users u ON u.email = ud.email
		 UNION ALL
		 SELECT a.did, COALESCE(a.name,''), COALESCE(a.email,'')
		 FROM new_admins a
		 WHERE a.organization_id = $1
		   AND NOT EXISTS (SELECT 1 FROM user_dids ud WHERE ud.dids @> ARRAY[a.did])`,
		orgID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*ObsUser{}
	for rows.Next() {
		var did, name, email string
		if err := rows.Scan(&did, &name, &email); err != nil {
			return nil, err
		}
		if !IsPlaceholderDID(did) {
			out[did] = &ObsUser{Name: name, Email: email}
		}
	}
	return out, rows.Err()
}

type ObsAgent struct {
	Name        string
	Revoked     bool
	DeployerDID string
}

func (d *DB) GetOrgAgentRegistry(orgID string) (map[string]*ObsAgent, error) {
	rows, err := d.conn.Query(
		`SELECT did, COALESCE(name,''), revoked, COALESCE(deployer_did,'') FROM new_agents`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*ObsAgent{}
	for rows.Next() {
		var did, name, deployer string
		var revoked bool
		if err := rows.Scan(&did, &name, &revoked, &deployer); err != nil {
			return nil, err
		}
		out[did] = &ObsAgent{Name: name, Revoked: revoked, DeployerDID: deployer}
	}
	return out, nil
}

type ObsApp struct {
	Name string
}

func (d *DB) GetOrgAppRegistry(orgID string) (map[string]*ObsApp, error) {
	rows, err := d.conn.Query(
		`SELECT key_hash, name FROM new_tools`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*ObsApp{}
	for rows.Next() {
		var did, name string
		if err := rows.Scan(&did, &name); err != nil {
			return nil, err
		}
		out[did] = &ObsApp{Name: name}
	}
	return out, nil
}

// GetIntentInitiators maps intent_id -> initiator_did for the given intent
// IDs, scoped to the org. Used to attribute an agent->app hop back to the
// user whose intent it belongs to (the hop's own From/To are agent/app DIDs,
// not the user).
func (d *DB) GetIntentInitiators(orgID string, intentIDs []string) (map[string]string, error) {
	out := map[string]string{}
	if len(intentIDs) == 0 {
		return out, nil
	}
	rows, err := d.conn.Query(
		`SELECT intent_id, initiator_did FROM new_intents WHERE intent_id = ANY($1)`,
		pq.Array(intentIDs),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, initiator string
		if err := rows.Scan(&id, &initiator); err != nil {
			return nil, err
		}
		out[id] = initiator
	}
	return out, nil
}

// ObsIntentInfo carries the display fields the observability page needs for
// an intent: the derived title (same value IntentRecord.Title/titleFull use —
// the first interaction's message), review status and start time.
type ObsIntentInfo struct {
	Title        string
	ReviewStatus string
	StartedAt    time.Time
}

func (d *DB) GetObsIntentInfo(orgID string, intentIDs []string) (map[string]*ObsIntentInfo, error) {
	out := map[string]*ObsIntentInfo{}
	if len(intentIDs) == 0 {
		return out, nil
	}
	rows, err := d.conn.Query(
		`SELECT ni.intent_id,
		        COALESCE((SELECT message FROM new_interactions WHERE intent_id = ni.intent_id ORDER BY time ASC LIMIT 1), ''),
		        COALESCE(ni.review_status, 'Unreviewed'),
		        ni.started_at
		 FROM new_intents ni
		 WHERE ni.intent_id = ANY($1)`,
		pq.Array(intentIDs),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		info := &ObsIntentInfo{}
		var intentID string
		if err := rows.Scan(&intentID, &info.Title, &info.ReviewStatus, &info.StartedAt); err != nil {
			return nil, err
		}
		out[intentID] = info
	}
	return out, nil
}

// ObsEmailUser is what an email resolves to among an org's users: the DIDs
// /user-info lists as dids, for every user the email matched.
type ObsEmailUser struct {
	Email string   // as stored: the exact match if there is one, else the oldest user's
	DIDs  []string // each DID once; users oldest first, each user's DIDs oldest first
	Seeds []string // one DID per user; user_did_set expands it to the rest of theirs
}

// GetOrgUserDIDsByEmail resolves email to the users in orgID holding it and
// their DIDs, or nil when none of them holds a DID. With ignoreCase it is
// trimmed and matched without regard to case, so it can match more than one
// user: emails are stored as registered, and registration doesn't fold case.
// Otherwise it must equal the stored email exactly. When no org user matches,
// the org's admins are searched the same way.
func (d *DB) GetOrgUserDIDsByEmail(orgID, email string, ignoreCase bool) (*ObsEmailUser, error) {
	match := `u.email = $2`
	if ignoreCase {
		email = strings.TrimSpace(email)
		match = `lower(btrim(u.email)) = lower($2)`
	}
	rows, err := d.conn.Query(`
		SELECT u.email, ud.dids
		FROM new_org_users u
		JOIN user_dids ud ON ud.email = u.email
		WHERE u.organization_id = $1 AND `+match+` AND cardinality(ud.dids) > 0
		ORDER BY u.created_at, u.email`,
		orgID, email,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out *ObsEmailUser
	seen := map[string]bool{}
	for rows.Next() {
		var stored string
		var dids []string
		if err := rows.Scan(&stored, pq.Array(&dids)); err != nil {
			return nil, err
		}
		if out == nil {
			out = &ObsEmailUser{Email: stored}
		} else if stored == email {
			out.Email = stored
		}
		out.Seeds = append(out.Seeds, dids[0])
		for _, did := range dids {
			if !seen[did] {
				seen[did] = true
				out.DIDs = append(out.DIDs, did)
			}
		}
	}
	if err := rows.Err(); err != nil || out != nil {
		return out, err
	}
	return d.orgAdminDIDsByEmail(orgID, email, ignoreCase)
}

// orgAdminDIDsByEmail is GetOrgUserDIDsByEmail for the org's admins. An
// admin's DIDs are the org's rows sharing their admin-server username.
func (d *DB) orgAdminDIDsByEmail(orgID, email string, ignoreCase bool) (*ObsEmailUser, error) {
	if email == "" { // stored for an admin with no known email
		return nil, nil
	}
	match := `a.email = $2`
	if ignoreCase {
		match = `lower(btrim(a.email)) = lower($2)`
	}
	rows, err := d.conn.Query(`
		WITH named AS (
			SELECT a.did, a.name, a.email FROM new_admins a
			WHERE a.organization_id = $1 AND `+match+`
		)
		SELECT (SELECT MIN(email) FROM named), a.did
		FROM new_admins a
		WHERE a.organization_id = $1
		  AND (a.did IN (SELECT did FROM named)
		       OR a.name IN (SELECT name FROM named WHERE name <> ''))
		ORDER BY a.created_at, a.did`,
		orgID, email,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out *ObsEmailUser
	for rows.Next() {
		var stored, did string
		if err := rows.Scan(&stored, &did); err != nil {
			return nil, err
		}
		if IsPlaceholderDID(did) {
			continue
		}
		if out == nil {
			out = &ObsEmailUser{Email: stored}
		}
		out.DIDs = append(out.DIDs, did)
		out.Seeds = append(out.Seeds, did)
	}
	return out, rows.Err()
}

// OrgUserExists checks whether the given DID belongs to a user or an admin in the org —
// used by observability-user-flow to 404 on an unknown userDID.
func (d *DB) OrgUserExists(orgID, did string) (bool, error) {
	var exists bool
	err := d.conn.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM user_dids WHERE dids @> ARRAY[$1::text])
		     OR EXISTS(SELECT 1 FROM new_admins WHERE did = $1 AND organization_id = $2)`,
		did, orgID,
	).Scan(&exists)
	return exists, err
}
