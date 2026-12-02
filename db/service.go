package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
)

func (d *DB) StoreAdmin(did, orgID, apiKey, email string) error {
	_, err := d.conn.Exec(
		`INSERT INTO new_admins (did, organization_id, api_key, email)
		 VALUES ($1, $2, $3, $4) ON CONFLICT (did) DO NOTHING`,
		did, orgID, apiKey, email,
	)
	return err
}

func (d *DB) GetAdminByEmail(email string) (*AdminRecord, error) {
	var a AdminRecord
	var orgID, apiKey sql.NullString
	err := d.conn.QueryRow(
		`SELECT did, organization_id, api_key, COALESCE(email,''), COALESCE(name,'') FROM new_admins WHERE email = $1`, email,
	).Scan(&a.DID, &orgID, &apiKey, &a.Email, &a.Name)
	if err != nil {
		return nil, err
	}
	a.OrganizationID = orgID.String
	a.APIKey = apiKey.String
	return &a, nil
}

func (d *DB) GetAdminEmailByOrgID(orgID string) (name, email string, err error) {
	err = d.conn.QueryRow(
		`SELECT COALESCE(did,''), COALESCE(email,'') FROM new_admins WHERE organization_id = $1 LIMIT 1`,
		orgID,
	).Scan(&name, &email)
	return
}

func (d *DB) GetAllAdminEmailsByOrgID(orgID string) ([]string, error) {
	rows, err := d.conn.Query(
		`SELECT TRIM(email) FROM new_admins WHERE organization_id = $1 AND email IS NOT NULL AND TRIM(email) <> ''`,
		orgID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var emails []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err == nil && strings.TrimSpace(e) != "" {
			emails = append(emails, strings.TrimSpace(e))
		}
	}
	return emails, nil
}

func (d *DB) GetOrgUserEmailByDID(did string) (name, email string, err error) {
	err = d.conn.QueryRow(
		`SELECT COALESCE(name,''), COALESCE(email,'') FROM new_org_users WHERE email = (SELECT email FROM user_dids WHERE dids @> ARRAY[$1::text])`,
		did,
	).Scan(&name, &email)
	return
}

func (d *DB) GetAdminByDID(did string) (*AdminRecord, error) {
	var a AdminRecord
	var orgID, apiKey sql.NullString
	err := d.conn.QueryRow(
		`SELECT did, organization_id, api_key, COALESCE(email,''), COALESCE(name,'') FROM new_admins WHERE did = $1`, did,
	).Scan(&a.DID, &orgID, &apiKey, &a.Email, &a.Name)
	if err != nil {
		return nil, err
	}
	a.OrganizationID = orgID.String
	a.APIKey = apiKey.String
	return &a, nil
}

func (d *DB) GetAdminByOrgID(orgID string) (*AdminRecord, error) {
	var a AdminRecord
	var apiKey sql.NullString
	err := d.conn.QueryRow(
		`SELECT did, organization_id, api_key, COALESCE(email,'') FROM new_admins WHERE organization_id = $1 LIMIT 1`, orgID,
	).Scan(&a.DID, &a.OrganizationID, &apiKey, &a.Email)
	if err != nil {
		return nil, err
	}
	a.APIKey = apiKey.String
	return &a, nil
}

func (d *DB) CreateRequest(id, requestType, policy, creatorDID, agentDID, agentName, requestInfo, orgID string) error {
	_, err := d.conn.Exec(`
		INSERT INTO new_requests (request_id, request_type, policy, creator_did, agent_did, agent_name, request_info, organization_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		id, requestType, policy, creatorDID, agentDID, agentName, requestInfo, orgID,
	)
	return err
}

// ActiveRequestExistsForAgent returns true if a pending or approved deploy_agent
// request already exists for the given agent_did, meaning a new one should not be created.
func (d *DB) ActiveRequestExistsForAgent(agentDID string) (bool, error) {
	var exists bool
	err := d.conn.QueryRow(`
		SELECT EXISTS (
			SELECT 1 FROM new_requests
			WHERE agent_did = $1
			  AND request_type = 'deploy_agent'
			  AND status IN ('pending', 'approved')
		)`, agentDID,
	).Scan(&exists)
	return exists, err
}

func (d *DB) GetRequestByID(id string) (*RequestRecord, error) {
	r := &RequestRecord{}
	var agentDID, agentName, requestInfo, orgID sql.NullString
	err := d.conn.QueryRow(`
		SELECT request_id, request_type, policy, creator_did, COALESCE(agent_did,''), COALESCE(agent_name,''),
		       COALESCE(request_info,''), COALESCE(organization_id,''), status, created_at
		FROM new_requests WHERE request_id = $1`, id,
	).Scan(&r.RequestID, &r.RequestType, &r.Policy, &r.CreatorDID,
		&agentDID, &agentName, &requestInfo, &orgID, &r.Status, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	r.AgentDID, r.AgentName, r.RequestInfo, r.OrgID = agentDID.String, agentName.String, requestInfo.String, orgID.String
	return r, nil
}

func (d *DB) GetAgentNameByRequestDID(agentDID string) (string, error) {
	var name string
	err := d.conn.QueryRow(
		`SELECT COALESCE(agent_name, '') FROM new_requests WHERE agent_did = $1 AND agent_name <> '' LIMIT 1`,
		agentDID,
	).Scan(&name)
	return name, err
}

func (d *DB) UpdateRequestStatus(id, status string) error {
	_, err := d.conn.Exec(`UPDATE new_requests SET status = $1 WHERE request_id = $2`, status, id)
	return err
}

func (d *DB) UpdateRequest(id, agentName, policy, requestInfo string) error {
	_, err := d.conn.Exec(`
		UPDATE new_requests SET agent_name = $1, policy = $2, request_info = $3
		WHERE request_id = $4 AND status = 'pending'`,
		agentName, policy, requestInfo, id,
	)
	return err
}

func (d *DB) GetRequestsByOrg(orgID, requestType string, limit, offset int) ([]*RequestRecord, error) {
	rows, err := d.conn.Query(`
		SELECT request_id, request_type, policy, creator_did,
		       COALESCE(agent_did,''), COALESCE(agent_name,''),
		       COALESCE(request_info,''), COALESCE(organization_id,''), status, created_at
		FROM new_requests
		WHERE organization_id = $1 AND request_type = $2
		ORDER BY created_at DESC
		LIMIT $3 OFFSET $4`,
		orgID, requestType, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRequestRows(rows)
}

func (d *DB) CountRequestsByOrg(orgID, requestType string) (int, error) {
	var total int
	err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_requests WHERE organization_id = $1 AND request_type = $2`,
		orgID, requestType,
	).Scan(&total)
	return total, err
}

// GetAllRequestsByOrg and CountAllRequestsByOrg return every request for the
// org regardless of request_type (deploy_agent, agent_access, ...) — used by
// endpoints that show the org's full request queue rather than one type at a
// time.
func (d *DB) GetAllRequestsByOrg(orgID string, limit, offset int) ([]*RequestRecord, error) {
	rows, err := d.conn.Query(`
		SELECT request_id, request_type, policy, creator_did,
		       COALESCE(agent_did,''), COALESCE(agent_name,''),
		       COALESCE(request_info,''), COALESCE(organization_id,''), status, created_at
		FROM new_requests
		WHERE organization_id = $1
		ORDER BY created_at DESC
		LIMIT $2 OFFSET $3`,
		orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRequestRows(rows)
}

func (d *DB) CountAllRequestsByOrg(orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_requests WHERE organization_id = $1`,
		orgID,
	).Scan(&total)
	return total, err
}

// GetAllRequestsByUser and CountAllRequestsByUser are the creator_did-scoped
// counterparts, used for a non-admin caller's own request queue.
func (d *DB) GetAllRequestsByUser(creatorDID string, limit, offset int) ([]*RequestRecord, error) {
	rows, err := d.conn.Query(`
		SELECT request_id, request_type, policy, creator_did,
		       COALESCE(agent_did,''), COALESCE(agent_name,''),
		       COALESCE(request_info,''), COALESCE(organization_id,''), status, created_at
		FROM new_requests
		WHERE creator_did IN (SELECT user_did_set($1))
		ORDER BY created_at DESC
		LIMIT $2 OFFSET $3`,
		creatorDID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRequestRows(rows)
}

func (d *DB) CountAllRequestsByUser(creatorDID string) (int, error) {
	var total int
	err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_requests WHERE creator_did IN (SELECT user_did_set($1))`,
		creatorDID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetRequestsByUser(creatorDID, requestType string, limit, offset int) ([]*RequestRecord, error) {
	rows, err := d.conn.Query(`
		SELECT request_id, request_type, policy, creator_did,
		       COALESCE(agent_did,''), COALESCE(agent_name,''),
		       COALESCE(request_info,''), COALESCE(organization_id,''), status, created_at
		FROM new_requests
		WHERE creator_did IN (SELECT user_did_set($1)) AND request_type = $2
		ORDER BY created_at DESC
		LIMIT $3 OFFSET $4`,
		creatorDID, requestType, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRequestRows(rows)
}

func (d *DB) CountRequestsByUser(creatorDID, requestType string) (int, error) {
	var total int
	err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_requests WHERE creator_did IN (SELECT user_did_set($1)) AND request_type = $2`,
		creatorDID, requestType,
	).Scan(&total)
	return total, err
}

func scanRequestRows(rows *sql.Rows) ([]*RequestRecord, error) {
	var result []*RequestRecord
	for rows.Next() {
		r := &RequestRecord{}
		if err := rows.Scan(&r.RequestID, &r.RequestType, &r.Policy, &r.CreatorDID,
			&r.AgentDID, &r.AgentName, &r.RequestInfo, &r.OrgID, &r.Status, &r.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}

func (d *DB) UpdateAgentInfo(did, agentName, policy string) error {
	_, err := d.conn.Exec(
		`UPDATE new_agents SET policy = $1, name = $2 WHERE did = $3`,
		policy, agentName, did,
	)
	return err
}

func (d *DB) AddAgentToUserAccessList(userDID, agentDID string) error {
	// Read current list, append if not present, write back as JSON
	var raw string
	err := d.conn.QueryRow(`SELECT COALESCE(agent_access_list, '[]') FROM new_org_users WHERE email = (SELECT email FROM user_dids WHERE dids @> ARRAY[$1::text])`, userDID).Scan(&raw)
	if err != nil {
		return err
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		list = []string{}
	}
	for _, v := range list {
		if v == agentDID {
			return nil // already present
		}
	}
	list = append(list, agentDID)
	updated, err := json.Marshal(list)
	if err != nil {
		return err
	}
	_, err = d.conn.Exec(`UPDATE new_org_users SET agent_access_list = $1 WHERE email = (SELECT email FROM user_dids WHERE dids @> ARRAY[$2::text])`, string(updated), userDID)
	return err
}

func (d *DB) CountAgentsByOrg(orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(`
		SELECT COUNT(*) FROM new_agents
		WHERE organization_id = $1
			AND did NOT IN (SELECT unnest(ud.dids) FROM user_dids ud JOIN new_org_users u ON u.email = ud.email WHERE u.organization_id = $1)`,
		orgID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetAgentsByOrg(orgID string, limit, offset int) ([]*AgentDetailRecord, error) {
	rows, err := d.conn.Query(`
		SELECT
			a.did,
			COALESCE(NULLIF(a.name, ''), ''),
			COALESCE(a.created_at, NOW()),
			COALESCE(a.deployer_did, ''),
			COALESCE(a.policy, ''),
			COUNT(i.interaction_id)                                              AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)                       AS total_threats,
			CASE
				WHEN COUNT(i.interaction_id) = 0 THEN 100.0
				ELSE ROUND(CAST(
					(1.0 - SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END) * 1.0
					/ COUNT(i.interaction_id)) * 100 AS NUMERIC), 2)
			END                                                                  AS score
		FROM new_agents a
		LEFT JOIN new_interactions i ON i.initiator_did = a.did
		WHERE a.organization_id = $1
			AND a.did NOT IN (SELECT unnest(ud.dids) FROM user_dids ud JOIN new_org_users u ON u.email = ud.email WHERE u.organization_id = $1)
		GROUP BY a.did, a.name, a.created_at, a.deployer_did, a.policy
		ORDER BY a.did
		LIMIT $2 OFFSET $3`,
		orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*AgentDetailRecord
	for rows.Next() {
		r := &AgentDetailRecord{}
		if err := rows.Scan(&r.AgentDID, &r.AgentName, &r.CreatedAt, &r.DeployerDID, &r.Policy,
			&r.TotalInteractions, &r.TotalThreats, &r.Score); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}

func (d *DB) CountAgentsByUser(userDID, orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(`
		SELECT COUNT(*) FROM new_agents a
		WHERE a.did IN (SELECT user_visible_agents($1))`,
		userDID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetAgentsByUser(userDID, orgID string, limit, offset int) ([]*AgentDetailRecord, error) {
	rows, err := d.conn.Query(`
		SELECT
			a.did,
			COALESCE(NULLIF(a.name, ''), ''),
			COALESCE(a.created_at, NOW()),
			COALESCE(a.deployer_did, ''),
			COALESCE(a.policy, ''),
			COUNT(i.interaction_id)                                              AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)                       AS total_threats,
			CASE
				WHEN COUNT(i.interaction_id) = 0 THEN 100.0
				ELSE ROUND(CAST(
					(1.0 - SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END) * 1.0
					/ COUNT(i.interaction_id)) * 100 AS NUMERIC), 2)
			END                                                                  AS score
		FROM new_agents a
		LEFT JOIN new_interactions i ON i.initiator_did = a.did
		WHERE a.did IN (SELECT user_visible_agents($1))
		GROUP BY a.did, a.name, a.created_at, a.deployer_did, a.policy
		ORDER BY a.did
		LIMIT $2 OFFSET $3`,
		userDID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*AgentDetailRecord
	for rows.Next() {
		r := &AgentDetailRecord{}
		if err := rows.Scan(&r.AgentDID, &r.AgentName, &r.CreatedAt, &r.DeployerDID, &r.Policy,
			&r.TotalInteractions, &r.TotalThreats, &r.Score); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}

// userScopeIntentsCTE returns a CTE block for the given userDID ($1) and
// orgID ($2), used across all user-scoped queries. An empty orgID applies no
// org filter (admin profiles). The rules live in the SQL functions of the
// same names (see db.go):
//
//   - user_agents:         agents the user deployed
//   - user_visible_agents: agents the user deployed or used
//   - user_intents:        intents the user, or an agent they deployed, took part in
const userScopeIntentsCTE = `
WITH user_agents AS (
    SELECT a.did FROM new_agents a
    WHERE ($2 = '' OR a.organization_id = $2)
      AND a.did IN (SELECT user_owned_agents($1))
),
user_visible_agents AS (
    SELECT a.did FROM new_agents a
    WHERE ($2 = '' OR a.organization_id = $2)
      AND a.did IN (SELECT user_visible_agents($1))
),
user_intents AS (
    SELECT ni.intent_id, ni.started_at FROM new_intents ni
    WHERE ($2 = '' OR ni.organization_id = $2)
      AND ni.intent_id IN (SELECT user_intent_ids($1))
)
`

func (d *DB) GetUserMetrics(userDID, orgID string) (*OrgMetrics, error) {
	m := &OrgMetrics{}
	twentyFourHoursAgo := time.Now().Add(-24 * time.Hour)

	err := d.conn.QueryRow(userScopeIntentsCTE+`
		SELECT
			(SELECT COUNT(*) FROM user_visible_agents),
			(SELECT COUNT(*) FROM user_intents),
			(SELECT COUNT(*) FROM new_interactions WHERE organization_id = $2 AND intent_id IN (SELECT intent_id FROM user_intents)),
			(SELECT COUNT(*) FROM new_interactions WHERE organization_id = $2 AND threat = 1 AND intent_id IN (SELECT intent_id FROM user_intents)),
			(SELECT COUNT(DISTINCT t.did) FROM new_tools t
			 INNER JOIN new_interactions i
			         ON (i.interacted_to_did = t.did OR i.initiator_did = t.did)
			        AND i.organization_id = $2
			 WHERE i.intent_id IN (SELECT intent_id FROM user_intents)),
			(SELECT COUNT(*) FROM new_agents WHERE did IN (SELECT did FROM user_visible_agents) AND created_at >= $3),
			(SELECT COUNT(*) FROM user_intents WHERE started_at >= $3),
			(SELECT COUNT(*) FROM new_interactions WHERE organization_id = $2 AND intent_id IN (SELECT intent_id FROM user_intents) AND time >= $3),
			(SELECT COUNT(*) FROM new_interactions WHERE organization_id = $2 AND threat = 1 AND intent_id IN (SELECT intent_id FROM user_intents) AND time >= $3),
			(SELECT COUNT(DISTINCT t.did) FROM new_tools t
			 INNER JOIN new_interactions i
			         ON (i.interacted_to_did = t.did OR i.initiator_did = t.did)
			        AND i.organization_id = $2
			 WHERE i.intent_id IN (SELECT intent_id FROM user_intents) AND i.time >= $3)
		`,
		userDID, orgID, twentyFourHoursAgo,
	).Scan(&m.AgentCount, &m.IntentCount, &m.InteractionsCount, &m.ThreatCount, &m.AppCount,
		&m.AgentCount24hChange, &m.IntentCount24hChange, &m.InteractionsCount24hChange, &m.ThreatCount24hChange, &m.AppCount24hChange)
	return m, err
}

func (d *DB) GetTopAgentsByUser(userDID, orgID string, limit, offset int) ([]*AgentVolumeRecord, error) {
	rows, err := d.conn.Query(userScopeIntentsCTE+`
		SELECT
			a.did,
			a.nft_id,
			COALESCE(NULLIF(a.name, ''), ''),
			COUNT(i.interaction_id)                          AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)   AS total_threats
		FROM new_agents a
		LEFT JOIN new_interactions i ON i.initiator_did = a.did
		WHERE a.did IN (SELECT did FROM user_visible_agents)
		GROUP BY a.did, a.nft_id, a.name
		ORDER BY total_interactions DESC
		LIMIT $3 OFFSET $4`,
		userDID, orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []*AgentVolumeRecord
	for rows.Next() {
		r := &AgentVolumeRecord{}
		if err := rows.Scan(&r.AgentDID, &r.AgentNFTID, &r.AgentName, &r.TotalInteractions, &r.TotalThreats); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}

func (d *DB) CountIntentsByUser(ctx context.Context, userDID, orgID string) (int, error) {
	var total int
	err := d.conn.QueryRowContext(ctx, userScopeIntentsCTE+`SELECT COUNT(*) FROM user_intents`,
		userDID, orgID,
	).Scan(&total)
	return total, err
}

// IntentFilter narrows an intent listing by incidents. It is applied in SQL
// before LIMIT/OFFSET, so paging and totals cover the filtered set. An
// incident is an interaction with threat = 1: the same rows an intent's
// threatCount counts, so the filter and the listed counts always agree.
type IntentFilter string

const (
	IntentFilterAll     IntentFilter = ""        // every intent
	IntentFilterThreats IntentFilter = "threats" // at least one incident
	IntentFilterSafe    IntentFilter = "safe"    // no incidents
)

// ParseIntentFilter reads the ?filter= query value. "" and "all" mean no
// filter; ok is false for anything else.
func ParseIntentFilter(raw string) (f IntentFilter, ok bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all":
		return IntentFilterAll, true
	case "threats":
		return IntentFilterThreats, true
	case "safe":
		return IntentFilterSafe, true
	}
	return IntentFilterAll, false
}

// sql is the condition f adds to a query over new_intents ni, starting with
// AND ("" for IntentFilterAll).
func (f IntentFilter) sql() string {
	const hasIncident = `EXISTS (SELECT 1 FROM new_interactions fi WHERE fi.intent_id = ni.intent_id AND fi.threat = 1)`
	switch f {
	case IntentFilterThreats:
		return ` AND ` + hasIncident
	case IntentFilterSafe:
		return ` AND NOT ` + hasIncident
	}
	return ""
}

// IntentCounts describes every intent in a listing's scope (the org for an
// admin, the user's visible intents otherwise), whatever filter is applied.
type IntentCounts struct {
	All           int // intents
	WithIncidents int // intents with at least one incident
	Incidents     int // incidents (interactions with threat = 1) across all of them
}

// Total is how many intents filter f leaves, i.e. the listing's total.
func (c IntentCounts) Total(f IntentFilter) int {
	switch f {
	case IntentFilterThreats:
		return c.WithIncidents
	case IntentFilterSafe:
		return c.All - c.WithIncidents
	}
	return c.All
}

// intentCountsSelect counts the intents ni of a scope and their incidents.
// The caller appends the WHERE clause that picks the scope.
const intentCountsSelect = `
	SELECT COUNT(*),
	       COUNT(*) FILTER (WHERE COALESCE(t.n, 0) > 0),
	       COALESCE(SUM(t.n), 0)
	FROM new_intents ni
	LEFT JOIN (SELECT intent_id, COUNT(*) AS n FROM new_interactions
	           WHERE threat = 1 GROUP BY intent_id) t ON t.intent_id = ni.intent_id
`

// IntentCountsByOrg returns the intent and incident counts of a whole org.
func (d *DB) IntentCountsByOrg(ctx context.Context, orgID string) (IntentCounts, error) {
	var c IntentCounts
	err := d.conn.QueryRowContext(ctx, intentCountsSelect+`WHERE ni.organization_id = $1`, orgID).
		Scan(&c.All, &c.WithIncidents, &c.Incidents)
	return c, err
}

// IntentCountsByUser returns the intent and incident counts of the intents
// userDID may see (the same scope as GetIntentsByUser).
func (d *DB) IntentCountsByUser(ctx context.Context, userDID, orgID string) (IntentCounts, error) {
	var c IntentCounts
	err := d.conn.QueryRowContext(ctx, userScopeIntentsCTE+intentCountsSelect+
		`WHERE ni.intent_id IN (SELECT intent_id FROM user_intents)`,
		userDID, orgID,
	).Scan(&c.All, &c.WithIncidents, &c.Incidents)
	return c, err
}

func (d *DB) GetIntentsByUser(ctx context.Context, userDID, orgID string, filter IntentFilter, limit, offset int) ([]*IntentRecord, error) {
	rows, err := d.conn.QueryContext(ctx, userScopeIntentsCTE+`
		SELECT ni.intent_id, ni.initiator_did,
		       COALESCE(NULLIF(u.name, ''), NULLIF(ag_init.name, ''), NULLIF(ni.initiator_name, ''), ''),
		       COALESCE(ni.organization_id, ''),
		       ni.started_at, ni.ended_at, ni.status, COALESCE(ni.review_status, 'Unreviewed'), ni.threat_detected,
		       COALESCE(ni.flow_type, ''), COALESCE(ni.executor, 'user'), COALESCE(ni.chain_depth, 0),
		       COUNT(i.interaction_id)                                                  AS interactions_count,
		       COUNT(DISTINCT CASE WHEN a.did IS NOT NULL THEN i.interacted_to_did END) AS agents_count,
		       COUNT(DISTINCT CASE WHEN t.did IS NOT NULL THEN i.interacted_to_did END) AS tools_count,
		       COALESCE(JSONB_AGG(DISTINCT JSONB_BUILD_OBJECT('did', t.did, 'name', COALESCE(t.name, ''))) FILTER (WHERE t.did IS NOT NULL), '[]') AS apps,
		       SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)                           AS threat_count,
		       MIN(i.time)                                                               AS first_interaction_at,
		       MAX(i.time)                                                               AS last_interaction_at,
		       COALESCE((SELECT message FROM new_interactions
		        WHERE intent_id = ni.intent_id ORDER BY time ASC LIMIT 1), '') AS title
		FROM new_intents ni
		LEFT JOIN user_dids ud ON ud.dids @> ARRAY[ni.initiator_did]
		LEFT JOIN new_org_users u ON u.email = ud.email
		LEFT JOIN new_agents ag_init ON ag_init.did = ni.initiator_did
		LEFT JOIN new_interactions i ON i.intent_id = ni.intent_id
		LEFT JOIN new_agents a ON a.did = i.interacted_to_did
		LEFT JOIN new_tools t ON t.did = i.interacted_to_did
		WHERE ni.intent_id IN (SELECT intent_id FROM user_intents)`+filter.sql()+`
		GROUP BY ni.intent_id, u.name, ag_init.name
		ORDER BY ni.started_at DESC
		LIMIT $3 OFFSET $4`,
		userDID, orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []*IntentRecord
	for rows.Next() {
		r := &IntentRecord{}
		var endedAt, firstAt, lastAt sql.NullTime
		var threatInt int
		if err := rows.Scan(
			&r.IntentID, &r.InitiatorDID, &r.InitiatorName, &r.OrgID,
			&r.StartedAt, &endedAt, &r.Status, &r.ReviewStatus, &threatInt,
			&r.FlowType, &r.Executor, &r.ChainDepth,
			&r.InteractionsCount, &r.AgentsCount, &r.ToolsCount, &r.Apps, &r.ThreatCount,
			&firstAt, &lastAt, &r.Title,
		); err != nil {
			return nil, err
		}
		r.ThreatDetected = threatInt == 1
		if endedAt.Valid {
			r.EndedAt = &endedAt.Time
		}
		if firstAt.Valid {
			r.FirstInteractionAt = &firstAt.Time
		}
		if lastAt.Valid {
			r.LastInteractionAt = &lastAt.Time
			if firstAt.Valid {
				r.RuntimeSeconds = lastAt.Time.Sub(firstAt.Time).Seconds()
			}
		}
		result = append(result, r)
	}
	return result, nil
}

func (d *DB) CountInteractionsByUser(ctx context.Context, userDID, orgID string) (int, error) {
	var total int
	err := d.conn.QueryRowContext(ctx, userScopeIntentsCTE+`
		SELECT COUNT(*) FROM new_interactions
		WHERE ($2 = '' OR organization_id = $2) AND intent_id IN (SELECT intent_id FROM user_intents)`,
		userDID, orgID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetInteractionsByUser(ctx context.Context, userDID, orgID string, limit, offset int) ([]*InteractionRecord, error) {
	rows, err := d.conn.QueryContext(ctx, userScopeIntentsCTE+`
		SELECT interaction_id,
		       initiator_did, COALESCE(initiator_name, ''),
		       interacted_to_did, COALESCE(interacted_to_name, ''),
		       COALESCE(type, ''), COALESCE(direction, ''), threat, intent_id, time, COALESCE(message, ''),
		       COALESCE(signature, ''), COALESCE(threat_id, ''), warning_codes
		FROM new_interactions
		WHERE ($2 = '' OR organization_id = $2) AND intent_id IN (SELECT intent_id FROM user_intents)
		ORDER BY time DESC
		LIMIT $3 OFFSET $4`,
		userDID, orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanInteractionNewRows(rows)
}

func (d *DB) CountThreatsByUser(ctx context.Context, userDID, orgID string) (int, error) {
	var total int
	err := d.conn.QueryRowContext(ctx, userScopeIntentsCTE+`
		SELECT COUNT(*) FROM new_interactions
		WHERE threat = 1 AND intent_id IN (SELECT intent_id FROM user_intents)`,
		userDID, orgID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetThreatsByUser(ctx context.Context, userDID, orgID string, limit, offset int) ([]*InteractionRecord, error) {
	rows, err := d.conn.QueryContext(ctx, userScopeIntentsCTE+`
		SELECT ni.interaction_id,
		       ni.initiator_did, COALESCE(ni.initiator_name, ''),
		       ni.interacted_to_did, COALESCE(ni.interacted_to_name, ''),
		       COALESCE(ni.type, ''), COALESCE(ni.direction, ''), ni.threat, ni.intent_id, ni.time, COALESCE(t.message, ''),
		       COALESCE(ni.signature, ''), COALESCE(ni.threat_id, ''), ni.warning_codes,
		       COALESCE(t.threat_code, 0), COALESCE(NULLIF(tc.title, ''), 'Unknown Threat'), COALESCE(nint.review_status, 'Unreviewed')
		FROM new_interactions ni
		LEFT JOIN threats t ON t.id = ni.threat_id
		LEFT JOIN threat_codes tc ON tc.code = t.threat_code
		LEFT JOIN new_intents nint ON nint.intent_id = ni.intent_id
		WHERE ni.threat = 1 AND ni.intent_id IN (SELECT intent_id FROM user_intents)
		ORDER BY ni.time DESC
		LIMIT $3 OFFSET $4`,
		userDID, orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanInteractionNewRowsWithTitle(rows)
}

func (d *DB) CountUsersByOrg(orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(`SELECT COUNT(*) FROM new_org_users WHERE organization_id = $1`, orgID).Scan(&total)
	return total, err
}

func (d *DB) GetUsersByOrg(orgID string, limit, offset int) ([]*UserDetailRecord, error) {
	rows, err := d.conn.Query(`
		SELECT
			COALESCE(u.did, ''),
			u.email,
			COALESCE(u.name, ''),
			COALESCE(u.created_at, NOW()),
			COUNT(DISTINCT ni.intent_id)                                                AS total_intents,
			COUNT(DISTINCT CASE WHEN i.threat = 1 THEN i.interaction_id END)            AS total_threats,
			(SELECT COUNT(*) FROM json_array_elements_text(COALESCE(u.agent_access_list, '[]')::json)) AS access_agent_count
		FROM new_org_users u
		LEFT JOIN new_intents ni ON ni.initiator_did IN (SELECT unnest(dids) FROM user_dids WHERE email = u.email)
		LEFT JOIN new_interactions i ON i.intent_id = ni.intent_id
		WHERE u.organization_id = $1
		GROUP BY u.did, u.email, u.created_at, u.agent_access_list
		ORDER BY u.did
		LIMIT $2 OFFSET $3`,
		orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*UserDetailRecord
	for rows.Next() {
		r := &UserDetailRecord{}
		if err := rows.Scan(&r.UserDID, &r.Email, &r.UserName, &r.CreatedAt,
			&r.TotalIntents, &r.TotalThreats, &r.AccessAgentCount); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}

func (d *DB) GetInteractionsByOrg(orgID string, limit, offset int) ([]*InteractionRecord, error) {
	rows, err := d.conn.Query(`
		SELECT interaction_id,
		       initiator_did, COALESCE(initiator_name, ''),
		       interacted_to_did, COALESCE(interacted_to_name, ''),
		       COALESCE(type, ''), COALESCE(direction, ''), threat, intent_id, time, COALESCE(message, ''),
		       COALESCE(signature, ''), COALESCE(threat_id, ''), warning_codes
		FROM new_interactions
		WHERE organization_id = $1
		ORDER BY time DESC
		LIMIT $2 OFFSET $3`,
		orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanInteractionNewRows(rows)
}

func (d *DB) CountInteractionsByOrg(orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(`SELECT COUNT(*) FROM new_interactions WHERE organization_id = $1`, orgID).Scan(&total)
	return total, err
}

func (d *DB) CountInteractionsByOrgAndIntent(orgID, intentID string) (int, error) {
	var total int
	err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_interactions WHERE organization_id = $1 AND intent_id = $2`,
		orgID, intentID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetInteractionsByOrgAndIntent(orgID, intentID string, limit, offset int) ([]*InteractionRecord, error) {
	rows, err := d.conn.Query(`
		SELECT interaction_id,
		       initiator_did, COALESCE(initiator_name, ''),
		       interacted_to_did, COALESCE(interacted_to_name, ''),
		       COALESCE(type, ''), COALESCE(direction, ''), threat, intent_id, time, COALESCE(message, ''),
		       COALESCE(signature, ''), COALESCE(threat_id, ''), warning_codes
		FROM new_interactions
		WHERE organization_id = $1 AND intent_id = $2
		ORDER BY time ASC
		LIMIT $3 OFFSET $4`,
		orgID, intentID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanInteractionNewRows(rows)
}

func (d *DB) CountThreatsByOrg(orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_interactions WHERE threat = 1`,
	).Scan(&total)
	return total, err
}

func (d *DB) GetThreatsByOrg(orgID string, limit, offset int) ([]*InteractionRecord, error) {
	rows, err := d.conn.Query(`
		SELECT ni.interaction_id,
		       ni.initiator_did, COALESCE(ni.initiator_name, ''),
		       ni.interacted_to_did, COALESCE(ni.interacted_to_name, ''),
		       COALESCE(ni.type, ''), COALESCE(ni.direction, ''), ni.threat, ni.intent_id, ni.time, COALESCE(t.message, ''),
		       COALESCE(ni.signature, ''), COALESCE(ni.threat_id, ''), ni.warning_codes,
		       COALESCE(t.threat_code, 0), COALESCE(NULLIF(tc.title, ''), 'Unknown Threat'), COALESCE(nint.review_status, 'Unreviewed')
		FROM new_interactions ni
		LEFT JOIN threats t ON t.id = ni.threat_id
		LEFT JOIN threat_codes tc ON tc.code = t.threat_code
		LEFT JOIN new_intents nint ON nint.intent_id = ni.intent_id
		WHERE ni.threat = 1
		ORDER BY ni.time DESC
		LIMIT $1 OFFSET $2`,
		limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanInteractionNewRowsWithTitle(rows)
}

func (d *DB) CountTopThreatAgentsByOrg(orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(`
		SELECT COUNT(DISTINCT a.did)
		FROM new_agents a
		JOIN new_interactions i ON i.initiator_did = a.did
		WHERE a.organization_id = $1
			AND i.threat = 1
			AND a.did NOT IN (SELECT unnest(ud.dids) FROM user_dids ud JOIN new_org_users u ON u.email = ud.email WHERE u.organization_id = $1)`,
		orgID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetTopThreatAgentsByOrg(orgID string, limit, offset int) ([]*AgentVolumeRecord, error) {
	rows, err := d.conn.Query(`
		SELECT
			a.did,
			a.nft_id,
			COALESCE(NULLIF(a.name, ''), ''),
			COUNT(i.interaction_id)                        AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END) AS total_threats
		FROM new_agents a
		LEFT JOIN new_interactions i ON i.initiator_did = a.did
		WHERE a.organization_id = $1
			AND a.did NOT IN (SELECT unnest(ud.dids) FROM user_dids ud JOIN new_org_users u ON u.email = ud.email WHERE u.organization_id = $1)
		GROUP BY a.did, a.nft_id, a.name
		ORDER BY total_threats DESC
		LIMIT $2 OFFSET $3`,
		orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*AgentVolumeRecord
	for rows.Next() {
		r := &AgentVolumeRecord{}
		if err := rows.Scan(&r.AgentDID, &r.AgentNFTID, &r.AgentName, &r.TotalInteractions, &r.TotalThreats); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}

func (d *DB) GetBottomAgentsByOrg(orgID string, limit, offset int) ([]*AgentVolumeRecord, error) {
	rows, err := d.conn.Query(`
		SELECT
			a.did,
			a.nft_id,
			COALESCE(NULLIF(a.name, ''), ''),
			COUNT(i.interaction_id)                          AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)   AS total_threats
		FROM new_agents a
		LEFT JOIN new_interactions i ON i.initiator_did = a.did
		WHERE a.organization_id = $1
		GROUP BY a.did, a.nft_id, a.name
		ORDER BY total_interactions ASC
		LIMIT $2 OFFSET $3`,
		orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*AgentVolumeRecord
	for rows.Next() {
		r := &AgentVolumeRecord{}
		if err := rows.Scan(&r.AgentDID, &r.AgentNFTID, &r.AgentName, &r.TotalInteractions, &r.TotalThreats); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}

func (d *DB) GetOrgMetrics(orgID string) (*OrgMetrics, error) {
	m := &OrgMetrics{}

	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_agents WHERE organization_id = $1`, orgID,
	).Scan(&m.AgentCount); err != nil {
		return nil, err
	}

	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_intents WHERE organization_id = $1`, orgID,
	).Scan(&m.IntentCount); err != nil {
		return nil, err
	}

	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_interactions WHERE organization_id = $1`, orgID,
	).Scan(&m.InteractionsCount); err != nil {
		return nil, err
	}

	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_interactions WHERE organization_id = $1 AND threat = 1`, orgID,
	).Scan(&m.ThreatCount); err != nil {
		return nil, err
	}

	// Apps: distinct new_tools rows that have shown up on either side of at
	// least one interaction in this org.
	if err := d.conn.QueryRow(
		`SELECT COUNT(DISTINCT t.did) FROM new_tools t
		 INNER JOIN new_interactions i
		         ON (i.interacted_to_did = t.did OR i.initiator_did = t.did)
		        AND i.organization_id = $1`,
		orgID,
	).Scan(&m.AppCount); err != nil {
		return nil, err
	}

	// Calculate 24-hour changes
	twentyFourHoursAgo := time.Now().Add(-24 * time.Hour)

	// Agent count 24h change
	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_agents WHERE organization_id = $1 AND created_at >= $2`,
		orgID, twentyFourHoursAgo,
	).Scan(&m.AgentCount24hChange); err != nil {
		return nil, err
	}

	// Intent count 24h change
	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_intents WHERE organization_id = $1 AND started_at >= $2`,
		orgID, twentyFourHoursAgo,
	).Scan(&m.IntentCount24hChange); err != nil {
		return nil, err
	}

	// Interactions count 24h change
	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_interactions WHERE organization_id = $1 AND time >= $2`,
		orgID, twentyFourHoursAgo,
	).Scan(&m.InteractionsCount24hChange); err != nil {
		return nil, err
	}

	// Threat count 24h change
	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_interactions WHERE organization_id = $1 AND threat = 1 AND time >= $2`,
		orgID, twentyFourHoursAgo,
	).Scan(&m.ThreatCount24hChange); err != nil {
		return nil, err
	}

	// App count 24h change — distinct apps with at least one interaction in
	// the last 24h (new_tools has no created_at column to key off of).
	if err := d.conn.QueryRow(
		`SELECT COUNT(DISTINCT t.did) FROM new_tools t
		 INNER JOIN new_interactions i
		         ON (i.interacted_to_did = t.did OR i.initiator_did = t.did)
		        AND i.organization_id = $1
		 WHERE i.time >= $2`,
		orgID, twentyFourHoursAgo,
	).Scan(&m.AppCount24hChange); err != nil {
		return nil, err
	}

	return m, nil
}

type GlobalStats struct {
	TotalUsers        int `json:"totalUsers"`
	TotalAgents       int `json:"totalAgents"`
	TotalInteractions int `json:"totalInteractions"`
	TotalIntents      int `json:"totalIntents"`
	TotalThreats      int `json:"totalThreats"`
}

func (d *DB) GetGlobalStats() (*GlobalStats, error) {
	s := &GlobalStats{}
	err := d.conn.QueryRow(`
		SELECT
			(SELECT COUNT(*) FROM new_org_users),
			(SELECT COUNT(*) FROM new_agents),
			(SELECT COUNT(*) FROM new_interactions),
			(SELECT COUNT(*) FROM new_intents),
			(SELECT COUNT(*) FROM new_interactions WHERE threat = 1)
	`).Scan(&s.TotalUsers, &s.TotalAgents, &s.TotalInteractions, &s.TotalIntents, &s.TotalThreats)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (d *DB) GetTopAgentsByOrg(orgID string, limit, offset int) ([]*AgentVolumeRecord, error) {
	rows, err := d.conn.Query(`
		SELECT
			a.did,
			a.nft_id,
			COALESCE(NULLIF(a.name, ''), ''),
			COUNT(i.interaction_id)                          AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)   AS total_threats
		FROM new_agents a
		LEFT JOIN new_interactions i ON i.initiator_did = a.did
		WHERE a.organization_id = $1
			AND a.did NOT IN (SELECT unnest(ud.dids) FROM user_dids ud JOIN new_org_users u ON u.email = ud.email WHERE u.organization_id = $1)
		GROUP BY a.did, a.nft_id, a.name
		ORDER BY total_interactions DESC
		LIMIT $2 OFFSET $3`,
		orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []*AgentVolumeRecord
	for rows.Next() {
		r := &AgentVolumeRecord{}
		if err := rows.Scan(&r.AgentDID, &r.AgentNFTID, &r.AgentName, &r.TotalInteractions, &r.TotalThreats); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}

type UserProfile struct {
	Name           string   `json:"name"`
	Email          string   `json:"email"`
	DIDs           []string `json:"dids"` // every DID the user has held, oldest first
	APIKey         string   `json:"apiKey"`
	OrganizationID string   `json:"organizationID"`
	CreatedAt      string   `json:"createdAt"`
	AdminEmail     string   `json:"adminEmail"`
}

func (d *DB) GetUserProfile(email string) (*UserProfile, error) {
	p := &UserProfile{}
	err := d.conn.QueryRow(`
		SELECT
			COALESCE(u.name, ''),
			u.email,
			COALESCE((SELECT dids FROM user_dids WHERE email = u.email), '{}'),
			COALESCE(u.api_key, ''),
			COALESCE(u.organization_id, ''),
			COALESCE(u.created_at::TEXT, ''),
			COALESCE(a.email, '')
		FROM new_org_users u
		LEFT JOIN new_admins a ON a.organization_id = u.organization_id
		WHERE u.email = $1`,
		email,
	).Scan(&p.Name, &p.Email, pq.Array(&p.DIDs), &p.APIKey, &p.OrganizationID, &p.CreatedAt, &p.AdminEmail)
	if err != nil {
		return nil, err
	}
	return p, nil
}

type AdminProfile struct {
	Name           string `json:"name"`
	Email          string `json:"email"`
	DID            string `json:"did"`
	OrganizationID string `json:"organizationID"`
	APIKey         string `json:"apiKey"`
	AgentCount     int    `json:"agentCount"`
	IntentCount    int    `json:"intentCount"`
	ThreatCount    int    `json:"threatCount"`
	TotalUsers     int    `json:"totalUsers"`
	CreatedAt      int64  `json:"createdAt"`
}

func (d *DB) GetAdminProfile(username string) (*AdminProfile, error) {
	p := &AdminProfile{}
	var createdAt sql.NullTime
	err := d.conn.QueryRow(`
		SELECT
			COALESCE(name, ''),
			COALESCE(email, ''),
			COALESCE(did, ''),
			COALESCE(organization_id, ''),
			COALESCE(api_key, ''),
			agent_count,
			intent_count,
			threat_count,
			total_users,
			created_at
		FROM new_admins
		WHERE did = $1`,
		username,
	).Scan(&p.Name, &p.Email, &p.DID, &p.OrganizationID, &p.APIKey, &p.AgentCount, &p.IntentCount, &p.ThreatCount, &p.TotalUsers, &createdAt)
	if err != nil {
		return nil, err
	}
	if createdAt.Valid {
		p.CreatedAt = createdAt.Time.Unix()
	}
	return p, nil
}

func (d *DB) GetOrgUserByEmail(email string) (*OrgUserRecord, error) {
	var u OrgUserRecord
	var (
		did, orgID, apiKey, nftID, passwordHash sql.NullString
		accessListRaw                           string
	)
	err := d.conn.QueryRow(`
		SELECT did, organization_id, api_key, nft_id, COALESCE(name, ''), email, password,
		       agent_count, intent_count, threat_count, COALESCE(agent_access_list, '[]')
		FROM new_org_users WHERE email = $1`, email,
	).Scan(&did, &orgID, &apiKey, &nftID, &u.Name, &u.Email, &passwordHash,
		&u.AgentCount, &u.IntentCount, &u.ThreatCount, &accessListRaw)
	if err != nil {
		return nil, err
	}
	u.DID = did.String
	u.OrganizationID = orgID.String
	u.APIKey = apiKey.String
	u.NFTID = nftID.String
	u.PasswordHash = passwordHash.String
	if err := json.Unmarshal([]byte(accessListRaw), &u.AgentAccessList); err != nil {
		u.AgentAccessList = []string{}
	}
	return &u, nil
}

func (d *DB) GetOrgUserByAPIKey(apiKey string) (*OrgUserRecord, error) {
	u := &OrgUserRecord{}
	var accessListJSON string
	err := d.conn.QueryRow(`
		SELECT did, organization_id, COALESCE(api_key,''), COALESCE(nft_id,''),
		       COALESCE(name,''), email, password, COALESCE(policy,''),
		       agent_count, intent_count, threat_count,
		       COALESCE(agent_access_list,'[]'), COALESCE(key,'')
		FROM new_org_users WHERE api_key = $1`,
		apiKey,
	).Scan(
		&u.DID, &u.OrganizationID, &u.APIKey, &u.NFTID,
		&u.Name, &u.Email, &u.PasswordHash, &u.Policy,
		&u.AgentCount, &u.IntentCount, &u.ThreatCount,
		&accessListJSON, &u.Key,
	)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(accessListJSON), &u.AgentAccessList)
	return u, nil
}

func (d *DB) UpdateUserName(email, name string) error {
	res, err := d.conn.Exec(`UPDATE new_org_users SET name = $1 WHERE email = $2`, name, email)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

func (d *DB) UpdateUserEmail(currentEmail, newEmail string) error {
	var exists bool
	d.conn.QueryRow(`SELECT EXISTS(SELECT 1 FROM new_org_users WHERE email = $1)`, newEmail).Scan(&exists)
	if exists {
		return fmt.Errorf("email already in use")
	}
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE new_org_users SET email = $1 WHERE email = $2`, newEmail, currentEmail)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("user not found")
	}
	if err := renameUserSessions(tx, currentEmail, newEmail); err != nil {
		return err
	}
	return tx.Commit()
}

// ErrDIDTaken is returned by AddUserDIDByAPIKey when the DID already belongs
// to a different user.
var ErrDIDTaken = errors.New("did already registered to another user")

// AddUserDIDByAPIKey appends did to the user's DID list (user_dids.dids) and
// makes it their primary DID (new_org_users.did). Previously held DIDs are
// kept. Re-adding a DID the user already holds is a no-op apart from making
// it primary; a DID held by another user fails with ErrDIDTaken.
//
// beforeCommit, when non-nil, runs with the user's email after the local
// writes succeed but before they are committed; an error from it rolls them
// back, so an external registration and the local DID stay in step.
func (d *DB) AddUserDIDByAPIKey(apiKey, did string, beforeCommit func(email string) error) error {
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var email string
	if err := tx.QueryRow(`SELECT email FROM new_org_users WHERE api_key = $1`, apiKey).Scan(&email); err != nil {
		return err
	}

	// The user_dids_normalize trigger dedupes the list and raises
	// unique_violation (race-safe, under an advisory lock) when another user
	// already holds the DID.
	if _, err := tx.Exec(`
		INSERT INTO user_dids (email, dids) VALUES ($1, ARRAY[$2::text])
		ON CONFLICT (email) DO UPDATE SET dids = user_dids.dids || EXCLUDED.dids`,
		email, did,
	); err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return ErrDIDTaken
		}
		return err
	}

	if _, err := tx.Exec(`UPDATE new_org_users SET did = $1 WHERE email = $2`, did, email); err != nil {
		return err
	}
	if beforeCommit != nil {
		if err := beforeCommit(email); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetUserDIDsByDID returns every DID held by the user who owns did, oldest
// first. An unknown DID yields an empty slice.
func (d *DB) GetUserDIDsByDID(did string) ([]string, error) {
	dids := []string{}
	err := d.conn.QueryRow(`SELECT dids FROM user_dids WHERE dids @> ARRAY[$1::text]`, did).Scan(pq.Array(&dids))
	if err == sql.ErrNoRows {
		return []string{}, nil
	}
	return dids, err
}

// SameUserDID reports whether DIDs a and b belong to the same user (or are
// identical). Used by ownership checks that used to compare DIDs with ==.
func (d *DB) SameUserDID(a, b string) bool {
	if IsPlaceholderDID(a) || IsPlaceholderDID(b) {
		return false
	}
	if a == b {
		return true
	}
	var same bool
	d.conn.QueryRow(`
		SELECT EXISTS(SELECT 1 FROM user_dids WHERE dids @> ARRAY[$1::text, $2::text])`, a, b).Scan(&same)
	return same
}

// IsPlaceholderDID reports whether did is one of the stand-ins stored for a
// user who has no real DID yet. Such a DID identifies nobody: it must never
// match an owner, or the user would see every orphaned agent and intent.
func IsPlaceholderDID(did string) bool {
	switch did {
	case "", "none", "default-id":
		return true
	}
	return false
}

// Scope limits a query to what the caller may see. AllOrg is the admin view
// (the whole org); otherwise only what UserDID's user may see — agents they
// deployed or used, intents they or their agents took part in. A user with
// no real DID sees nothing.
type Scope struct {
	AllOrg  bool
	UserDID string
}

// UserCanAccessAgent reports whether the user holding userDID may see
// agentDID: they deployed it or used it (see user_visible_agents in db.go).
// An agent with no owner, or whose owner is unknown, is visible only to
// admins, and a placeholder userDID sees nothing.
func (d *DB) UserCanAccessAgent(userDID, agentDID string) (bool, error) {
	var ok bool
	err := d.conn.QueryRow(
		`SELECT EXISTS (SELECT 1 FROM user_visible_agents($1) v WHERE v = $2)`,
		userDID, agentDID,
	).Scan(&ok)
	return ok, err
}

// UserCanAccessIntent reports whether the user holding userDID may see
// intentID: they, or an agent they deployed, took part in it (see
// user_intent_ids in db.go).
func (d *DB) UserCanAccessIntent(userDID, intentID string) (bool, error) {
	var ok bool
	err := d.conn.QueryRow(
		`SELECT EXISTS (SELECT 1 FROM user_intent_ids($1) v WHERE v = $2)`,
		userDID, intentID,
	).Scan(&ok)
	return ok, err
}

func (d *DB) GetUserPolicy(did string) (string, error) {
	var policy string
	err := d.conn.QueryRow(
		`SELECT COALESCE(policy, '') FROM new_org_users WHERE email = (SELECT email FROM user_dids WHERE dids @> ARRAY[$1::text])`, did,
	).Scan(&policy)
	return policy, err
}

func (d *DB) UpdateUserPolicy(did, policy string) error {
	_, err := d.conn.Exec(
		`UPDATE new_org_users SET policy = $1 WHERE email = (SELECT email FROM user_dids WHERE dids @> ARRAY[$2::text])`, policy, did,
	)
	return err
}

func (d *DB) GetAgentPolicy(agentDID string) (string, error) {
	var policy string
	err := d.conn.QueryRow(
		`SELECT COALESCE(policy, '') FROM new_agents WHERE did = $1`, agentDID,
	).Scan(&policy)
	return policy, err
}

func (d *DB) UpdateAgentPolicy(did, policy string) error {
	_, err := d.conn.Exec(
		`UPDATE new_agents SET policy = $1 WHERE did = $2`, policy, did,
	)
	return err
}

func (d *DB) GetOrgUserNameByDID(did string) (string, error) {
	var name string
	err := d.conn.QueryRow(`SELECT COALESCE(name, '') FROM new_org_users WHERE email = (SELECT email FROM user_dids WHERE dids @> ARRAY[$1::text])`, did).Scan(&name)
	return name, err
}

func (d *DB) StoreOrgUser(orgID, name, email, passwordHash string) error {
	if name == "" {
		// Find the next available user_N name.
		var n int
		for {
			n++
			candidate := fmt.Sprintf("user_%d", n)
			var exists bool
			d.conn.QueryRow(`SELECT EXISTS(SELECT 1 FROM new_org_users WHERE name = $1)`, candidate).Scan(&exists)
			if !exists {
				name = candidate
				break
			}
		}
	}

	_, err := d.conn.Exec(
		`INSERT INTO new_org_users (nft_id, did, organization_id, name, email, password) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
		"default-card-id", "default-id", orgID, name, email, passwordHash,
	)
	return err
}

// RegisterOrgUser creates a new user with a generated api_key and a temporary
// placeholder DID. The real DID is populated later via UpdateUserDIDByAPIKey.
func (d *DB) RegisterOrgUser(apiKey, orgID, name, email, passwordHash string) error {
	if name == "" {
		var n int
		for {
			n++
			candidate := fmt.Sprintf("user_%d", n)
			var exists bool
			d.conn.QueryRow(`SELECT EXISTS(SELECT 1 FROM new_org_users WHERE name = $1)`, candidate).Scan(&exists)
			if !exists {
				name = candidate
				break
			}
		}
	}
	_, err := d.conn.Exec(
		`INSERT INTO new_org_users ( api_key, organization_id, name, email, password)
		 VALUES ($1, $2, $3, $4, $5)`,
		apiKey, orgID, name, email, passwordHash,
	)
	return err
}

func (d *DB) SetUserKey(did, key string) error {
	_, err := d.conn.Exec(
		`UPDATE new_org_users SET key = $1 WHERE email = (SELECT email FROM user_dids WHERE dids @> ARRAY[$2::text])`,
		key, did,
	)
	return err
}

func (d *DB) GetUserByKey(key string) (*OrgUserRecord, error) {
	u := &OrgUserRecord{}
	var accessListJSON string
	err := d.conn.QueryRow(
		`SELECT did, organization_id, COALESCE(api_key,''), COALESCE(nft_id,''),
		        COALESCE(name,''), email, password, COALESCE(policy,''),
		        agent_count, intent_count, threat_count,
		        COALESCE(agent_access_list,'[]'), COALESCE(key,'')
		 FROM new_org_users WHERE key = $1 LIMIT 1`,
		key,
	).Scan(
		&u.DID, &u.OrganizationID, &u.APIKey, &u.NFTID,
		&u.Name, &u.Email, &u.PasswordHash, &u.Policy,
		&u.AgentCount, &u.IntentCount, &u.ThreatCount,
		&accessListJSON, &u.Key,
	)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(accessListJSON), &u.AgentAccessList)
	return u, nil
}

func (d *DB) CountAgentsWithNamePrefix(prefix string) (int, error) {
	var count int
	err := d.conn.QueryRow(`SELECT COUNT(*) FROM new_agents WHERE name LIKE $1`, prefix+"%").Scan(&count)
	return count, err
}

// StoreNewAgent inserts a placeholder agent row the first time an unknown DID
// is seen mid-workflow (no real NFT registration event for it yet). It never
// overwrites an existing row — if the DID is later registered properly via
// UpsertAgentFromNFT, that call must win, not this one.
func (d *DB) StoreNewAgent(nftID, did, deployerDID, orgID, policy, agentName string) error {
	_, err := d.conn.Exec(
		`INSERT INTO new_agents (nft_id, did, deployer_did, organization_id, policy, name) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
		nftID, did, deployerDID, orgID, policy, agentName,
	)
	return err
}

// UpsertAgentFromNFT records an agent from an authoritative source — the
// on-chain agent-NFT registration event (handleAgentNFT) or an admin-approved
// agent-creation request. Unlike StoreNewAgent, this always overwrites
// nft_id/deployer_did/organization_id/policy/name — it must win over any
// placeholder row StoreNewAgent created earlier for the same DID.
func (d *DB) UpsertAgentFromNFT(nftID, did, deployerDID, orgID, policy, agentName string) error {
	_, err := d.conn.Exec(
		`INSERT INTO new_agents (nft_id, did, deployer_did, organization_id, policy, name)
		 VALUES ($1, $2, $3, $4, $5, $6)
		 ON CONFLICT (did) DO UPDATE SET
		   nft_id          = EXCLUDED.nft_id,
		   deployer_did    = EXCLUDED.deployer_did,
		   organization_id = EXCLUDED.organization_id,
		   policy          = EXCLUDED.policy,
		   name            = EXCLUDED.name`,
		nftID, did, deployerDID, orgID, policy, agentName,
	)
	return err
}

func (d *DB) IsNewTool(did string) bool {
	var exists bool
	d.conn.QueryRow(`SELECT EXISTS(SELECT 1 FROM new_tools WHERE did = $1)`, did).Scan(&exists)
	return exists
}

// UnregisteredDIDs returns the DIDs in dids that are not a registered user,
// admin, agent or tool, in the order given. One query for the whole list. A user
// counts as registered under any DID they hold (user_dids), not only their
// latest one, so txns signed with an older DID still pass.
func (d *DB) UnregisteredDIDs(dids []string) ([]string, error) {
	if len(dids) == 0 {
		return nil, nil
	}
	rows, err := d.conn.Query(`
		SELECT x.did
		FROM unnest($1::text[]) WITH ORDINALITY AS x(did, pos)
		WHERE NOT EXISTS (SELECT 1 FROM user_dids     ud WHERE ud.dids @> ARRAY[x.did])
		  AND NOT EXISTS (SELECT 1 FROM new_org_users u WHERE u.did = x.did)
		  AND NOT EXISTS (SELECT 1 FROM new_admins    ad WHERE ad.did = x.did)
		  AND NOT EXISTS (SELECT 1 FROM new_agents    a WHERE a.did = x.did)
		  AND NOT EXISTS (SELECT 1 FROM new_tools     t WHERE t.did = x.did)
		  AND NOT EXISTS (SELECT 1 FROM new_requests  r WHERE r.agent_did = x.did AND r.status IN ('pending', 'approved'))
		ORDER BY x.pos`,
		pq.Array(dids),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var did string
		if err := rows.Scan(&did); err != nil {
			return nil, err
		}
		out = append(out, did)
	}
	return out, rows.Err()
}

func (d *DB) GetToolNameByDID(did string) (string, error) {
	var name string
	err := d.conn.QueryRow(`SELECT COALESCE(name, '') FROM new_tools WHERE did = $1`, did).Scan(&name)
	return name, err
}

func (d *DB) RevokeAgent(agentDID string) error {
	res, err := d.conn.Exec(`UPDATE new_agents SET revoked = TRUE WHERE did = $1`, agentDID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", agentDID)
	}
	return nil
}

// UnrevokeAgent mirrors RevokeAgent — flips the agent's local revoked flag back
// to FALSE. Called from the unrevoke-agent endpoint.
func (d *DB) UnrevokeAgent(agentDID string) error {
	res, err := d.conn.Exec(`UPDATE new_agents SET revoked = FALSE WHERE did = $1`, agentDID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("agent not found: %s", agentDID)
	}
	return nil
}

func (d *DB) GetAgentOrgID(agentDID string) (string, error) {
	var orgID sql.NullString
	err := d.conn.QueryRow(`
		SELECT organization_id FROM new_agents WHERE did = $1
		UNION ALL
		SELECT organization_id FROM new_org_users WHERE email = (SELECT email FROM user_dids WHERE dids @> ARRAY[$1::text])
		UNION ALL
		SELECT organization_id FROM new_admins WHERE did = $1
		LIMIT 1`, agentDID).Scan(&orgID)
	return orgID.String, err
}

// GetAgentNFTIDByDID looks up a registered agent by its DID and returns the
// agent's nft_id. The bool reports whether an agent with that DID exists.
func (d *DB) GetAgentNFTIDByDID(agentDID string) (string, bool, error) {
	var nftID sql.NullString
	err := d.conn.QueryRow(`SELECT nft_id FROM new_agents WHERE did = $1`, agentDID).Scan(&nftID)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return nftID.String, true, nil
}

func (d *DB) GetAgentNFTID(agentDID string) (string, error) {
	var nftID sql.NullString
	err := d.conn.QueryRow(`SELECT nft_id FROM new_agents WHERE did = $1`, agentDID).Scan(&nftID)
	return nftID.String, err
}

// intentLockNamespace is the first key of the two-key advisory lock taken per
// intent, so these locks can never collide with any other advisory lock the
// app (or another service on the same database) takes in future.
const intentLockNamespace = 7301

// lockIntent blocks until this transaction holds the advisory lock for
// intentID. It's released automatically when the transaction commits or rolls
// back. Two different intents only contend if their hashtext() collides,
// which just serializes them — harmless.
func lockIntent(tx *sql.Tx, intentID string) error {
	_, err := tx.Exec(`SELECT pg_advisory_xact_lock($1, hashtext($2))`, intentLockNamespace, intentID)
	return err
}

type IntentTx struct {
	tx *sql.Tx
}

func (d *DB) WithIntentLock(intentID string, fn func(t *IntentTx) error) error {
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() // no-op after a successful Commit

	if err := lockIntent(tx, intentID); err != nil {
		return fmt.Errorf("lock intent %s: %w", intentID, err)
	}
	if err := fn(&IntentTx{tx: tx}); err != nil {
		return err
	}
	return tx.Commit()
}

func (t *IntentTx) StoreNewInteraction(id, initiatorDID, initiatorName, interactedToDID, interactedToName, interactionType, direction string, threat bool, intentID, orgID, message, signature, hash, threatID string, rawData json.RawMessage, eventTime time.Time) error {
	threatInt := 0
	if threat {
		threatInt = 1
	}
	if eventTime.IsZero() {
		eventTime = time.Now()
	}
	if len(rawData) == 0 {
		rawData = json.RawMessage("{}")
	}
	_, err := t.tx.Exec(
		`INSERT INTO new_interactions
		 (interaction_id, initiator_did, initiator_name, interacted_to_did, interacted_to_name, type, direction, threat, intent_id, organization_id, message, signature, hash, threat_id, raw_data, time)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) ON CONFLICT DO NOTHING`,
		id, initiatorDID, initiatorName, interactedToDID, interactedToName, interactionType, direction, threatInt, intentID, orgID, message, signature, hash, threatID, string(rawData), eventTime,
	)
	return err
}

// RenameInteractionID relabels an already-stored interaction row — used when a
// later txn reveals that a position previously thought to be plain trunk
// ("<intentID>-N") was actually the start of a fork, so it's retroactively
// relabeled into branch "a" ("<intentID>-N-a-1").
func (t *IntentTx) RenameInteractionID(oldID, newID string) error {
	_, err := t.tx.Exec(`UPDATE new_interactions SET interaction_id = $1 WHERE interaction_id = $2`, newID, oldID)
	return err
}

// IntentHopRow is one stored hop of an intent (nftId), returned so the caller
// can reconstruct the trunk/branch tree by parsing interaction_id and compare
// against a new txn's hop sequence by (hash, from, to).
type IntentHopRow struct {
	InteractionID string
	Signature     string
	From, To      string
}

// GetIntentHops returns every stored hop for the given intent_id (nftId),
// across every branch, unordered — the caller sorts/classifies by parsing
// each InteractionID's numeric/branch suffix.
func (t *IntentTx) GetIntentHops(intentID string) ([]IntentHopRow, error) {
	rows, err := t.tx.Query(
		`SELECT interaction_id, COALESCE(signature, ''), initiator_did, interacted_to_did FROM new_interactions WHERE intent_id = $1`,
		intentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IntentHopRow
	for rows.Next() {
		var r IntentHopRow
		if err := rows.Scan(&r.InteractionID, &r.Signature, &r.From, &r.To); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// IntentExists reports whether an intent (nftId) has already been stored —
// the caller uses this to decide between inserting a brand-new new_intents
// row and merging into an existing one.
func (d *DB) IntentExists(intentID string) (bool, error) {
	var exists bool
	err := d.conn.QueryRow(`SELECT EXISTS(SELECT 1 FROM new_intents WHERE intent_id = $1)`, intentID).Scan(&exists)
	return exists, err
}

func (t *IntentTx) StoreIntent(intentID, initiatorDID, initiatorName, orgID, flowType, executor string, chainDepth int, threatDetected bool, interactionIDs []string) error {
	interactionIDsJSON, err := json.Marshal(interactionIDs)
	if err != nil {
		return err
	}
	threatInt := 0
	if threatDetected {
		threatInt = 1
	}
	_, err = t.tx.Exec(
		`INSERT INTO new_intents
		 (intent_id, initiator_did, initiator_name, organization_id, interaction_ids, status, threat_detected, flow_type, executor, chain_depth)
		 VALUES ($1, $2, $3, $4, $5, 'completed', $6, $7, $8, $9) ON CONFLICT DO NOTHING`,
		intentID, initiatorDID, initiatorName, orgID, string(interactionIDsJSON), threatInt, flowType, executor, chainDepth,
	)
	return err
}

// MergeIntentBranch folds a later txn's branch into an already-existing
// intent (nftId): the interaction_ids list, threat flag and chain depth all
// need to account for every branch now, not just the one this txn added.
func (t *IntentTx) MergeIntentBranch(intentID string, chainDepth int, threatDetected bool, interactionIDs []string) error {
	interactionIDsJSON, err := json.Marshal(interactionIDs)
	if err != nil {
		return err
	}
	threatInt := 0
	if threatDetected {
		threatInt = 1
	}
	_, err = t.tx.Exec(
		`UPDATE new_intents
		 SET interaction_ids = $2,
		     threat_detected = CASE WHEN threat_detected = 1 THEN 1 ELSE $3 END,
		     chain_depth     = GREATEST(chain_depth, $4),
		     ended_at        = NOW()
		 WHERE intent_id = $1`,
		intentID, string(interactionIDsJSON), threatInt, chainDepth,
	)
	return err
}

// RenamedInteractionID records a trunk row relabeled into a branch when a
// later txn revealed its position was actually a fork point (e.g.
// "nft-3" -> "nft-3-a-1"). Kept so a failed /signature confirmation for the
// *new* branch can undo the relabel and restore the original trunk numbering.
type RenamedInteractionID struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// pendingBranchPayload is the JSON blob stored in pending_branches.payload.
type pendingBranchPayload struct {
	InsertedIDs  []string               `json:"insertedIds"`
	InsertedKeys []HopKey               `json:"insertedKeys,omitempty"`
	Renamed      []RenamedInteractionID `json:"renamed"`
}

// HopKey identifies a stored hop independently of its interaction_id, which a
// later fork may relabel: the envelope's signature plus the receiver — the
// same identity resolveBranchIDs matches hops on.
type HopKey struct {
	Signature string `json:"signature"`
	To        string `json:"to"`
}

// InsertPendingBranch records, keyed by the /rubix/v1/tx response's result.id,
// which hops this call inserted (and which existing rows it relabeled into a
// branch) — the only way to find those rows again once the /rubix/v1/signature
// call arrives as a separate HTTP request. Hops are recorded by HopKey, so a
// fork relabeling them in between doesn't lose them.
func (d *DB) InsertPendingBranch(reqID, intentID string, insertedIDs []string, insertedKeys []HopKey, renamed []RenamedInteractionID) error {
	payload, err := json.Marshal(pendingBranchPayload{InsertedIDs: insertedIDs, InsertedKeys: insertedKeys, Renamed: renamed})
	if err != nil {
		return err
	}
	_, err = d.conn.Exec(
		`INSERT INTO pending_branches (req_id, intent_id, payload) VALUES ($1, $2, $3)
		 ON CONFLICT (req_id) DO UPDATE SET intent_id = $2, payload = $3, created_at = NOW()`,
		reqID, intentID, string(payload),
	)
	return err
}

// DeletePendingBranch removes the tracking row once /rubix/v1/signature
// confirms the txn succeeded — nothing else needs to change, since intent_id
// was already correct from insert time.
func (d *DB) DeletePendingBranch(reqID string) error {
	_, err := d.conn.Exec(`DELETE FROM pending_branches WHERE req_id = $1`, reqID)
	return err
}

// collectToolAgentPairsByIDs is collectToolAgentPairs restricted to an
// explicit list of interaction_ids rather than a single WHERE column match —
// used when rolling back a specific branch's rows (identified by id list),
// not a whole intent/provenance group.
func collectToolAgentPairsByIDs(tx *sql.Tx, ids []string) ([]toolAgentPair, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(`
		SELECT DISTINCT ni.initiator_did, ni.interacted_to_did
		FROM new_interactions ni
		JOIN new_tools t ON t.did = ni.interacted_to_did
		WHERE ni.interaction_id = ANY($1)`,
		pq.Array(ids),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pairs []toolAgentPair
	for rows.Next() {
		var p toolAgentPair
		if err := rows.Scan(&p.agentDID, &p.toolDID); err != nil {
			return nil, err
		}
		pairs = append(pairs, p)
	}
	return pairs, rows.Err()
}

// RollbackBranch undoes one txn's contribution to an intent, under the
// intent's lock. The txn's hops are found by HopKey (legacyIDs only for
// pending rows recorded before keys existed), so rows a later fork relabeled
// are still found. Then:
//   - a hop that a surviving hop builds on (the trunk prefix before a fork, or
//     earlier hops of the same branch) is kept, and handed to the intent's
//     other pending txns so it still goes if they fail too;
//   - if a single branch is left at the fork, it is relabeled back to trunk;
//   - threat rows only the deleted hops pointed to are deleted, and the
//     intent's interaction_ids and threat_detected are recomputed — or the
//     intent row is deleted when no hop is left.
func (d *DB) RollbackBranch(intentID string, keys []HopKey, legacyIDs []string) (int64, int64, error) {
	tx, err := d.conn.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() // no-op after a successful Commit

	// Same per-intent lock as WithIntentLock, so a rollback can't interleave
	// with another txn of this intent resolving/relabeling branches.
	if err := lockIntent(tx, intentID); err != nil {
		return 0, 0, err
	}

	rows, err := tx.Query(`SELECT interaction_id, signature, interacted_to_did, COALESCE(threat_id, '')
		FROM new_interactions WHERE intent_id = $1`, intentID)
	if err != nil {
		return 0, 0, err
	}
	type hopRow struct {
		id, threatID string
		key          HopKey
	}
	var all []hopRow
	for rows.Next() {
		var r hopRow
		if err := rows.Scan(&r.id, &r.key.Signature, &r.key.To, &r.threatID); err != nil {
			rows.Close()
			return 0, 0, err
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}

	wantKey := map[HopKey]bool{}
	for _, k := range keys {
		if k.Signature != "" {
			wantKey[k] = true
		}
	}
	wantID := map[string]bool{}
	for _, id := range legacyIDs {
		wantID[id] = true
	}
	var drop, keep []hopRow
	for _, r := range all {
		if (len(keys) > 0 && wantKey[r.key]) || (len(keys) == 0 && wantID[r.id]) {
			drop = append(drop, r)
		} else {
			keep = append(keep, r)
		}
	}

	needed := map[string]bool{}
	for _, r := range keep {
		for _, a := range hopAncestors(intentID, r.id) {
			needed[a] = true
		}
	}
	var delIDs, threatIDs []string
	var protected []HopKey
	survivors := make([]string, 0, len(keep)+len(drop))
	for _, r := range keep {
		survivors = append(survivors, r.id)
	}
	for _, r := range drop {
		if needed[r.id] {
			protected = append(protected, r.key)
			survivors = append(survivors, r.id)
			continue
		}
		delIDs = append(delIDs, r.id)
		if r.threatID != "" {
			threatIDs = append(threatIDs, r.threatID)
		}
	}

	pairs, err := collectToolAgentPairsByIDs(tx, delIDs)
	if err != nil {
		return 0, 0, err
	}

	var interactionsDeleted int64
	if len(delIDs) > 0 {
		res, err := tx.Exec(`DELETE FROM new_interactions WHERE interaction_id = ANY($1)`, pq.Array(delIDs))
		if err != nil {
			return 0, 0, err
		}
		interactionsDeleted, _ = res.RowsAffected()
	}
	if len(threatIDs) > 0 {
		if _, err := tx.Exec(`DELETE FROM threats WHERE id = ANY($1)
			AND NOT EXISTS (SELECT 1 FROM new_interactions ni WHERE ni.threat_id = threats.id)`, pq.Array(threatIDs)); err != nil {
			return 0, 0, err
		}
	}
	for _, r := range collapseLoneBranch(intentID, survivors) {
		if _, err := tx.Exec(`UPDATE new_interactions SET interaction_id = $1 WHERE interaction_id = $2`, r.To, r.From); err != nil {
			return 0, 0, err
		}
	}

	var intentsDeleted int64
	if len(survivors) == 0 {
		res, err := tx.Exec(`DELETE FROM new_intents WHERE intent_id = $1`, intentID)
		if err != nil {
			return 0, 0, err
		}
		intentsDeleted, _ = res.RowsAffected()
	} else if _, err := tx.Exec(`
		UPDATE new_intents SET
			interaction_ids = (SELECT COALESCE(json_agg(interaction_id ORDER BY time, interaction_id), '[]')::text
			                   FROM new_interactions WHERE intent_id = $1),
			threat_detected = CASE WHEN EXISTS (SELECT 1 FROM new_interactions WHERE intent_id = $1 AND threat = 1) THEN 1 ELSE 0 END
		WHERE intent_id = $1`, intentID); err != nil {
		return 0, 0, err
	}

	if len(protected) > 0 {
		if err := addPendingKeys(tx, intentID, protected); err != nil {
			return 0, 0, err
		}
	}
	if err := pruneToolAgentsList(tx, pairs); err != nil {
		return 0, 0, err
	}

	return interactionsDeleted, intentsDeleted, tx.Commit()
}

// addPendingKeys hands hops kept by a rollback (only because another branch
// builds on them) to the intent's other pending txns, so they are removed
// after all if those txns fail too.
func addPendingKeys(tx *sql.Tx, intentID string, keys []HopKey) error {
	rows, err := tx.Query(`SELECT req_id, payload FROM pending_branches WHERE intent_id = $1`, intentID)
	if err != nil {
		return err
	}
	updated := map[string]string{}
	for rows.Next() {
		var reqID, raw string
		if err := rows.Scan(&reqID, &raw); err != nil {
			rows.Close()
			return err
		}
		var p pendingBranchPayload
		if json.Unmarshal([]byte(raw), &p) != nil || len(p.InsertedKeys) == 0 {
			continue // legacy ID-only payloads can't be extended safely
		}
		p.InsertedKeys = append(p.InsertedKeys, keys...)
		b, err := json.Marshal(p)
		if err != nil {
			rows.Close()
			return err
		}
		updated[reqID] = string(b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for reqID, payload := range updated {
		if _, err := tx.Exec(`UPDATE pending_branches SET payload = $2 WHERE req_id = $1`, reqID, payload); err != nil {
			return err
		}
	}
	return nil
}

// hopPos is a parsed interaction id: trunk "<intent>-N" or branch
// "<intent>-P-L-O" (fork position P, letter L, offset O).
type hopPos struct {
	trunk  bool
	n, off int
	letter string
}

func parseHopPos(intentID, id string) (hopPos, bool) {
	rest, ok := strings.CutPrefix(id, intentID+"-")
	if !ok {
		return hopPos{}, false
	}
	parts := strings.Split(rest, "-")
	switch len(parts) {
	case 1:
		n, err := strconv.Atoi(parts[0])
		return hopPos{trunk: true, n: n}, err == nil
	case 3:
		n, e1 := strconv.Atoi(parts[0])
		o, e2 := strconv.Atoi(parts[2])
		return hopPos{n: n, letter: parts[1], off: o}, e1 == nil && e2 == nil
	}
	return hopPos{}, false
}

// hopAncestors lists the ids of the hops id builds on: the trunk before it
// and, for a branch hop, the earlier hops of its branch.
func hopAncestors(intentID, id string) []string {
	p, ok := parseHopPos(intentID, id)
	if !ok {
		return nil
	}
	var out []string
	for i := 1; i < p.n; i++ {
		out = append(out, fmt.Sprintf("%s-%d", intentID, i))
	}
	if !p.trunk {
		for o := 1; o < p.off; o++ {
			out = append(out, fmt.Sprintf("%s-%d-%s-%d", intentID, p.n, p.letter, o))
		}
	}
	return out
}

// collapseLoneBranch returns the relabels that turn the only branch left at a
// fork back into trunk ("<intent>-P-L-O" -> "<intent>-(P+O-1)"), so a
// workflow with one path is always stored as plain trunk.
func collapseLoneBranch(intentID string, ids []string) []RenamedInteractionID {
	letters := map[string]bool{}
	var branch []hopPos
	for _, id := range ids {
		p, ok := parseHopPos(intentID, id)
		if !ok || p.trunk {
			continue
		}
		letters[fmt.Sprintf("%d-%s", p.n, p.letter)] = true
		branch = append(branch, p)
	}
	if len(letters) != 1 {
		return nil
	}
	out := make([]RenamedInteractionID, 0, len(branch))
	for _, p := range branch {
		out = append(out, RenamedInteractionID{
			From: fmt.Sprintf("%s-%d-%s-%d", intentID, p.n, p.letter, p.off),
			To:   fmt.Sprintf("%s-%d", intentID, p.n+p.off-1),
		})
	}
	return out
}

// RollbackPendingBranch is RollbackBranch for the /rubix/v1/signature failure
// path: it looks up which hops belong to reqID (that call is a separate HTTP
// request from the /tx call that inserted them), rolls them back, and removes
// the tracking row. found=false means nothing was ever tracked under reqID.
func (d *DB) RollbackPendingBranch(reqID string) (interactionsDeleted, intentsDeleted int64, found bool, err error) {
	var intentID, payloadJSON string
	err = d.conn.QueryRow(`SELECT intent_id, payload FROM pending_branches WHERE req_id = $1`, reqID).Scan(&intentID, &payloadJSON)
	if err == sql.ErrNoRows {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	var payload pendingBranchPayload
	if err := json.Unmarshal([]byte(payloadJSON), &payload); err != nil {
		return 0, 0, false, err
	}
	interactionsDeleted, intentsDeleted, err = d.RollbackBranch(intentID, payload.InsertedKeys, payload.InsertedIDs)
	if err != nil {
		return 0, 0, false, err
	}
	if err := d.DeletePendingBranch(reqID); err != nil {
		return 0, 0, false, err
	}
	return interactionsDeleted, intentsDeleted, true, nil
}

// toolAgentPair is one (agent, tool) combination touched by interactions
// that are about to be deleted — captured before the delete so
// pruneToolAgentsList can tell afterward whether the pair has any
// interaction left at all.
type toolAgentPair struct {
	agentDID, toolDID string
}

// pruneToolAgentsList drops each pair's agentDID from its tool's agents_list
// once that agent has no interaction with the tool left at all — agents_list
// (populated by AddAgentToToolList as interactions happen) otherwise only
// ever grows, so an agent whose sole interaction with a tool gets deleted
// (a failed /tx rolled back) would stay listed as having contacted it
// forever.
func pruneToolAgentsList(tx *sql.Tx, pairs []toolAgentPair) error {
	for _, p := range pairs {
		var remaining int
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM new_interactions WHERE initiator_did = $1 AND interacted_to_did = $2`,
			p.agentDID, p.toolDID,
		).Scan(&remaining); err != nil {
			return err
		}
		if remaining > 0 {
			continue
		}
		if _, err := tx.Exec(`
			UPDATE new_tools
			SET agents_list = (
				SELECT COALESCE(jsonb_agg(elem), '[]'::jsonb)::text
				FROM jsonb_array_elements_text(COALESCE(NULLIF(agents_list,'')::jsonb, '[]'::jsonb)) AS elem
				WHERE elem <> $2
			)
			WHERE did = $1`,
			p.toolDID, p.agentDID,
		); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) CountInteractionsByAgent(agentDID string) (int, error) {
	var total int
	err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_interactions WHERE initiator_did = $1`, agentDID,
	).Scan(&total)
	return total, err
}

func scanInteractionNewRows(rows *sql.Rows) ([]*InteractionRecord, error) {
	var result []*InteractionRecord
	for rows.Next() {
		r := &InteractionRecord{}
		var threatInt int
		if err := rows.Scan(
			&r.InteractionID,
			&r.From, &r.FromName,
			&r.To, &r.ToName,
			&r.Type, &r.Direction, &threatInt, &r.IntentID, &r.Time, &r.Message,
			&r.Signature, &r.ThreatID, pq.Array(&r.WarningCodes),
		); err != nil {
			return nil, err
		}
		r.Threat = threatInt == 1
		result = append(result, r)
	}
	return result, nil
}

// scanInteractionNewRowsWithTitle is scanInteractionNewRows plus a trailing
// joined threat_codes.title column, for callers that list threats.
func scanInteractionNewRowsWithTitle(rows *sql.Rows) ([]*InteractionRecord, error) {
	var result []*InteractionRecord
	for rows.Next() {
		r := &InteractionRecord{}
		var threatInt int
		if err := rows.Scan(
			&r.InteractionID,
			&r.From, &r.FromName,
			&r.To, &r.ToName,
			&r.Type, &r.Direction, &threatInt, &r.IntentID, &r.Time, &r.Message,
			&r.Signature, &r.ThreatID, pq.Array(&r.WarningCodes),
			&r.ThreatCode, &r.ThreatTitle, &r.ReviewStatus,
		); err != nil {
			return nil, err
		}
		r.Threat = threatInt == 1
		result = append(result, r)
	}
	return result, nil
}

func (d *DB) GetInteractionsByAgent(agentDID string, limit, offset int) ([]*InteractionRecord, error) {
	rows, err := d.conn.Query(`
		SELECT interaction_id,
		       initiator_did, COALESCE(initiator_name, ''),
		       interacted_to_did, COALESCE(interacted_to_name, ''),
		       COALESCE(type, ''), COALESCE(direction, ''), threat, intent_id, time, COALESCE(message, ''),
		       COALESCE(signature, ''), COALESCE(threat_id, ''), warning_codes
		FROM new_interactions
		WHERE initiator_did = $1
		ORDER BY time DESC
		LIMIT $2 OFFSET $3`,
		agentDID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanInteractionNewRows(rows)
}

func (d *DB) GetIntentsByOrg(ctx context.Context, orgID string, filter IntentFilter, limit, offset int) ([]*IntentRecord, error) {
	rows, err := d.conn.QueryContext(ctx, `
		SELECT ni.intent_id, ni.initiator_did,
		       COALESCE(NULLIF(u.name, ''), NULLIF(ag_init.name, ''), NULLIF(ni.initiator_name, ''), ''),
		       COALESCE(ni.organization_id, ''),
		       ni.started_at, ni.ended_at, ni.status, COALESCE(ni.review_status, 'Unreviewed'), ni.threat_detected,
		       COALESCE(ni.flow_type, ''), COALESCE(ni.executor, 'user'), COALESCE(ni.chain_depth, 0),
		       COUNT(i.interaction_id)                                                AS interactions_count,
		       COUNT(DISTINCT CASE WHEN a.did IS NOT NULL THEN i.interacted_to_did END) AS agents_count,
		       COUNT(DISTINCT CASE WHEN t.did IS NOT NULL THEN i.interacted_to_did END) AS tools_count,
		       COALESCE(JSONB_AGG(DISTINCT JSONB_BUILD_OBJECT('did', t.did, 'name', COALESCE(t.name, ''))) FILTER (WHERE t.did IS NOT NULL), '[]') AS apps,
		       SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)                          AS threat_count,
		       MIN(i.time)                                                             AS first_interaction_at,
		       MAX(i.time)                                                             AS last_interaction_at,
		       COALESCE((SELECT message FROM new_interactions
		        WHERE intent_id = ni.intent_id ORDER BY time ASC LIMIT 1), '') AS title
		FROM new_intents ni
		LEFT JOIN user_dids ud ON ud.dids @> ARRAY[ni.initiator_did]
		LEFT JOIN new_org_users u ON u.email = ud.email
		LEFT JOIN new_agents ag_init ON ag_init.did = ni.initiator_did
		LEFT JOIN new_interactions i ON i.intent_id = ni.intent_id
		LEFT JOIN new_agents a ON a.did = i.interacted_to_did
		LEFT JOIN new_tools t ON t.did = i.interacted_to_did
		WHERE ni.organization_id = $1`+filter.sql()+`
		GROUP BY ni.intent_id, u.name, ag_init.name
		ORDER BY ni.started_at DESC
		LIMIT $2 OFFSET $3`,
		orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []*IntentRecord
	for rows.Next() {
		r := &IntentRecord{}
		var endedAt, firstAt, lastAt sql.NullTime
		var threatInt int
		if err := rows.Scan(
			&r.IntentID, &r.InitiatorDID, &r.InitiatorName, &r.OrgID,
			&r.StartedAt, &endedAt, &r.Status, &r.ReviewStatus, &threatInt,
			&r.FlowType, &r.Executor, &r.ChainDepth,
			&r.InteractionsCount, &r.AgentsCount, &r.ToolsCount, &r.Apps, &r.ThreatCount,
			&firstAt, &lastAt, &r.Title,
		); err != nil {
			return nil, err
		}
		r.ThreatDetected = threatInt == 1
		if endedAt.Valid {
			r.EndedAt = &endedAt.Time
		}
		if firstAt.Valid {
			r.FirstInteractionAt = &firstAt.Time
		}
		if lastAt.Valid {
			r.LastInteractionAt = &lastAt.Time
			if firstAt.Valid {
				r.RuntimeSeconds = lastAt.Time.Sub(firstAt.Time).Seconds()
			}
		}
		result = append(result, r)
	}
	return result, nil
}

func (d *DB) CountAgentIntents(agentDID, orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(`
		SELECT COUNT(DISTINCT ni.intent_id)
		FROM new_intents ni
		JOIN new_interactions i ON i.intent_id = ni.intent_id
		WHERE i.initiator_did = $1 AND ni.organization_id = $2`,
		agentDID, orgID,
	).Scan(&total)
	return total, err
}

// GetAgentIntents lists the intents the agent took part in (as initiator of at
// least one interaction). The per-intent counts cover the whole intent, the
// same as the org and user intent lists, so the numbers match across pages.
func (d *DB) GetAgentIntents(agentDID, orgID string, limit, offset int) ([]*IntentRecord, error) {
	rows, err := d.conn.Query(`
		SELECT ni.intent_id, ni.initiator_did,
		       COALESCE(NULLIF(u.name, ''), NULLIF(ag_init.name, ''), NULLIF(ni.initiator_name, ''), ''),
		       COALESCE(ni.organization_id, ''),
		       ni.started_at, ni.ended_at, ni.status, COALESCE(ni.review_status, 'Unreviewed'), ni.threat_detected,
		       COALESCE(ni.flow_type, ''), COALESCE(ni.executor, 'user'), COALESCE(ni.chain_depth, 0),
		       COUNT(i.interaction_id)                                                  AS interactions_count,
		       COUNT(DISTINCT CASE WHEN a.did IS NOT NULL THEN i.interacted_to_did END) AS agents_count,
		       COUNT(DISTINCT CASE WHEN t.did IS NOT NULL THEN i.interacted_to_did END) AS tools_count,
		       COALESCE(JSONB_AGG(DISTINCT JSONB_BUILD_OBJECT('did', t.did, 'name', COALESCE(t.name, ''))) FILTER (WHERE t.did IS NOT NULL), '[]') AS apps,
		       SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)                           AS threat_count,
		       MIN(i.time)                                                               AS first_interaction_at,
		       MAX(i.time)                                                               AS last_interaction_at,
		       COALESCE((SELECT message FROM new_interactions
		        WHERE intent_id = ni.intent_id ORDER BY time ASC LIMIT 1), '') AS title
		FROM new_intents ni
		LEFT JOIN user_dids ud ON ud.dids @> ARRAY[ni.initiator_did]
		LEFT JOIN new_org_users u ON u.email = ud.email
		LEFT JOIN new_agents ag_init ON ag_init.did = ni.initiator_did
		LEFT JOIN new_interactions i ON i.intent_id = ni.intent_id
		LEFT JOIN new_agents a ON a.did = i.interacted_to_did
		LEFT JOIN new_tools t ON t.did = i.interacted_to_did
		WHERE ni.organization_id = $2
		  AND EXISTS (SELECT 1 FROM new_interactions ai
		              WHERE ai.intent_id = ni.intent_id AND ai.initiator_did = $1)
		GROUP BY ni.intent_id, u.name, ag_init.name
		ORDER BY ni.started_at DESC
		LIMIT $3 OFFSET $4`,
		agentDID, orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []*IntentRecord
	for rows.Next() {
		r := &IntentRecord{}
		var endedAt, firstAt, lastAt sql.NullTime
		var threatInt int
		if err := rows.Scan(
			&r.IntentID, &r.InitiatorDID, &r.InitiatorName, &r.OrgID,
			&r.StartedAt, &endedAt, &r.Status, &r.ReviewStatus, &threatInt,
			&r.FlowType, &r.Executor, &r.ChainDepth,
			&r.InteractionsCount, &r.AgentsCount, &r.ToolsCount, &r.Apps, &r.ThreatCount,
			&firstAt, &lastAt, &r.Title,
		); err != nil {
			return nil, err
		}
		r.ThreatDetected = threatInt == 1
		if endedAt.Valid {
			r.EndedAt = &endedAt.Time
		}
		if firstAt.Valid {
			r.FirstInteractionAt = &firstAt.Time
		}
		if lastAt.Valid {
			r.LastInteractionAt = &lastAt.Time
			if firstAt.Valid {
				r.RuntimeSeconds = lastAt.Time.Sub(firstAt.Time).Seconds()
			}
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

// GetAgentInteractedApps returns the distinct tools (from the new_tools table) that the
// agent has interacted with — either as initiator or recipient in new_interactions.
func (d *DB) GetAgentInteractedApps(agentDID string) ([]string, error) {
	rows, err := d.conn.Query(`
		SELECT DISTINCT a.name
		FROM new_tools a
		WHERE a.did IN (
			SELECT interacted_to_did FROM new_interactions WHERE initiator_did = $1
			UNION
			SELECT initiator_did FROM new_interactions WHERE interacted_to_did = $1
		)
		ORDER BY a.name ASC`,
		agentDID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, nil
}

func (d *DB) GetAgentInfo(agentDID string) (*AgentDetailRecord, error) {
	r := &AgentDetailRecord{}
	err := d.conn.QueryRow(`
		SELECT
			a.did,
			COALESCE(NULLIF(a.name, ''), ''),
			COALESCE(a.created_at, NOW()),
			COALESCE(a.deployer_did, ''),
			COALESCE(a.policy, ''),
			COUNT(i.interaction_id)                                              AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)                       AS total_threats,
			CASE
				WHEN COUNT(i.interaction_id) = 0 THEN 100.0
				ELSE ROUND(CAST(
					(1.0 - SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END) * 1.0
					/ COUNT(i.interaction_id)) * 100 AS NUMERIC), 2)
			END                                                                  AS score,
			a.revoked
		FROM new_agents a
		LEFT JOIN new_interactions i ON i.initiator_did = a.did
		WHERE a.did = $1
		GROUP BY a.did, a.name, a.created_at, a.deployer_did, a.policy, a.revoked`,
		agentDID,
	).Scan(&r.AgentDID, &r.AgentName, &r.CreatedAt, &r.DeployerDID, &r.Policy,
		&r.TotalInteractions, &r.TotalThreats, &r.Score, &r.Revoked)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (d *DB) GetIntentInfo(intentID string) (*IntentRecord, error) {
	r := &IntentRecord{}
	var endedAt, firstAt, lastAt sql.NullTime
	var orgID sql.NullString
	var threatInt int
	err := d.conn.QueryRow(`
		SELECT ni.intent_id, ni.initiator_did,
		       COALESCE(NULLIF(u.name, ''), NULLIF(ag_init.name, ''), NULLIF(ni.initiator_name, ''), ''),
		       COALESCE(ni.organization_id, ''),
		       ni.started_at, ni.ended_at, ni.status, COALESCE(ni.review_status, 'Unreviewed'), ni.threat_detected,
		       COALESCE(ni.flow_type, ''), COALESCE(ni.executor, 'user'), COALESCE(ni.chain_depth, 0),
		       COUNT(i.interaction_id)                                                AS interactions_count,
		       COUNT(DISTINCT CASE WHEN a.did IS NOT NULL THEN i.interacted_to_did END) AS agents_count,
		       COUNT(DISTINCT CASE WHEN t.did IS NOT NULL THEN i.interacted_to_did END) AS tools_count,
		       COALESCE(JSONB_AGG(DISTINCT JSONB_BUILD_OBJECT('did', t.did, 'name', COALESCE(t.name, ''))) FILTER (WHERE t.did IS NOT NULL), '[]') AS apps,
		       MIN(i.time)                                                             AS first_interaction_at,
		       MAX(i.time)                                                             AS last_interaction_at
		FROM new_intents ni
		LEFT JOIN user_dids ud ON ud.dids @> ARRAY[ni.initiator_did]
		LEFT JOIN new_org_users u ON u.email = ud.email
		LEFT JOIN new_agents ag_init ON ag_init.did = ni.initiator_did
		LEFT JOIN new_interactions i ON i.intent_id = ni.intent_id
		LEFT JOIN new_agents a ON a.did = i.interacted_to_did
		LEFT JOIN new_tools t ON t.did = i.interacted_to_did
		WHERE ni.intent_id = $1
		GROUP BY ni.intent_id, u.name, ag_init.name`, intentID,
	).Scan(
		&r.IntentID, &r.InitiatorDID, &r.InitiatorName, &orgID,
		&r.StartedAt, &endedAt, &r.Status, &r.ReviewStatus, &threatInt,
		&r.FlowType, &r.Executor, &r.ChainDepth,
		&r.InteractionsCount, &r.AgentsCount, &r.ToolsCount, &r.Apps,
		&firstAt, &lastAt,
	)
	if err != nil {
		return nil, err
	}
	r.OrgID = orgID.String
	r.ThreatDetected = threatInt == 1
	if endedAt.Valid {
		r.EndedAt = &endedAt.Time
	}
	if firstAt.Valid {
		r.FirstInteractionAt = &firstAt.Time
	}
	if lastAt.Valid {
		r.LastInteractionAt = &lastAt.Time
		if firstAt.Valid {
			r.RuntimeSeconds = lastAt.Time.Sub(firstAt.Time).Seconds()
		}
	}
	return r, nil
}

// CountUnacknowledgedThreatIntentsByOrg counts the org's threat intents
// (threat_detected = 1) whose review_status is anything other than
// Acknowledged. Clean intents never count, whatever their review_status.
func (d *DB) CountUnacknowledgedThreatIntentsByOrg(orgID string) (int, error) {
	var n int
	err := d.conn.QueryRow(`
		SELECT COUNT(*) FROM new_intents
		WHERE organization_id = $1
		  AND threat_detected = 1
		  AND COALESCE(review_status, 'Unreviewed') <> 'Acknowledged'`,
		orgID,
	).Scan(&n)
	return n, err
}

// CountUnacknowledgedThreatIntentsByUser is the user-scoped variant of
// CountUnacknowledgedThreatIntentsByOrg, limited to the intents the user can see.
func (d *DB) CountUnacknowledgedThreatIntentsByUser(userDID, orgID string) (int, error) {
	var n int
	err := d.conn.QueryRow(userScopeIntentsCTE+`
		SELECT COUNT(*) FROM new_intents ni
		WHERE ni.intent_id IN (SELECT intent_id FROM user_intents)
		  AND ni.threat_detected = 1
		  AND COALESCE(ni.review_status, 'Unreviewed') <> 'Acknowledged'`,
		userDID, orgID,
	).Scan(&n)
	return n, err
}

// UpdateIntentReviewStatus sets the human-triage review_status (Unreviewed /
// Acknowledged / Flagged) for an intent, scoped to the caller's org so one
// org can't touch another's intents. Returns sql.ErrNoRows if no row matched
// (bad intentID or org mismatch).
func (d *DB) UpdateIntentReviewStatus(intentID, orgID, status string) error {
	res, err := d.conn.Exec(
		`UPDATE new_intents SET review_status = $1 WHERE intent_id = $2 AND organization_id = $3`,
		status, intentID, orgID,
	)
	if err != nil {
		return err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (d *DB) GetInteractionsByIntent(intentID string) ([]*InteractionRecord, error) {
	rows, err := d.conn.Query(`
		SELECT interaction_id,
		       initiator_did, COALESCE(initiator_name, ''),
		       interacted_to_did, COALESCE(interacted_to_name, ''),
		       COALESCE(type, ''), COALESCE(direction, ''), threat, intent_id, time, COALESCE(message, ''),
		       COALESCE(signature, ''), COALESCE(threat_id, ''), warning_codes
		FROM new_interactions WHERE intent_id = $1 ORDER BY time ASC`,
		intentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanInteractionNewRows(rows)
}

// GetInteractionRawDataByIntent returns each interaction's stored raw
// envelope JSON for the given intent, keyed by interaction_id. Kept separate
// from GetInteractionsByIntent so scanInteractionNewRows (shared by every
// interaction list query) doesn't drag the raw payload along everywhere.
func (d *DB) GetInteractionRawDataByIntent(intentID string) (map[string]json.RawMessage, error) {
	rows, err := d.conn.Query(
		`SELECT interaction_id, COALESCE(raw_data, '{}') FROM new_interactions WHERE intent_id = $1`,
		intentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]json.RawMessage{}
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		result[id] = json.RawMessage(raw)
	}
	return result, rows.Err()
}

func (d *DB) GetToolByNameOrDID(query, orgID string) (*ToolRecord, error) {
	r := &ToolRecord{}
	var lastAt sql.NullTime
	err := d.conn.QueryRow(`
		SELECT
			t.did,
			t.name,
			COUNT(i.interaction_id)                                                     AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)                              AS total_threats,
			COUNT(DISTINCT i.intent_id)                                                 AS total_intents,
			COUNT(DISTINCT a.did)                                                       AS total_agents,
			CASE
				WHEN COUNT(i.interaction_id) = 0 THEN 100.0
				ELSE ROUND(CAST(
					(1.0 - SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END) * 1.0
					/ COUNT(i.interaction_id)) * 100 AS NUMERIC), 2)
			END AS score,
			MAX(i.time) AS last_interacted_at
		FROM new_tools t
		-- Count the tool's traffic whichever side of the interaction it's on
		-- (interacted_to_did for tool-called-by-agent, initiator_did for the
		-- rarer tool-initiates-a-response direction).
		LEFT JOIN new_interactions i
		       ON (i.interacted_to_did = t.did OR i.initiator_did = t.did)
		      AND i.organization_id = $1
		-- The "other party" on that interaction — whichever side isn't this tool.
		LEFT JOIN new_agents a
		       ON a.did = CASE WHEN i.interacted_to_did = t.did THEN i.initiator_did ELSE i.interacted_to_did END
		WHERE t.organization_id = $1
		  AND (t.did = $2 OR t.name = $2)
		GROUP BY t.did, t.name
		LIMIT 1`,
		orgID, query,
	).Scan(&r.DID, &r.Name, &r.TotalInteractions, &r.TotalThreats, &r.TotalIntents, &r.TotalAgents, &r.Score, &lastAt)
	if err != nil {
		return nil, err
	}
	if lastAt.Valid {
		r.LastInteractedAt = &lastAt.Time
	}
	return r, nil
}

func (d *DB) CountIntentsByTool(toolDID, orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(`
		SELECT COUNT(DISTINCT ni.intent_id)
		FROM new_intents ni
		JOIN new_interactions i ON i.intent_id = ni.intent_id
		WHERE i.interacted_to_did = $1 AND ni.organization_id = $2`,
		toolDID, orgID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetIntentsByTool(toolDID, orgID string, limit, offset int) ([]*IntentRecord, error) {
	rows, err := d.conn.Query(`
		SELECT ni.intent_id, ni.initiator_did,
		       COALESCE(NULLIF(u.name, ''), NULLIF(ag_init.name, ''), NULLIF(ni.initiator_name, ''), ''),
		       COALESCE(ni.organization_id, ''),
		       ni.started_at, ni.ended_at, ni.status, ni.threat_detected,
		       COALESCE(ni.flow_type, ''), COALESCE(ni.executor, 'user'), COALESCE(ni.chain_depth, 0),
		       COUNT(ix.interaction_id)                                                 AS interactions_count,
		       COUNT(DISTINCT CASE WHEN a.did IS NOT NULL THEN ix.interacted_to_did END) AS agents_count,
		       COUNT(DISTINCT CASE WHEN t.did IS NOT NULL THEN ix.interacted_to_did END) AS tools_count,
		       COALESCE(JSONB_AGG(DISTINCT JSONB_BUILD_OBJECT('did', t.did, 'name', COALESCE(t.name, ''))) FILTER (WHERE t.did IS NOT NULL), '[]') AS apps,
		       SUM(CASE WHEN ix.threat = 1 THEN 1 ELSE 0 END)                           AS threat_count,
		       MIN(ix.time)                                                              AS first_interaction_at,
		       MAX(ix.time)                                                              AS last_interaction_at,
		       COALESCE((SELECT message FROM new_interactions
		        WHERE intent_id = ni.intent_id ORDER BY time ASC LIMIT 1), '') AS title
		FROM new_intents ni
		LEFT JOIN user_dids ud ON ud.dids @> ARRAY[ni.initiator_did]
		LEFT JOIN new_org_users u ON u.email = ud.email
		LEFT JOIN new_agents ag_init ON ag_init.did = ni.initiator_did
		LEFT JOIN new_interactions ix ON ix.intent_id = ni.intent_id
		LEFT JOIN new_agents a ON a.did = ix.interacted_to_did
		LEFT JOIN new_tools t ON t.did = ix.interacted_to_did
		WHERE ni.organization_id = $2
		  -- EXISTS, not a JOIN: joining the tool's hops multiplied every
		  -- aggregate by how many times the intent called this tool.
		  AND EXISTS (SELECT 1 FROM new_interactions tool_ix
		              WHERE tool_ix.intent_id = ni.intent_id AND tool_ix.interacted_to_did = $1)
		GROUP BY ni.intent_id, u.name, ag_init.name
		ORDER BY ni.started_at DESC
		LIMIT $3 OFFSET $4`,
		toolDID, orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []*IntentRecord
	for rows.Next() {
		r := &IntentRecord{}
		var endedAt, firstAt, lastAt sql.NullTime
		var threatInt int
		if err := rows.Scan(
			&r.IntentID, &r.InitiatorDID, &r.InitiatorName, &r.OrgID,
			&r.StartedAt, &endedAt, &r.Status, &threatInt,
			&r.FlowType, &r.Executor, &r.ChainDepth,
			&r.InteractionsCount, &r.AgentsCount, &r.ToolsCount, &r.Apps, &r.ThreatCount,
			&firstAt, &lastAt, &r.Title,
		); err != nil {
			return nil, err
		}
		r.ThreatDetected = threatInt == 1
		if endedAt.Valid {
			r.EndedAt = &endedAt.Time
		}
		if firstAt.Valid {
			r.FirstInteractionAt = &firstAt.Time
		}
		if lastAt.Valid {
			r.LastInteractionAt = &lastAt.Time
			if firstAt.Valid {
				r.RuntimeSeconds = lastAt.Time.Sub(firstAt.Time).Seconds()
			}
		}
		result = append(result, r)
	}
	return result, nil
}

// StoreNewTool inserts a tool; a tool whose DID is already stored is left as is.
func (d *DB) StoreNewTool(did, name, orgID string) error {
	_, err := d.conn.Exec(
		`INSERT INTO new_tools (did, name, organization_id) VALUES ($1, $2, $3) ON CONFLICT (did) DO NOTHING`,
		did, name, orgID,
	)
	return err
}

// AddAgentToToolList records that agentDID has contacted tool toolDID, adding
// it to the tool's agents_list if not already present. Done as a single
// atomic UPDATE (cast the TEXT column to jsonb, append, de-dupe, cast back)
// rather than read-modify-write in Go, since multiple intents touching the
// same tool concurrently would otherwise race and drop updates.
func (d *DB) AddAgentToToolList(toolDID, agentDID string) error {
	_, err := d.conn.Exec(`
		UPDATE new_tools
		SET agents_list = (
			SELECT COALESCE(jsonb_agg(DISTINCT elem), '[]'::jsonb)::text
			FROM jsonb_array_elements_text(
				COALESCE(NULLIF(agents_list, '')::jsonb, '[]'::jsonb) || to_jsonb($2::text)
			) AS elem
		)
		WHERE did = $1`,
		toolDID, agentDID,
	)
	return err
}

// GetToolAgentsList returns the tool's name and its de-duplicated list of
// contacted agent DIDs (agents_list), scoped to orgID.
func (d *DB) GetToolAgentsList(toolDID, orgID string) (name string, agents []string, err error) {
	var agentsJSON string
	err = d.conn.QueryRow(
		`SELECT name, COALESCE(agents_list, '[]') FROM new_tools WHERE did = $1 AND organization_id = $2`,
		toolDID, orgID,
	).Scan(&name, &agentsJSON)
	if err != nil {
		return "", nil, err
	}
	_ = json.Unmarshal([]byte(agentsJSON), &agents)
	return name, agents, nil
}

func (d *DB) CountToolsByOrg(orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(`
		SELECT COUNT(DISTINCT t.did) FROM new_tools t
		INNER JOIN new_interactions i
		        ON (i.interacted_to_did = t.did OR i.initiator_did = t.did)
		       AND i.organization_id = $1`,
		orgID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetToolsByOrg(orgID string, limit, offset int) ([]*ToolRecord, error) {
	rows, err := d.conn.Query(`
		SELECT
			t.did,
			t.name,
			COUNT(i.interaction_id)                                                     AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)                              AS total_threats,
			COUNT(DISTINCT i.intent_id)                                                 AS total_intents,
			COUNT(DISTINCT a.did)                                                       AS total_agents,
			CASE
				WHEN COUNT(i.interaction_id) = 0 THEN 100.0
				ELSE ROUND(CAST(
					(1.0 - SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END) * 1.0
					/ COUNT(i.interaction_id)) * 100 AS NUMERIC), 2)
			END                                                                         AS score
		FROM new_tools t
		INNER JOIN new_interactions i
		        ON (i.interacted_to_did = t.did OR i.initiator_did = t.did)
		       AND i.organization_id = $1
		LEFT JOIN new_agents a
		       ON a.did = CASE WHEN i.interacted_to_did = t.did THEN i.initiator_did ELSE i.interacted_to_did END
		GROUP BY t.did, t.name
		ORDER BY total_interactions DESC
		LIMIT $2 OFFSET $3`,
		orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanToolRows(rows)
}

func (d *DB) GetToolInfo(toolDID, orgID string) (*ToolRecord, error) {
	r := &ToolRecord{}
	err := d.conn.QueryRow(`
		SELECT
			t.did,
			t.name,
			COUNT(i.interaction_id)                                                     AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)                              AS total_threats,
			COUNT(DISTINCT i.intent_id)                                                 AS total_intents,
			COUNT(DISTINCT CASE WHEN a.did IS NOT NULL THEN i.initiator_did END)        AS total_agents,
			CASE
				WHEN COUNT(i.interaction_id) = 0 THEN 100.0
				ELSE ROUND(CAST(
					(1.0 - SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END) * 1.0
					/ COUNT(i.interaction_id)) * 100 AS NUMERIC), 2)
			END                                                                         AS score
		FROM new_tools t
		LEFT JOIN new_interactions i ON i.interacted_to_did = t.did AND i.organization_id = $1
		LEFT JOIN new_agents a ON a.did = i.initiator_did
		WHERE t.did = $2
		GROUP BY t.did, t.name`,
		orgID, toolDID,
	).Scan(&r.DID, &r.Name, &r.TotalInteractions, &r.TotalThreats, &r.TotalIntents, &r.TotalAgents, &r.Score)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// CountInteractionsByTool counts the tool's interactions in both directions
// (called by an agent, or responding as initiator), matching the
// totalInteractions that GetToolByNameOrDID and GetToolsByOrg report.
func (d *DB) CountInteractionsByTool(toolDID, orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(`
		SELECT COUNT(*) FROM new_interactions
		WHERE (interacted_to_did = $1 OR initiator_did = $1) AND organization_id = $2`,
		toolDID, orgID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetInteractionsByTool(toolDID, orgID string, limit, offset int) ([]*InteractionRecord, error) {
	rows, err := d.conn.Query(`
		SELECT interaction_id,
		       initiator_did, COALESCE(initiator_name, ''),
		       interacted_to_did, COALESCE(interacted_to_name, ''),
		       COALESCE(type, ''), COALESCE(direction, ''), threat, intent_id, time, COALESCE(message, ''),
		       COALESCE(signature, ''), COALESCE(threat_id, ''), warning_codes
		FROM new_interactions
		WHERE (interacted_to_did = $1 OR initiator_did = $1) AND organization_id = $2
		ORDER BY time DESC
		LIMIT $3 OFFSET $4`,
		toolDID, orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanInteractionNewRows(rows)
}

func scanToolRows(rows *sql.Rows) ([]*ToolRecord, error) {
	var result []*ToolRecord
	for rows.Next() {
		r := &ToolRecord{}
		if err := rows.Scan(&r.DID, &r.Name, &r.TotalInteractions, &r.TotalThreats, &r.TotalIntents, &r.TotalAgents, &r.Score); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}

func (d *DB) UpdateUserPassword(email, passwordHash string) error {
	res, err := d.conn.Exec(
		`UPDATE new_org_users SET password = $1 WHERE email = $2`, passwordHash, email,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("no user found with email %s", email)
	}
	return nil
}

// UpdateAdminEmail changes the email of the admin identified by did (admin
// rows may have an empty email, so email can't identify them).
func (d *DB) UpdateAdminEmail(did, newEmail string) error {
	var exists bool
	d.conn.QueryRow(`SELECT EXISTS(SELECT 1 FROM new_admins WHERE email = $1)`, newEmail).Scan(&exists)
	if exists {
		return fmt.Errorf("email already in use")
	}
	res, err := d.conn.Exec(`UPDATE new_admins SET email = $1 WHERE did = $2`, newEmail, did)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

// InteractionSeriesBucket holds safe and threat counts for one time bucket.
type InteractionSeriesBucket struct {
	Safe    int
	Threats int
}

// GetInteractionSeries returns bucketed interaction counts for an org.
// For range "24h": 24 hourly buckets, index 0 = 23 hours ago, index 23 = current hour.
// For range "7d":  7 daily buckets,  index 0 = 6 days ago,    index 6 = today.
func (d *DB) GetInteractionSeries(orgID, rangeParam string) ([]InteractionSeriesBucket, error) {
	now := time.Now().UTC()

	var buckets []InteractionSeriesBucket
	var query string
	var args []any

	if rangeParam == "7d" {
		buckets = make([]InteractionSeriesBucket, 7)
		// bucket index = days ago from today (0 = oldest = 6 days ago, 6 = today)
		query = `
			SELECT
				CAST(FLOOR(EXTRACT(EPOCH FROM ($1::timestamptz - time)) / 86400) AS INT) AS bucket,
				SUM(CASE WHEN threat = 0 THEN 1 ELSE 0 END),
				SUM(CASE WHEN threat = 1 THEN 1 ELSE 0 END)
			FROM new_interactions
			WHERE organization_id = $2
			  AND time >= $1::timestamptz - INTERVAL '7 days'
			  AND time <  $1::timestamptz + INTERVAL '1 day'
			GROUP BY bucket`
		args = []any{now, orgID}
	} else {
		// default: 24h
		buckets = make([]InteractionSeriesBucket, 24)
		query = `
			SELECT
				CAST(FLOOR(EXTRACT(EPOCH FROM ($1::timestamptz - time)) / 3600) AS INT) AS bucket,
				SUM(CASE WHEN threat = 0 THEN 1 ELSE 0 END),
				SUM(CASE WHEN threat = 1 THEN 1 ELSE 0 END)
			FROM new_interactions
			WHERE organization_id = $2
			  AND time >= $1::timestamptz - INTERVAL '24 hours'
			GROUP BY bucket`
		args = []any{now, orgID}
	}

	rows, err := d.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	size := len(buckets)
	for rows.Next() {
		var daysOrHoursAgo, safe, threats int
		if err := rows.Scan(&daysOrHoursAgo, &safe, &threats); err != nil {
			continue
		}
		// daysOrHoursAgo=0 means current bucket → last index; invert to get ascending order
		idx := size - 1 - daysOrHoursAgo
		if idx >= 0 && idx < size {
			buckets[idx].Safe = safe
			buckets[idx].Threats = threats
		}
	}
	return buckets, rows.Err()
}

type AgentsAppsMetrics struct {
	TopAgents         []*AgentVolumeRecord
	TopApps           []*ToolRecord
	TotalInteractions int
	TotalThreats      int
	TotalAgents       int
	TotalApps         int
	AvgReliability    float64
}

func (d *DB) GetAgentsAppsMetrics(orgID string) (*AgentsAppsMetrics, error) {
	out := &AgentsAppsMetrics{}

	// Top 5 agents by interaction volume.
	agentRows, err := d.GetTopAgentsByOrg(orgID, 5, 0)
	if err != nil {
		return nil, err
	}
	out.TopAgents = agentRows

	// Top 5 apps by interaction volume.
	appRows, err := d.GetToolsByOrg(orgID, 5, 0)
	if err != nil {
		return nil, err
	}
	out.TopApps = appRows

	// Aggregate counts.
	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_interactions WHERE organization_id = $1`, orgID,
	).Scan(&out.TotalInteractions); err != nil {
		return nil, err
	}
	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_interactions WHERE organization_id = $1 AND threat = 1`, orgID,
	).Scan(&out.TotalThreats); err != nil {
		return nil, err
	}
	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_agents WHERE organization_id = $1`, orgID,
	).Scan(&out.TotalAgents); err != nil {
		return nil, err
	}
	if err := d.conn.QueryRow(
		`SELECT COUNT(DISTINCT t.did) FROM new_tools t
		 INNER JOIN new_interactions i
		         ON (i.interacted_to_did = t.did OR i.initiator_did = t.did)
		        AND i.organization_id = $1`,
		orgID,
	).Scan(&out.TotalApps); err != nil {
		return nil, err
	}

	// Average reliability across all agents: AVG(1 - threats/interactions) * 100.
	// Agents with zero interactions are treated as 100% reliable.
	if err := d.conn.QueryRow(`
		SELECT COALESCE(AVG(
			CASE
				WHEN total_interactions = 0 THEN 100.0
				ELSE ROUND(CAST((1.0 - total_threats * 1.0 / total_interactions) * 100 AS NUMERIC), 2)
			END
		), 100.0)
		FROM (
			SELECT
				COUNT(i.interaction_id)                        AS total_interactions,
				SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END) AS total_threats
			FROM new_agents a
			LEFT JOIN new_interactions i
			       ON i.initiator_did = a.did AND i.organization_id = $1
			WHERE a.organization_id = $1
			GROUP BY a.did
		) agent_stats`,
		orgID,
	).Scan(&out.AvgReliability); err != nil {
		return nil, err
	}

	return out, nil
}

// GetAgentsAppsMetricsByUser is the non-admin counterpart of GetAgentsAppsMetrics
// — every count is scoped to interactions the user (or one of the agents they
// deployed / were granted access to, via user_agents) actually took part in,
// instead of the whole org's totals.
func (d *DB) GetAgentsAppsMetricsByUser(userDID, orgID string) (*AgentsAppsMetrics, error) {
	out := &AgentsAppsMetrics{}

	// Top 5 of the user's own agents by interaction volume.
	agentRows, err := d.GetTopAgentsByUser(userDID, orgID, 5, 0)
	if err != nil {
		return nil, err
	}
	out.TopAgents = agentRows

	// Top 5 apps the user (or their agents) actually interacted with.
	appRows, err := d.getToolsByUser(userDID, orgID, 5, 0)
	if err != nil {
		return nil, err
	}
	out.TopApps = appRows

	if err := d.conn.QueryRow(userScopeIntentsCTE+`
		SELECT COUNT(*) FROM new_interactions i
		WHERE i.organization_id = $2
		  AND (
		      i.initiator_did IN (SELECT user_did_set($1))
		      OR i.initiator_did IN (SELECT did FROM user_agents)
		      OR i.interacted_to_did IN (SELECT did FROM user_agents)
		  )`,
		userDID, orgID,
	).Scan(&out.TotalInteractions); err != nil {
		return nil, err
	}
	if err := d.conn.QueryRow(userScopeIntentsCTE+`
		SELECT COUNT(*) FROM new_interactions i
		WHERE i.organization_id = $2 AND i.threat = 1
		  AND (
		      i.initiator_did IN (SELECT user_did_set($1))
		      OR i.initiator_did IN (SELECT did FROM user_agents)
		      OR i.interacted_to_did IN (SELECT did FROM user_agents)
		  )`,
		userDID, orgID,
	).Scan(&out.TotalThreats); err != nil {
		return nil, err
	}
	if err := d.conn.QueryRow(
		`SELECT COUNT(*) FROM new_agents WHERE did IN (SELECT user_visible_agents($1))`, userDID,
	).Scan(&out.TotalAgents); err != nil {
		return nil, err
	}
	if err := d.conn.QueryRow(userScopeIntentsCTE+`
		SELECT COUNT(DISTINCT t.did) FROM new_tools t
		INNER JOIN new_interactions i
		        ON (i.interacted_to_did = t.did OR i.initiator_did = t.did)
		       AND i.organization_id = $2
		WHERE (
		    i.initiator_did IN (SELECT user_did_set($1))
		    OR i.initiator_did IN (SELECT did FROM user_agents)
		    OR i.interacted_to_did IN (SELECT did FROM user_agents)
		)`,
		userDID, orgID,
	).Scan(&out.TotalApps); err != nil {
		return nil, err
	}

	// Average reliability across just the user's own agents.
	if err := d.conn.QueryRow(`
		SELECT COALESCE(AVG(
			CASE
				WHEN total_interactions = 0 THEN 100.0
				ELSE ROUND(CAST((1.0 - total_threats * 1.0 / total_interactions) * 100 AS NUMERIC), 2)
			END
		), 100.0)
		FROM (
			SELECT
				COUNT(i.interaction_id)                        AS total_interactions,
				SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END) AS total_threats
			FROM new_agents a
			LEFT JOIN new_interactions i
			       ON i.initiator_did = a.did AND i.organization_id = $2
			WHERE a.did IN (SELECT user_visible_agents($1))
			GROUP BY a.did
		) agent_stats`,
		userDID, orgID,
	).Scan(&out.AvgReliability); err != nil {
		return nil, err
	}

	return out, nil
}

// getToolsByUser scopes GetToolsByOrg down to just the apps the user (or one
// of their agents, via user_agents) actually interacted with. Expects
// userScopeIntentsCTE to already be prefixed onto the query by the caller.
func (d *DB) getToolsByUser(userDID, orgID string, limit, offset int) ([]*ToolRecord, error) {
	rows, err := d.conn.Query(userScopeIntentsCTE+`
		SELECT
			t.did,
			t.name,
			COUNT(i.interaction_id)                                                     AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END)                              AS total_threats,
			COUNT(DISTINCT i.intent_id)                                                 AS total_intents,
			COUNT(DISTINCT a.did)                                                       AS total_agents,
			CASE
				WHEN COUNT(i.interaction_id) = 0 THEN 100.0
				ELSE ROUND(CAST(
					(1.0 - SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END) * 1.0
					/ COUNT(i.interaction_id)) * 100 AS NUMERIC), 2)
			END                                                                         AS score
		FROM new_tools t
		INNER JOIN new_interactions i
		        ON (i.interacted_to_did = t.did OR i.initiator_did = t.did)
		       AND i.organization_id = $2
		LEFT JOIN new_agents a
		       ON a.did = CASE WHEN i.interacted_to_did = t.did THEN i.initiator_did ELSE i.interacted_to_did END
		WHERE (
		    i.initiator_did IN (SELECT user_did_set($1))
		    OR i.initiator_did IN (SELECT did FROM user_agents)
		    OR i.interacted_to_did IN (SELECT did FROM user_agents)
		)
		GROUP BY t.did, t.name
		ORDER BY total_interactions DESC
		LIMIT $3 OFFSET $4`,
		userDID, orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanToolRows(rows)
}

func (d *DB) Search(q, orgID string, scope Scope) (*SearchResults, error) {
	out := &SearchResults{
		Agents:  []SearchAgentResult{},
		Apps:    []SearchAppResult{},
		Intents: []SearchIntentResult{},
	}
	pattern := "%" + q + "%"

	// Agents — match name or DID, scoped to org and to what the caller may see.
	agentRows, err := d.conn.Query(`
		SELECT did, COALESCE(name,''), organization_id
		FROM new_agents
		WHERE organization_id = $1
		  AND (name ILIKE $2 OR did ILIKE $2)
		  AND ($3::bool OR did IN (SELECT user_visible_agents($4)))
		ORDER BY name ASC
		LIMIT 20`,
		orgID, pattern, scope.AllOrg, scope.UserDID,
	)
	if err != nil {
		return nil, err
	}
	defer agentRows.Close()
	for agentRows.Next() {
		var r SearchAgentResult
		if err := agentRows.Scan(&r.DID, &r.Name, &r.OrgID); err != nil {
			return nil, err
		}
		out.Agents = append(out.Agents, r)
	}

	// Apps/tools — match name, scoped to org.
	appRows, err := d.conn.Query(`
		SELECT did, COALESCE(name,'')
		FROM new_tools
		WHERE organization_id = $1
		  AND name ILIKE $2
		ORDER BY name ASC
		LIMIT 20`,
		orgID, pattern,
	)
	if err != nil {
		return nil, err
	}
	defer appRows.Close()
	for appRows.Next() {
		var r SearchAppResult
		if err := appRows.Scan(&r.DID, &r.Name); err != nil {
			return nil, err
		}
		out.Apps = append(out.Apps, r)
	}

	// Intents — exact match on intent_id, scoped to org.
	intentRows, err := d.conn.Query(`
		SELECT intent_id, COALESCE(flow_type,''), COALESCE(status,''), threat_detected, started_at
		FROM new_intents
		WHERE organization_id = $1
		  AND intent_id = $2
		  AND ($3::bool OR intent_id IN (SELECT user_intent_ids($4)))
		LIMIT 5`,
		orgID, q, scope.AllOrg, scope.UserDID,
	)
	if err != nil {
		return nil, err
	}
	defer intentRows.Close()
	for intentRows.Next() {
		var r SearchIntentResult
		var threatInt int
		if err := intentRows.Scan(&r.IntentID, &r.FlowType, &r.Status, &threatInt, &r.StartedAt); err != nil {
			return nil, err
		}
		r.ThreatDetected = threatInt == 1
		out.Intents = append(out.Intents, r)
	}

	return out, nil
}

// ownerAgentFilter is the SQL fragment that resolves which agents a user "owns".
// Bind: $1 = userDID, $2 = orgID (empty: any org).
const ownerAgentFilter = `
    ($2 = '' OR a.organization_id = $2)
    AND (
        a.deployer_did IN (SELECT user_did_set($1))
        OR a.did IN (
            SELECT agent_did FROM new_requests
            WHERE creator_did IN (SELECT user_did_set($1)) AND request_type = 'deploy_agent' AND status = 'approved'
        )
    )`

// GetUserDetail loads the org user with this email (new_org_users' primary
// key, set even before the user's first DID) in orgID, or sql.ErrNoRows. The
// match is exact. Activity covers every DID the user holds. A user with no
// real DID yet has none, and their UserDID is "".
func (d *DB) GetUserDetail(ctx context.Context, email, orgID string) (*UserInfoRecord, error) {
	r := &UserInfoRecord{}
	var lastAt sql.NullTime
	err := d.conn.QueryRowContext(ctx, `
		SELECT
			COALESCE(u.did, ''),
			COALESCE((SELECT dids FROM user_dids WHERE email = u.email), '{}'),
			u.email,
			COALESCE(u.name, ''),
			COALESCE(u.created_at, NOW()),
			(SELECT COUNT(*) FROM json_array_elements_text(COALESCE(u.agent_access_list,'[]')::json)) AS access_agent_count,
			(SELECT COUNT(*) FROM new_interactions WHERE organization_id = $2 AND initiator_did IN (SELECT user_did_set(u.did))) AS total_interactions,
			(SELECT COUNT(*) FROM new_interactions WHERE organization_id = $2 AND initiator_did IN (SELECT user_did_set(u.did)) AND threat = 1) AS total_threats,
			(SELECT COUNT(*) FROM new_intents WHERE organization_id = $2 AND initiator_did IN (SELECT user_did_set(u.did))) AS total_intents,
			(SELECT COUNT(DISTINCT a.did) FROM new_agents a
			 WHERE a.organization_id = $2
			   AND (a.deployer_did IN (SELECT user_did_set(u.did))
			        OR a.did IN (SELECT agent_did FROM new_requests
			                     WHERE creator_did IN (SELECT user_did_set(u.did)) AND request_type = 'deploy_agent' AND status = 'approved'))
			) AS total_agents_owned,
			(SELECT MAX(i.time) FROM new_interactions i WHERE i.organization_id = $2 AND i.initiator_did IN (SELECT user_did_set(u.did))) AS last_active
		FROM new_org_users u
		WHERE u.email = $1 AND u.organization_id = $2`,
		email, orgID,
	).Scan(
		&r.UserDID, pq.Array(&r.DIDs), &r.UserName, &r.DisplayName, &r.CreatedAt,
		&r.AccessAgentCount, &r.TotalInteractions, &r.TotalThreats, &r.TotalIntents,
		&r.TotalAgentsOwned, &lastAt,
	)
	if err != nil {
		return nil, err
	}
	if IsPlaceholderDID(r.UserDID) {
		r.UserDID = ""
	}
	if lastAt.Valid {
		r.LastActive = &lastAt.Time
		r.IsActive = true
	}
	return r, nil
}

// GetUserEmailByDID returns the email of the org user holding did, any one of
// their DIDs, or sql.ErrNoRows.
func (d *DB) GetUserEmailByDID(ctx context.Context, did string) (string, error) {
	var email string
	err := d.conn.QueryRowContext(ctx,
		`SELECT email FROM user_dids WHERE dids @> ARRAY[$1::text]`, did,
	).Scan(&email)
	return email, err
}

// GetAdminDetail is GetUserDetail for an admin, read from new_admins. An
// admin's DIDs are every new_admins row sharing their admin-server username
// (see user_did_set), oldest first; the newest is their primary DID. Nothing
// is org-scoped: like GetAdminByDID, organization_id may be unset, and the
// totals cover every org. Admins have no agent access list.
func (d *DB) GetAdminDetail(adminDID string) (*UserInfoRecord, error) {
	r := &UserInfoRecord{}
	var lastAt sql.NullTime
	err := d.conn.QueryRow(`
		WITH admin_rows AS (
			SELECT did, COALESCE(email, '') AS email, COALESCE(name, '') AS name,
			       COALESCE(created_at, NOW()) AS created_at
			FROM new_admins
			WHERE did IN (SELECT user_did_set($1))
		)
		SELECT
			(SELECT did FROM admin_rows ORDER BY created_at DESC, did DESC LIMIT 1),
			(SELECT ARRAY_AGG(did ORDER BY created_at, did) FROM admin_rows),
			COALESCE((SELECT email FROM admin_rows WHERE did = $1), ''),
			COALESCE((SELECT name FROM admin_rows WHERE did = $1), ''),
			(SELECT MIN(created_at) FROM admin_rows),
			(SELECT COUNT(*) FROM new_interactions WHERE initiator_did IN (SELECT user_did_set($1))) AS total_interactions,
			(SELECT COUNT(*) FROM new_interactions WHERE initiator_did IN (SELECT user_did_set($1)) AND threat = 1) AS total_threats,
			(SELECT COUNT(*) FROM new_intents WHERE initiator_did IN (SELECT user_did_set($1))) AS total_intents,
			(SELECT COUNT(DISTINCT a.did) FROM new_agents a WHERE `+ownerAgentFilter+`) AS total_agents_owned,
			(SELECT MAX(i.time) FROM new_interactions i WHERE i.initiator_did IN (SELECT user_did_set($1))) AS last_active
		WHERE EXISTS (SELECT 1 FROM admin_rows WHERE did = $1)`,
		adminDID, "",
	).Scan(
		&r.UserDID, pq.Array(&r.DIDs), &r.UserName, &r.DisplayName, &r.CreatedAt,
		&r.TotalInteractions, &r.TotalThreats, &r.TotalIntents,
		&r.TotalAgentsOwned, &lastAt,
	)
	if err != nil {
		return nil, err
	}
	if lastAt.Valid {
		r.LastActive = &lastAt.Time
		r.IsActive = true
	}
	return r, nil
}

func (d *DB) CountAgentsByOwner(ctx context.Context, userDID, orgID string) (int, error) {
	var total int
	err := d.conn.QueryRowContext(ctx, `
		SELECT COUNT(DISTINCT a.did) FROM new_agents a
		WHERE `+ownerAgentFilter,
		userDID, orgID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetAgentsByOwner(ctx context.Context, userDID, orgID string, limit, offset int) ([]*UserAgentRecord, error) {
	rows, err := d.conn.QueryContext(ctx, `
		SELECT
			a.did,
			COALESCE(NULLIF(a.name,''), ''),
			COALESCE(a.created_at, NOW()),
			COUNT(i.interaction_id) AS total_interactions,
			SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END) AS total_threats,
			CASE WHEN COUNT(i.interaction_id) = 0 THEN 100.0
			     ELSE ROUND(CAST((1.0 - SUM(CASE WHEN i.threat=1 THEN 1 ELSE 0 END)*1.0
			          / COUNT(i.interaction_id))*100 AS NUMERIC), 2)
			END AS score
		FROM new_agents a
		LEFT JOIN new_interactions i ON i.initiator_did = a.did
		WHERE `+ownerAgentFilter+`
		GROUP BY a.did, a.name, a.created_at
		ORDER BY total_interactions DESC
		LIMIT $3 OFFSET $4`,
		userDID, orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []*UserAgentRecord
	for rows.Next() {
		r := &UserAgentRecord{}
		if err := rows.Scan(&r.AgentDID, &r.AgentName, &r.CreatedAt,
			&r.TotalInteractions, &r.TotalThreats, &r.Score); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}

// userAppsFrom joins the apps reached in the user's intents (userScopeIntentsCTE,
// so every DID the user holds) with the hops that involve them.
const userAppsFrom = `
		FROM new_tools t
		JOIN new_interactions i ON (i.interacted_to_did = t.did OR i.initiator_did = t.did)
		WHERE t.did <> '' AND ($2 = '' OR i.organization_id = $2)
		  AND i.intent_id IN (SELECT intent_id FROM user_intents)`

func (d *DB) CountAppsByUser(ctx context.Context, userDID, orgID string) (int, error) {
	var total int
	err := d.conn.QueryRowContext(ctx, userScopeIntentsCTE+`SELECT COUNT(DISTINCT t.did)`+userAppsFrom,
		userDID, orgID,
	).Scan(&total)
	return total, err
}

func (d *DB) GetAppsByUser(ctx context.Context, userDID, orgID string, limit, offset int) ([]*UserAppRecord, error) {
	rows, err := d.conn.QueryContext(ctx, userScopeIntentsCTE+`
		SELECT t.did, COALESCE(t.name, ''),
		       COUNT(i.interaction_id) AS total_interactions,
		       SUM(CASE WHEN i.threat = 1 THEN 1 ELSE 0 END),
		       COUNT(DISTINCT i.intent_id),
		       MAX(i.time)`+userAppsFrom+`
		GROUP BY t.did, t.name
		ORDER BY total_interactions DESC, t.did
		LIMIT $3 OFFSET $4`,
		userDID, orgID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []*UserAppRecord
	for rows.Next() {
		r := &UserAppRecord{}
		if err := rows.Scan(&r.AppDID, &r.AppName, &r.TotalInteractions, &r.TotalThreats, &r.IntentsCount, &r.LastUsed); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

// UserApplicationCredential describes one credential the user presented to a
// destination while working in one of their intents.
type UserApplicationCredential struct {
	CredentialID string
	AuthMethods  []string
	Status       string
	RequestCount int
	IntentCount  int
	FirstUsedAt  sql.NullTime
	LastUsedAt   sql.NullTime
}

// UserApplicationAccess groups observed server destinations and credentials
// used to reach them, limited to intents involving the user.
type UserApplicationAccess struct {
	ApplicationName string
	IntentCount     int
	IntentIDs       []string
	Credentials     []UserApplicationCredential
}

func (d *DB) GetApplicationsAccessedByUser(ctx context.Context, userDID, orgID string) ([]*UserApplicationAccess, error) {
	return d.getApplicationsAccessedByActor(ctx, userScopeIntentsCTE+`,
		scoped_intents AS (SELECT intent_id FROM user_intents)`, userDID, orgID)
}

func (d *DB) GetApplicationsAccessedByAgent(ctx context.Context, agentDID, orgID string) ([]*UserApplicationAccess, error) {
	return d.getApplicationsAccessedByActor(ctx, `WITH scoped_intents AS (
			SELECT DISTINCT intent_id FROM new_interactions
			WHERE initiator_did = $1 AND ($2 = '' OR organization_id = $2)
		)`, agentDID, orgID)
}

func (d *DB) getApplicationsAccessedByActor(ctx context.Context, intentScopeCTE, actorDID, orgID string) ([]*UserApplicationAccess, error) {
	rows, err := d.conn.QueryContext(ctx, intentScopeCTE+`,
		request_intents AS (
			SELECT DISTINCT e.destination, e.credential_id, e.auth_method, e.request_id,
			       i.intent_id, e.observed_at
			FROM auth_evidence e
			JOIN new_interactions i ON i.signature = e.request_id
			JOIN scoped_intents si ON si.intent_id = i.intent_id
			WHERE e.source = 'server_out' AND e.destination <> ''
			  AND ($2 = '' OR i.organization_id = $2)
		),
		app_counts AS (
			SELECT destination, COUNT(DISTINCT intent_id) AS intent_count,
			       ARRAY_AGG(DISTINCT intent_id ORDER BY intent_id) AS intent_ids
			FROM request_intents GROUP BY destination
		)
		SELECT r.destination, ac.intent_count, ac.intent_ids, r.credential_id,
		       ARRAY_AGG(DISTINCT r.auth_method ORDER BY r.auth_method),
		       COALESCE(cs.status, 'active'), COUNT(DISTINCT r.request_id),
		       COUNT(DISTINCT r.intent_id), MIN(r.observed_at), MAX(r.observed_at)
		FROM request_intents r
		JOIN app_counts ac ON ac.destination = r.destination
		LEFT JOIN credentials cs ON cs.credential_id = r.credential_id
		WHERE r.credential_id <> ''
		GROUP BY r.destination, ac.intent_count, ac.intent_ids, r.credential_id,
		         cs.status
		ORDER BY ac.intent_count DESC, r.destination, r.credential_id`, actorDID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byDestination := map[string]*UserApplicationAccess{}
	var result []*UserApplicationAccess
	for rows.Next() {
		var destination string
		app := &UserApplicationCredential{}
		var intentCount int
		var intentIDs []string
		if err := rows.Scan(&destination, &intentCount, pq.Array(&intentIDs), &app.CredentialID, pq.Array(&app.AuthMethods),
			&app.Status, &app.RequestCount, &app.IntentCount, &app.FirstUsedAt, &app.LastUsedAt); err != nil {
			return nil, err
		}
		group := byDestination[destination]
		if group == nil {
			group = &UserApplicationAccess{ApplicationName: destination, IntentCount: intentCount, IntentIDs: intentIDs, Credentials: []UserApplicationCredential{}}
			byDestination[destination] = group
			result = append(result, group)
		}
		group.Credentials = append(group.Credentials, *app)
	}
	return result, rows.Err()
}

func (d *DB) GetThreats(orgID string, scope Scope, limit, offset int) ([]*ThreatRecord, int, error) {
	var total int
	err := d.conn.QueryRow(`
		SELECT COUNT(*) FROM threats t
		JOIN new_intents ni ON t.intent_id = ni.intent_id
		WHERE ni.organization_id = $1
		  AND ($2::bool OR ni.intent_id IN (SELECT user_intent_ids($3)))`,
		orgID, scope.AllOrg, scope.UserDID).Scan(&total)
	if err != nil {
		return nil, 0, err
	}
	rows, err := d.conn.Query(`
		SELECT t.id, t.intent_id, t.interaction_id, t.time, t.threat_code, t.message
		FROM threats t
		JOIN new_intents ni ON t.intent_id = ni.intent_id
		WHERE ni.organization_id = $1
		  AND ($2::bool OR ni.intent_id IN (SELECT user_intent_ids($3)))
		ORDER BY t.time DESC
		LIMIT $4 OFFSET $5`,
		orgID, scope.AllOrg, scope.UserDID, limit, offset,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var result []*ThreatRecord
	for rows.Next() {
		r := &ThreatRecord{}
		if err := rows.Scan(&r.ID, &r.IntentID, &r.InteractionID, &r.Time, &r.ThreatCode, &r.Message); err != nil {
			return nil, 0, err
		}
		result = append(result, r)
	}
	return result, total, nil
}

func (d *DB) GetTopThreats(orgID string) ([]*TopThreatRecord, error) {
	return d.topThreats("", "")
}

// GetTopThreatsByUser is the non-admin counterpart of GetTopThreats — scoped
// to threats on interactions belonging to one of the user's own intents
// (intent_id IN user_intents), the same scoping GetUserMetrics already uses
// for its interaction/threat counts, rather than every threat in the org.
func (d *DB) GetTopThreatsByUser(userDID, orgID string) ([]*TopThreatRecord, error) {
	return d.topThreats(userScopeIntentsCTE, "AND ni.intent_id IN (SELECT intent_id FROM user_intents)", userDID, orgID)
}

// topThreats counts threat interactions per threat code, for GetTopThreats
// and GetTopThreatsByUser. prefix (e.g. a WITH clause) goes before the query
// and filter is appended to its WHERE; args are their placeholders' values.
//
// Counted off new_interactions (one row per deduplicated interaction) rather
// than raw COUNT(*) on threats — the threats table can carry duplicate rows
// per interaction (see StoreThreat/idx-drift), which previously inflated
// this total past what home-metrics/threats-list report.
//
// Every threat_code with a nonzero count is returned (no LIMIT) — the JOINs
// already drop any code with zero occurrences, so there's nothing to filter
// after the fact. threats is LEFT JOINed (not INNER) so a threat-flagged
// interaction with no matching/resolved threat_code (missing threat_id, or
// a threats row whose threat_code was never set) still gets counted. Those,
// and every code not in threat_codes, are aggregated into one
// UnknownThreatCode bucket with an empty title, which the handler fills in.
func (d *DB) topThreats(prefix, filter string, args ...any) ([]*TopThreatRecord, error) {
	rows, err := d.conn.Query(prefix+`
		SELECT COALESCE(tc.code, -1), COALESCE(tc.title, ''), COALESCE(tc.severity, ''), COUNT(*) AS cnt
		FROM new_interactions ni
		LEFT JOIN threats t ON t.id = ni.threat_id
		LEFT JOIN threat_codes tc ON tc.code = t.threat_code
		WHERE ni.threat = 1 `+filter+`
		GROUP BY 1, 2, 3
		ORDER BY cnt DESC`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []*TopThreatRecord
	for rows.Next() {
		r := &TopThreatRecord{}
		if err := rows.Scan(&r.ThreatCode, &r.Title, &r.Severity, &r.Count); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

// SyncThreatCodes makes threat_codes hold exactly codes: each is inserted or
// updated, and any code not in the list is deleted (its threats then count as
// UnknownThreatCode).
func (d *DB) SyncThreatCodes(codes []ThreatCodeRecord) error {
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	keep := make([]int64, 0, len(codes))
	for _, c := range codes {
		if _, err := tx.Exec(`
			INSERT INTO threat_codes (code, title, severity, description) VALUES ($1, $2, $3, $4)
			ON CONFLICT (code) DO UPDATE
			SET title = EXCLUDED.title, severity = EXCLUDED.severity, description = EXCLUDED.description`,
			c.Code, c.Title, c.Severity, c.Description); err != nil {
			return fmt.Errorf("upsert threat code %d: %w", c.Code, err)
		}
		keep = append(keep, int64(c.Code))
	}
	if _, err := tx.Exec(`DELETE FROM threat_codes WHERE code <> ALL($1)`, pq.Array(keep)); err != nil {
		return fmt.Errorf("delete stale threat codes: %w", err)
	}
	return tx.Commit()
}

func (d *DB) GetThreatCodeDetail(code int) (*ThreatCodeRecord, error) {
	r := &ThreatCodeRecord{}
	err := d.conn.QueryRow(`
		SELECT code, title, severity, description FROM threat_codes WHERE code = $1`, code).
		Scan(&r.Code, &r.Title, &r.Severity, &r.Description)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// UnknownThreatCode stands for every threat code not in threat_codes: the
// "Unknown" bucket of GetTopThreats and GetThreatsByCode.
const UnknownThreatCode = -1

// unknownThreatCodeFilter matches threats whose code has no threat_codes row
// when $2 is UnknownThreatCode.
const unknownThreatCodeFilter = `($2 = -1 AND NOT EXISTS (SELECT 1 FROM threat_codes tc WHERE tc.code = t.threat_code))`

// GetThreatsByCode lists an org's threats with the given code.
// UnknownThreatCode lists every threat whose code is not in threat_codes.
func (d *DB) GetThreatsByCode(orgID string, code int, scope Scope) ([]*ThreatRecord, int, error) {
	var total int
	err := d.conn.QueryRow(`
		SELECT COUNT(*) FROM threats t
		JOIN new_intents ni ON t.intent_id = ni.intent_id
		WHERE ni.organization_id = $1 AND (t.threat_code = $2 OR `+unknownThreatCodeFilter+`)
		  AND ($3::bool OR ni.intent_id IN (SELECT user_intent_ids($4)))`,
		orgID, code, scope.AllOrg, scope.UserDID).Scan(&total)
	if err != nil {
		return nil, 0, err
	}
	rows, err := d.conn.Query(`
		SELECT t.id, t.intent_id, t.interaction_id, t.time, t.threat_code, t.message
		FROM threats t
		JOIN new_intents ni ON t.intent_id = ni.intent_id
		WHERE ni.organization_id = $1 AND (t.threat_code = $2 OR `+unknownThreatCodeFilter+`)
		  AND ($3::bool OR ni.intent_id IN (SELECT user_intent_ids($4)))
		ORDER BY t.time DESC`,
		orgID, code, scope.AllOrg, scope.UserDID,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var result []*ThreatRecord
	for rows.Next() {
		r := &ThreatRecord{}
		if err := rows.Scan(&r.ID, &r.IntentID, &r.InteractionID, &r.Time, &r.ThreatCode, &r.Message); err != nil {
			return nil, 0, err
		}
		result = append(result, r)
	}
	return result, total, nil
}

func (d *DB) GetThreatByID(id string) (*ThreatRecord, error) {
	r := &ThreatRecord{}
	err := d.conn.QueryRow(`
		SELECT id, intent_id, interaction_id, time, threat_code, message
		FROM threats WHERE id = $1`, id).
		Scan(&r.ID, &r.IntentID, &r.InteractionID, &r.Time, &r.ThreatCode, &r.Message)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (d *DB) StoreThreat(id, intentID, interactionID string, threatCode int, message string, t time.Time) error {
	_, err := d.conn.Exec(`
		INSERT INTO threats (id, intent_id, interaction_id, time, threat_code, message)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (id) DO NOTHING`,
		id, intentID, interactionID, t, threatCode, message,
	)
	return err
}

func (d *DB) GetThreatsByIntent(intentID string) ([]*ThreatRecord, error) {
	rows, err := d.conn.Query(`
		SELECT id, intent_id, interaction_id, time, threat_code, message
		FROM threats
		WHERE intent_id = $1
		ORDER BY time ASC`,
		intentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []*ThreatRecord
	for rows.Next() {
		r := &ThreatRecord{}
		if err := rows.Scan(&r.ID, &r.IntentID, &r.InteractionID, &r.Time, &r.ThreatCode, &r.Message); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, nil
}

// --- Authentication evidence ---------------------------------------------

// AuthEvidenceRecord is one observation of how a request authenticated.
//
// IdentityID is a pointer because NULL carries meaning: the credential was
// opaque, so we cannot tell whose it is. That is not a change of identity, and
// the analysis must never read it as one.
type AuthEvidenceRecord struct {
	RequestID    string
	Source       string
	RunID        string
	AuthMethod   string
	CredentialID string
	IdentityID   *string
	IdentityName *string
	AuthStatus   string
	KeyVersion   string
	Destination  string

	// When the observer saw this, as seconds since 1970.
	// Nil when the record did not carry a time; the database then uses its own.
	ObservedAt *float64
}

// StoreAuthEvidence saves one record.
//
// observed_at is the time the observer saw the request, not the time we stored
// it. Those differ whenever anything is slow, and the first one is the truth.
//
// Records arrive while a run is still in flight, long before its signed chain
// lands, so nothing is attached to an interaction here. That happens at read
// time in GetAuthEvidenceByIntent. Re-sending the same (request_id, source,
// destination) is a no-op rather than an error; inserted reports which it was.
// RecordResourceAccess records that the request with this signature reached
// destination using credentialID, against the intent that request belongs to.
//
// Evidence and the signed chain arrive in either order, so this is called from
// both sides: when a server_out record is stored (StoreAuthEvidence handler) and
// when interactions are stored (RecordResourcesForRequest). Whichever comes
// second finds the other and does the write; until the interaction exists there
// is no intent to record against, and it returns 0.
//
// One resource_accesses row per (normalized url, intent, credential); the
// resource it belongs to is decided at read time (resource_access_groups), so
// nothing here depends on resource_bases. Running it again changes nothing
// except refreshing a non-empty auth_method.
func (d *DB) RecordResourceAccess(requestID, destination, credentialID, authMethod string) (int, error) {
	if strings.TrimSpace(destination) == "" {
		return 0, nil
	}
	rows, err := d.conn.Query(
		`SELECT DISTINCT intent_id FROM new_interactions WHERE signature = $1 AND intent_id <> ''`, requestID)
	if err != nil {
		return 0, err
	}
	var intents []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		intents = append(intents, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	for _, intentID := range intents {
		_, err := d.conn.Exec(`
			INSERT INTO resource_accesses AS ra (url, host, path, intent_id, credential_id, auth_method)
			SELECT p.host || p.path, p.host, p.path, $4, $2, $3
			FROM resource_url_parts($1) p
			WHERE p.host <> ''
			ON CONFLICT (url, intent_id, credential_id) DO UPDATE
				SET auth_method = EXCLUDED.auth_method
				WHERE EXCLUDED.auth_method <> '' AND EXCLUDED.auth_method <> ra.auth_method`,
			destination, credentialID, authMethod, intentID,
		)
		if err != nil {
			return 0, err
		}
	}
	return len(intents), nil
}

// RecordResourcesForRequest records every server_out record already stored for
// requestID. Called once the request's interaction is stored, for evidence that
// arrived before it.
func (d *DB) RecordResourcesForRequest(requestID string) (int, error) {
	evidence, err := d.serverOutEvidence(`
		SELECT request_id, destination, COALESCE(credential_id, ''), COALESCE(auth_method, '')
		FROM auth_evidence
		WHERE request_id = $1 AND source = 'server_out' AND COALESCE(destination, '') <> ''`, requestID)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, e := range evidence {
		n, err := d.RecordResourceAccess(e.RequestID, e.Destination, e.CredentialID, e.AuthMethod)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// BackfillResources fills resource_accesses from the evidence already stored.
// It only runs while the table is empty - once both write paths are live they
// keep it current - so it costs nothing on later starts.
//
// On that first run it also carries every non-default trust status from the
// legacy JSONB "resources" table into resource_bases, so statuses admins set
// before the move are kept. Older deployments' resources table has no
// trust_status column; then there is nothing to carry and that step is skipped.
func (d *DB) BackfillResources() (int, error) {
	var existing bool
	if err := d.conn.QueryRow(`SELECT EXISTS (SELECT 1 FROM resource_accesses)`).Scan(&existing); err != nil {
		return 0, err
	}
	if existing {
		return 0, nil
	}
	if _, err := d.conn.Exec(`DO $$ BEGIN
		IF EXISTS (SELECT 1 FROM information_schema.columns
		           WHERE table_schema = current_schema()
		             AND table_name = 'resources' AND column_name = 'trust_status') THEN
			INSERT INTO resource_bases (base_url, name, trust_status)
			SELECT id, '', trust_status FROM resources
			WHERE trust_status <> 'Unreviewed' AND (resource_url_parts(id)).host <> ''
			ON CONFLICT (host, path_prefix) DO NOTHING;
		END IF;
	END $$`); err != nil {
		return 0, fmt.Errorf("carry legacy trust statuses: %w", err)
	}
	// Oldest first, so lists keep the order intents happened in.
	evidence, err := d.serverOutEvidence(`
		SELECT e.request_id, e.destination, COALESCE(e.credential_id, ''), COALESCE(e.auth_method, '')
		FROM auth_evidence e
		JOIN new_interactions i ON i.signature = e.request_id
		WHERE e.source = 'server_out' AND COALESCE(e.destination, '') <> ''
		GROUP BY e.request_id, e.destination, e.credential_id, e.auth_method
		ORDER BY MIN(i.time)`)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, e := range evidence {
		n, err := d.RecordResourceAccess(e.RequestID, e.Destination, e.CredentialID, e.AuthMethod)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// Trust statuses an admin can set on a resource. Every resource starts
// ResourceUnreviewed.
const (
	ResourceUnreviewed = "Unreviewed"
	ResourceFlagged    = "Flagged"
	ResourceTrusted    = "Trusted"
)

var ValidResourceTrustStatuses = map[string]bool{
	ResourceUnreviewed: true,
	ResourceFlagged:    true,
	ResourceTrusted:    true,
}

// ResourceSummary is a resource (a base from resource_bases, or a host no
// base matches) with its counts across every URL grouped under it. URLs is
// only filled by GetIntentResources: the full URLs that one intent hit.
type ResourceSummary struct {
	ID              string
	Name            string
	TrustStatus     string
	IntentCount     int
	CredentialCount int
	URLs            []string
}

// ResourceIntent is one intent that reached a resource, with the credentials
// it reached it with (empty when it went without one) and the full URLs under
// the resource it hit.
type ResourceIntent struct {
	IntentID       string
	InitiatorDID   string
	InitiatorName  string
	Status         string
	ReviewStatus   string
	FlowType       string
	ThreatDetected bool
	StartedAt      sql.NullTime
	CredentialIDs  []string
	URLs           []string
}

// ResourceCredential is one credential used against a resource, with the
// number of intents it was used in.
type ResourceCredential struct {
	CredentialID string
	AuthMethod   string
	IntentCount  int
	Status       string
}

// resourceSummarySelect aggregates resource_access_groups (alias g) into one
// row per resource; callers add WHERE and must GROUP BY resourceSummaryGroup.
const resourceSummarySelect = `
	SELECT g.resource_id, g.resource_name, g.trust_status,
	       COUNT(DISTINCT g.intent_id),
	       COUNT(DISTINCT g.credential_id) FILTER (WHERE g.credential_id <> '')`

const resourceSummaryGroup = ` GROUP BY g.resource_id, g.resource_name, g.trust_status`

func scanResourceSummary(sc interface{ Scan(...any) error }, extra ...any) (*ResourceSummary, error) {
	r := &ResourceSummary{}
	dest := append([]any{&r.ID, &r.Name, &r.TrustStatus, &r.IntentCount, &r.CredentialCount}, extra...)
	if err := sc.Scan(dest...); err != nil {
		return nil, err
	}
	return r, nil
}

// CountResources counts resources; with trustStatus set, only those with
// that trust status.
func (d *DB) CountResources(trustStatus string) (int, error) {
	var total int
	err := d.conn.QueryRow(`
		SELECT COUNT(*) FROM (
			SELECT g.resource_id FROM resource_access_groups g
			WHERE $1::text = '' OR g.trust_status = $1::text
			GROUP BY g.resource_id
		) s`, trustStatus).Scan(&total)
	return total, err
}

// ListResources returns a page of resources, most-used first; with
// trustStatus set, only those with that trust status.
func (d *DB) ListResources(trustStatus string, limit, offset int) ([]*ResourceSummary, error) {
	rows, err := d.conn.Query(resourceSummarySelect+`
		FROM resource_access_groups g
		WHERE $1::text = '' OR g.trust_status = $1::text`+resourceSummaryGroup+`
		ORDER BY 4 DESC, g.resource_id
		LIMIT $2 OFFSET $3`,
		trustStatus, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ResourceSummary{}
	for rows.Next() {
		r, err := scanResourceSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetResource returns resource id, or nil when no access is grouped under it.
func (d *DB) GetResource(id string) (*ResourceSummary, error) {
	r, err := scanResourceSummary(d.conn.QueryRow(resourceSummarySelect+`
		FROM resource_access_groups g
		WHERE g.resource_id = $1`+resourceSummaryGroup, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// SetResourceTrustStatus sets resource id's trust_status and returns the
// updated resource, or nil when there is no such resource. status must be
// in ValidResourceTrustStatuses.
//
// The status lives on resource_bases. A resource that is a base is updated in
// place; a host no base matches gets a host-level base created for it (the
// grouping is unchanged: a host-level base groups exactly that host's
// unmatched URLs).
func (d *DB) SetResourceTrustStatus(id, status string) (*ResourceSummary, error) {
	existing, err := d.GetResource(id)
	if err != nil || existing == nil {
		return nil, err
	}
	if _, err := d.conn.Exec(`
		INSERT INTO resource_bases (base_url, name, trust_status) VALUES ($1, $2, $3)
		ON CONFLICT (host, path_prefix) DO UPDATE SET trust_status = EXCLUDED.trust_status`,
		id, existing.Name, status); err != nil {
		return nil, err
	}
	return d.GetResource(id)
}

// GetIntentResources returns every resource reached while serving intent
// intentID, with its trust status and counts across all intents, most-used
// first. URLs holds the full URLs this intent hit under each resource.
func (d *DB) GetIntentResources(intentID string) ([]*ResourceSummary, error) {
	rows, err := d.conn.Query(resourceSummarySelect+`,
	       ARRAY_AGG(DISTINCT g.url) FILTER (WHERE g.intent_id = $1)
		FROM resource_access_groups g
		WHERE g.resource_id IN (SELECT resource_id FROM resource_access_groups WHERE intent_id = $1)`+
		resourceSummaryGroup+`
		ORDER BY 4 DESC, g.resource_id`,
		intentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ResourceSummary{}
	for rows.Next() {
		var urls []string
		r, err := scanResourceSummary(rows, pq.Array(&urls))
		if err != nil {
			return nil, err
		}
		r.URLs = urls
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetResourceIntents returns a page of the intents that reached resource id,
// newest first. The total is GetResource's IntentCount. An intent missing
// from new_intents is still listed, with only its id, credentials and URLs.
func (d *DB) GetResourceIntents(id string, limit, offset int) ([]*ResourceIntent, error) {
	rows, err := d.conn.Query(`
		SELECT g.intent_id, COALESCE(ni.initiator_did, ''), COALESCE(ni.initiator_name, ''),
		       COALESCE(ni.status, ''), COALESCE(ni.review_status, 'Unreviewed'), COALESCE(ni.flow_type, ''),
		       COALESCE(ni.threat_detected, 0) = 1, ni.started_at,
		       ARRAY_AGG(DISTINCT g.credential_id) FILTER (WHERE g.credential_id <> ''),
		       ARRAY_AGG(DISTINCT g.url)
		FROM resource_access_groups g
		LEFT JOIN new_intents ni ON ni.intent_id = g.intent_id
		WHERE g.resource_id = $1
		GROUP BY g.intent_id, ni.intent_id
		ORDER BY ni.started_at DESC NULLS LAST, g.intent_id
		LIMIT $2 OFFSET $3`,
		id, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ResourceIntent{}
	for rows.Next() {
		r := &ResourceIntent{}
		if err := rows.Scan(&r.IntentID, &r.InitiatorDID, &r.InitiatorName, &r.Status, &r.ReviewStatus,
			&r.FlowType, &r.ThreatDetected, &r.StartedAt, pq.Array(&r.CredentialIDs), pq.Array(&r.URLs)); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetResourceCredentials returns a page of the credentials used against
// resource id, most-used first. The total is GetResource's CredentialCount.
// AuthMethod is the most recently recorded one.
func (d *DB) GetResourceCredentials(id string, limit, offset int) ([]*ResourceCredential, error) {
	rows, err := d.conn.Query(`
		SELECT g.credential_id,
		       (ARRAY_AGG(g.auth_method ORDER BY g.first_seen DESC) FILTER (WHERE g.auth_method <> ''))[1],
		       COUNT(DISTINCT g.intent_id) AS intent_count,
		       COALESCE(cs.status, 'active')
		FROM resource_access_groups g
		LEFT JOIN credentials cs ON cs.credential_id = g.credential_id
		WHERE g.resource_id = $1 AND g.credential_id <> ''
		GROUP BY g.credential_id, cs.status
		ORDER BY intent_count DESC, g.credential_id
		LIMIT $2 OFFSET $3`,
		id, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ResourceCredential{}
	for rows.Next() {
		r := &ResourceCredential{}
		var authMethod sql.NullString
		if err := rows.Scan(&r.CredentialID, &authMethod, &r.IntentCount, &r.Status); err != nil {
			return nil, err
		}
		r.AuthMethod = authMethod.String
		out = append(out, r)
	}
	return out, rows.Err()
}

// CredentialSummary is one credential as seen across all auth evidence.
// AuthMethod and IdentityID are the most recently observed values.
type CredentialSummary struct {
	CredentialID string
	AuthMethod   string
	IdentityID   *string
	IdentityName *string
	Sources      []string
	RequestCount int
	IntentCount  int
	UserCount    int
	AgentCount   int
	ToolCount    int
	FirstUsedAt  sql.NullTime
	LastUsedAt   sql.NullTime
	CredentialStatus
}

// Credential statuses an admin can set. A credential nobody has set one on is
// CredentialActive.
const (
	CredentialActive      = "active"
	CredentialFlagged     = "flagged"
	CredentialCompromised = "compromised"
)

var ValidCredentialStatuses = map[string]bool{
	CredentialActive:      true,
	CredentialFlagged:     true,
	CredentialCompromised: true,
}

// CredentialStatus is the status set on a credential and who set it. For a
// credential nobody has set one on, Status is CredentialActive and the rest
// is empty.
type CredentialStatus struct {
	Status          string
	StatusReason    string
	StatusUpdatedBy string
	StatusUpdatedAt sql.NullTime
}

// CredentialIntent is one intent a credential was used in.
type CredentialIntent struct {
	IntentID       string
	InitiatorDID   string
	InitiatorName  string
	Status         string
	ReviewStatus   string
	ThreatDetected bool
	StartedAt      sql.NullTime
	RequestCount   int
	LastUsedAt     sql.NullTime
}

// CredentialActor is a user, agent or tool that presented a credential.
type CredentialActor struct {
	DID          string
	Name         string
	Type         string // user | agent | tool | unknown
	RequestCount int
	IntentCount  int
	LastUsedAt   sql.NullTime
}

// credentialUsesCTE yields uses: one row per auth_evidence row carrying a
// credential (only credential $1 when $1 is not empty), joined to the
// interaction it was observed on and that interaction's intent; and actors:
// the type of every actor in uses.
//
// The actor is whoever presented the credential. At server_out that is the
// server answering the hop (interacted_to), calling its own backend; at every
// other source it is the hop's initiator. Evidence whose interaction has not
// landed yet counts as a request with no intent and no actor.
//
// initiator_did is the user who started the intent the use belongs to. That
// user counts among the credential's users even when they never presented it
// themselves: the credential was used on their behalf.
const credentialUsesCTE = credentialUsesHead + credentialUsesTail

// credentialUsesScoped is credentialUsesCTE limited to what scope may see:
// every use for an admin; for a user only the uses in intents they may see
// (user_intent_ids), so evidence whose interaction has not landed is left out.
// scope.AllOrg and scope.UserDID are bound to $allOrgArg and $userArg.
func credentialUsesScoped(allOrgArg, userArg int) string {
	return credentialUsesHead + fmt.Sprintf(`
		  AND ($%d::bool OR NULLIF(i.intent_id, '') IN (SELECT user_intent_ids($%d)))`, allOrgArg, userArg) + credentialUsesTail
}

const credentialUsesHead = `
	WITH uses AS (
		SELECT e.credential_id, e.auth_method, e.identity_id, e.identity_name, e.source, e.request_id,
		       COALESCE(e.destination, '') AS destination,
		       COALESCE(e.observed_at, i.time) AS used_at,
		       NULLIF(i.intent_id, '') AS intent_id,
		       NULLIF(CASE WHEN e.source = 'server_out' THEN i.interacted_to_did ELSE i.initiator_did END, '') AS actor_did,
		       CASE WHEN e.source = 'server_out' THEN i.interacted_to_name ELSE i.initiator_name END AS actor_name,
		       NULLIF(ni.initiator_did, '') AS initiator_did,
		       ni.initiator_name AS initiator_name
		FROM auth_evidence e
		LEFT JOIN new_interactions i ON i.signature = e.request_id
		LEFT JOIN new_intents ni ON ni.intent_id = NULLIF(i.intent_id, '')
		WHERE COALESCE(e.credential_id, '') <> '' AND ($1::text = '' OR e.credential_id = $1::text)`

const credentialUsesTail = `
	), actors AS (
		SELECT DISTINCT actor_did AS did,
		       CASE WHEN EXISTS (SELECT 1 FROM new_agents a WHERE a.did = actor_did) THEN 'agent'
		            WHEN EXISTS (SELECT 1 FROM new_tools t WHERE t.did = actor_did) THEN 'tool'
		            WHEN EXISTS (SELECT 1 FROM user_dids ud WHERE ud.dids @> ARRAY[actor_did])
		              OR EXISTS (SELECT 1 FROM new_org_users o WHERE o.did = actor_did) THEN 'user'
		            ELSE 'unknown' END AS type
		FROM uses WHERE actor_did IS NOT NULL
	)`

const credentialSummarySelect = `
	SELECT u.credential_id,
	       COALESCE((array_agg(u.auth_method ORDER BY u.used_at DESC NULLS LAST))[1], ''),
	       (array_agg(u.identity_id ORDER BY u.used_at DESC NULLS LAST) FILTER (WHERE u.identity_id IS NOT NULL))[1],
	       (array_agg(u.identity_name ORDER BY u.used_at DESC NULLS LAST) FILTER (WHERE u.identity_name IS NOT NULL))[1],
	       array_agg(DISTINCT u.source ORDER BY u.source),
	       COUNT(DISTINCT u.request_id),
	       COUNT(DISTINCT u.intent_id),
	       (SELECT COUNT(DISTINCT d) FROM unnest(
	           array_agg(u.actor_did) FILTER (WHERE a.type = 'user') ||
	           array_agg(u.initiator_did) FILTER (WHERE u.initiator_did IS NOT NULL)) d),
	       COUNT(DISTINCT u.actor_did) FILTER (WHERE a.type = 'agent'),
	       COUNT(DISTINCT u.actor_did) FILTER (WHERE a.type = 'tool'),
	       MIN(u.used_at), MAX(u.used_at),
	       COALESCE(cs.status, 'active'), COALESCE(cs.reason, ''), COALESCE(cs.updated_by, ''), cs.updated_at
	FROM uses u
	LEFT JOIN actors a ON a.did = u.actor_did
	LEFT JOIN credentials cs ON cs.credential_id = u.credential_id
	GROUP BY u.credential_id, cs.status, cs.reason, cs.updated_by, cs.updated_at`

func scanCredentialSummary(s interface{ Scan(...any) error }) (*CredentialSummary, error) {
	c := &CredentialSummary{}
	err := s.Scan(&c.CredentialID, &c.AuthMethod, &c.IdentityID, &c.IdentityName, pq.Array(&c.Sources),
		&c.RequestCount, &c.IntentCount, &c.UserCount, &c.AgentCount, &c.ToolCount,
		&c.FirstUsedAt, &c.LastUsedAt,
		&c.Status, &c.StatusReason, &c.StatusUpdatedBy, &c.StatusUpdatedAt)
	return c, err
}

// CountCredentials counts the credentials seen in auth evidence that scope
// may see (see credentialUsesScoped); with status not empty, only those with
// that status.
func (d *DB) CountCredentials(status string, scope Scope) (int, error) {
	var total int
	err := d.conn.QueryRow(`
		SELECT COUNT(*)
		FROM (SELECT DISTINCT e.credential_id FROM auth_evidence e
		      WHERE COALESCE(e.credential_id, '') <> ''
		        AND ($2::bool OR EXISTS (
		            SELECT 1 FROM new_interactions i
		            WHERE i.signature = e.request_id
		              AND NULLIF(i.intent_id, '') IN (SELECT user_intent_ids($3))))) e
		LEFT JOIN credentials cs ON cs.credential_id = e.credential_id
		WHERE $1::text = '' OR COALESCE(cs.status, 'active') = $1::text`,
		status, scope.AllOrg, scope.UserDID,
	).Scan(&total)
	return total, err
}

// ListCredentials returns a page of the credentials seen in auth evidence
// that scope may see, most recently used first; with status not empty, only
// those with that status. For a user, the counts cover only their uses.
func (d *DB) ListCredentials(status string, scope Scope, limit, offset int) ([]*CredentialSummary, error) {
	rows, err := d.conn.Query(credentialUsesScoped(5, 6)+credentialSummarySelect+`
		HAVING $2::text = '' OR COALESCE(cs.status, 'active') = $2::text
		ORDER BY MAX(u.used_at) DESC NULLS LAST, u.credential_id
		LIMIT $3 OFFSET $4`,
		"", status, limit, offset, scope.AllOrg, scope.UserDID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CredentialSummary{}
	for rows.Next() {
		c, err := scanCredentialSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCredential returns credential id, or nil when it was never observed or
// scope may not see it. For a user, the counts cover only their uses.
func (d *DB) GetCredential(id string, scope Scope) (*CredentialSummary, error) {
	c, err := scanCredentialSummary(d.conn.QueryRow(credentialUsesScoped(2, 3)+credentialSummarySelect, id, scope.AllOrg, scope.UserDID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// GetCredentialIntents returns a page of the intents credential id was used
// in that scope may see, most recently used first. The total is
// GetCredential's IntentCount for the same scope.
func (d *DB) GetCredentialIntents(id string, scope Scope, limit, offset int) ([]*CredentialIntent, error) {
	rows, err := d.conn.Query(credentialUsesScoped(4, 5)+`
		SELECT u.intent_id, COALESCE(ni.initiator_did, ''), COALESCE(ni.initiator_name, ''),
		       COALESCE(ni.status, ''), COALESCE(ni.review_status, 'Unreviewed'),
		       COALESCE(ni.threat_detected, 0) = 1, ni.started_at,
		       COUNT(DISTINCT u.request_id), MAX(u.used_at)
		FROM uses u
		LEFT JOIN new_intents ni ON ni.intent_id = u.intent_id
		WHERE u.intent_id IS NOT NULL
		GROUP BY u.intent_id, ni.initiator_did, ni.initiator_name, ni.status, ni.review_status,
		         ni.threat_detected, ni.started_at
		ORDER BY MAX(u.used_at) DESC NULLS LAST, u.intent_id
		LIMIT $2 OFFSET $3`,
		id, limit, offset, scope.AllOrg, scope.UserDID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CredentialIntent{}
	for rows.Next() {
		c := &CredentialIntent{}
		if err := rows.Scan(&c.IntentID, &c.InitiatorDID, &c.InitiatorName, &c.Status, &c.ReviewStatus,
			&c.ThreatDetected, &c.StartedAt, &c.RequestCount, &c.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCredentialActors returns every user, agent and tool that presented
// credential id, plus the initiator of every intent it was used in (as a
// user), most recently first. Name is the latest non-empty name the actor was
// recorded under. A DID that is both an initiator and a presenting actor is
// listed once, as a user. Only uses in scope count.
func (d *DB) GetCredentialActors(id string, scope Scope) ([]*CredentialActor, error) {
	rows, err := d.conn.Query(credentialUsesScoped(2, 3)+`, involved AS (
			SELECT u.actor_did AS did, a.type, u.actor_name AS name, u.request_id, u.intent_id, u.used_at
			FROM uses u
			JOIN actors a ON a.did = u.actor_did
			UNION ALL
			SELECT u.initiator_did, 'user', u.initiator_name, u.request_id, u.intent_id, u.used_at
			FROM uses u
			WHERE u.initiator_did IS NOT NULL
		)
		SELECT v.did,
		       CASE WHEN bool_or(v.type = 'user') THEN 'user' ELSE MIN(v.type) END,
		       COALESCE((array_agg(v.name ORDER BY v.used_at DESC NULLS LAST)
		                 FILTER (WHERE COALESCE(v.name, '') <> ''))[1], ''),
		       COUNT(DISTINCT v.request_id), COUNT(DISTINCT v.intent_id), MAX(v.used_at)
		FROM involved v
		GROUP BY v.did
		ORDER BY MAX(v.used_at) DESC NULLS LAST, v.did`,
		id, scope.AllOrg, scope.UserDID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CredentialActor{}
	for rows.Next() {
		c := &CredentialActor{}
		if err := rows.Scan(&c.DID, &c.Type, &c.Name, &c.RequestCount, &c.IntentCount, &c.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CredentialResource is one resource (app) a credential was used against.
// IntentCount and URLs cover only this credential's uses of it.
type CredentialResource struct {
	ResourceID  string
	Name        string
	TrustStatus string
	IntentCount int
	URLs        []string
	FirstSeenAt sql.NullTime
	LastSeenAt  sql.NullTime
}

// GetCredentialResources returns every resource credential id was used
// against, most-used first. Only accesses whose interaction has landed are
// here (see RecordResourceAccess); GetCredentialDestinations has the rest.
// Only accesses in intents scope may see count.
func (d *DB) GetCredentialResources(id string, scope Scope) ([]*CredentialResource, error) {
	rows, err := d.conn.Query(`
		SELECT g.resource_id, g.resource_name, g.trust_status,
		       COUNT(DISTINCT g.intent_id) AS intent_count,
		       ARRAY_AGG(DISTINCT g.url),
		       MIN(g.first_seen), MAX(g.first_seen)
		FROM resource_access_groups g
		WHERE g.credential_id = $1
		  AND ($2::bool OR g.intent_id IN (SELECT user_intent_ids($3)))
		GROUP BY g.resource_id, g.resource_name, g.trust_status
		ORDER BY intent_count DESC, g.resource_id`,
		id, scope.AllOrg, scope.UserDID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CredentialResource{}
	for rows.Next() {
		r := &CredentialResource{}
		if err := rows.Scan(&r.ResourceID, &r.Name, &r.TrustStatus, &r.IntentCount,
			pq.Array(&r.URLs), &r.FirstSeenAt, &r.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CredentialDestination is one resource a credential was sent to, grouped by
// resource_for_url (the same grouping warning 5105 counts), with the raw
// destinations the observer reported under it in URLs.
type CredentialDestination struct {
	ResourceID   string
	Name         string
	TrustStatus  string
	URLs         []string
	RequestCount int
	IntentCount  int
	LastUsedAt   sql.NullTime
}

// GetCredentialDestinations returns every resource credential id was sent
// to, most recently used first. Read straight from auth_evidence, so for an
// admin it includes requests whose interaction has not landed yet
// (IntentCount 0); a user only sees uses in intents they may see.
func (d *DB) GetCredentialDestinations(id string, scope Scope) ([]*CredentialDestination, error) {
	rows, err := d.conn.Query(credentialUsesScoped(2, 3)+`
		SELECT r.resource_id, r.resource_name, r.trust_status, ARRAY_AGG(DISTINCT u.destination),
		       COUNT(DISTINCT u.request_id), COUNT(DISTINCT u.intent_id), MAX(u.used_at)
		FROM uses u
		CROSS JOIN LATERAL resource_for_url(u.destination) r
		WHERE u.source = 'server_out' AND u.destination <> '' AND r.resource_id <> ''
		GROUP BY r.resource_id, r.resource_name, r.trust_status
		ORDER BY MAX(u.used_at) DESC NULLS LAST, r.resource_id`,
		id, scope.AllOrg, scope.UserDID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CredentialDestination{}
	for rows.Next() {
		r := &CredentialDestination{}
		if err := rows.Scan(&r.ResourceID, &r.Name, &r.TrustStatus, pq.Array(&r.URLs),
			&r.RequestCount, &r.IntentCount, &r.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PresentedCredential is one credential a user or agent presented, with
// counts over that actor's own uses of it.
type PresentedCredential struct {
	CredentialID string
	AuthMethod   string
	Sources      []string
	RequestCount int
	IntentCount  int
	FirstUsedAt  sql.NullTime
	LastUsedAt   sql.NullTime
	CredentialStatus
}

// Who presented a credential, as a filter on uses with the actor bound to $2.
// Both use the same "presented by" rule as GetCredentialActors, so a
// credential is listed for an actor exactly when that actor is among its
// users or agents on /credential-info.
const (
	// any DID of the user holding $2, as presenter or as the intent's initiator
	presentedByUser  = ` WHERE (u.actor_did IN (SELECT user_did_set($2)) OR u.initiator_did IN (SELECT user_did_set($2)))`
	presentedByAgent = ` WHERE u.actor_did = $2`
)

func (d *DB) countCredentialsPresented(ctx context.Context, where, actorDID string) (int, error) {
	var total int
	err := d.conn.QueryRowContext(ctx, credentialUsesCTE+`
		SELECT COUNT(DISTINCT u.credential_id) FROM uses u`+where,
		"", actorDID,
	).Scan(&total)
	return total, err
}

// listCredentialsPresented returns a page of the credentials matching where,
// most recently used first.
func (d *DB) listCredentialsPresented(ctx context.Context, where, actorDID string, limit, offset int) ([]*PresentedCredential, error) {
	rows, err := d.conn.QueryContext(ctx, credentialUsesCTE+`
		SELECT u.credential_id,
		       COALESCE((array_agg(u.auth_method ORDER BY u.used_at DESC NULLS LAST))[1], ''),
		       array_agg(DISTINCT u.source ORDER BY u.source),
		       COUNT(DISTINCT u.request_id), COUNT(DISTINCT u.intent_id),
		       MIN(u.used_at), MAX(u.used_at),
		       COALESCE(cs.status, 'active'), COALESCE(cs.reason, ''), COALESCE(cs.updated_by, ''), cs.updated_at
		FROM uses u
		LEFT JOIN credentials cs ON cs.credential_id = u.credential_id`+where+`
		GROUP BY u.credential_id, cs.status, cs.reason, cs.updated_by, cs.updated_at
		ORDER BY MAX(u.used_at) DESC NULLS LAST, u.credential_id
		LIMIT $3 OFFSET $4`,
		"", actorDID, limit, offset,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*PresentedCredential{}
	for rows.Next() {
		c := &PresentedCredential{}
		if err := rows.Scan(&c.CredentialID, &c.AuthMethod, pq.Array(&c.Sources),
			&c.RequestCount, &c.IntentCount, &c.FirstUsedAt, &c.LastUsedAt,
			&c.Status, &c.StatusReason, &c.StatusUpdatedBy, &c.StatusUpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CountCredentialsByUser counts the credentials presented by any DID of the
// user holding userDID.
func (d *DB) CountCredentialsByUser(ctx context.Context, userDID string) (int, error) {
	return d.countCredentialsPresented(ctx, presentedByUser, userDID)
}

// GetCredentialsByUser returns a page of the credentials presented by any DID
// of the user holding userDID, most recently used first.
func (d *DB) GetCredentialsByUser(ctx context.Context, userDID string, limit, offset int) ([]*PresentedCredential, error) {
	return d.listCredentialsPresented(ctx, presentedByUser, userDID, limit, offset)
}

// CountCredentialsByAgent counts the credentials agentDID presented.
func (d *DB) CountCredentialsByAgent(ctx context.Context, agentDID string) (int, error) {
	return d.countCredentialsPresented(ctx, presentedByAgent, agentDID)
}

// GetCredentialsByAgent returns a page of the credentials agentDID presented,
// most recently used first.
func (d *DB) GetCredentialsByAgent(ctx context.Context, agentDID string, limit, offset int) ([]*PresentedCredential, error) {
	return d.listCredentialsPresented(ctx, presentedByAgent, agentDID, limit, offset)
}

// CredentialObserved reports whether credential id appears in any auth evidence.
func (d *DB) CredentialObserved(id string) (bool, error) {
	var ok bool
	err := d.conn.QueryRow(`SELECT EXISTS (SELECT 1 FROM auth_evidence WHERE credential_id = $1)`, id).Scan(&ok)
	return ok, err
}

// SetCredentialStatus sets credential id's status, replacing any earlier one,
// and returns what was stored. status must be in ValidCredentialStatuses.
func (d *DB) SetCredentialStatus(id, status, reason, updatedBy string) (*CredentialStatus, error) {
	cs := &CredentialStatus{}
	err := d.conn.QueryRow(`
		INSERT INTO credentials (credential_id, status, reason, updated_by, updated_at)
		VALUES ($1, $2, $3, $4, NOW())
		ON CONFLICT (credential_id) DO UPDATE SET
			status = EXCLUDED.status, reason = EXCLUDED.reason,
			updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at
		RETURNING status, reason, updated_by, updated_at`,
		id, status, reason, updatedBy,
	).Scan(&cs.Status, &cs.StatusReason, &cs.StatusUpdatedBy, &cs.StatusUpdatedAt)
	if err != nil {
		return nil, err
	}
	return cs, nil
}

// serverOutEvidence runs a query selecting (request_id, destination,
// credential_id, auth_method) from auth_evidence and returns the rows.
func (d *DB) serverOutEvidence(query string, args ...any) ([]*AuthEvidenceRecord, error) {
	rows, err := d.conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuthEvidenceRecord
	for rows.Next() {
		r := &AuthEvidenceRecord{}
		if err := rows.Scan(&r.RequestID, &r.Destination, &r.CredentialID, &r.AuthMethod); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) StoreAuthEvidence(r *AuthEvidenceRecord, orgID string) (inserted bool, err error) {
	res, err := d.conn.Exec(`
		INSERT INTO auth_evidence
		  (request_id, source, run_id, auth_method, credential_id, identity_id, identity_name,
		   auth_status, key_version, destination, organization_id, observed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
		        COALESCE(to_timestamp($12), NOW()))
		ON CONFLICT (request_id, source, destination) DO NOTHING`,
		r.RequestID, r.Source, r.RunID, r.AuthMethod, r.CredentialID, r.IdentityID, r.IdentityName,
		r.AuthStatus, r.KeyVersion, r.Destination, orgID, r.ObservedAt,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// GetAuthEvidenceByIntent returns one intent's evidence, keyed by request id.
//
// The join to new_interactions is the quarantine. Nothing verifies the ids an
// agent puts in an MCP message, so one could name another run's request. Any
// record whose request_id does not appear in a signed chain we already hold
// simply never comes back from this query.
//
// DISTINCT matters: one request can produce several interaction rows when it
// fans out to concurrent children, and the join would otherwise repeat the
// same evidence once per row.
func (d *DB) GetAuthEvidenceByIntent(intentID string) (map[string][]*AuthEvidenceRecord, error) {
	rows, err := d.conn.Query(`
		SELECT DISTINCT e.request_id, e.source, COALESCE(e.run_id, ''),
		       COALESCE(e.auth_method, ''), COALESCE(e.credential_id, ''), e.identity_id, e.identity_name,
		       COALESCE(e.auth_status, ''), COALESCE(e.key_version, ''), COALESCE(e.destination, ''),
		       EXTRACT(EPOCH FROM e.observed_at)::float8
		FROM auth_evidence e
		JOIN new_interactions i
		  ON i.signature = e.request_id
		 AND i.organization_id = e.organization_id
		WHERE i.intent_id = $1`,
		intentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string][]*AuthEvidenceRecord{}
	for rows.Next() {
		r := &AuthEvidenceRecord{}
		if err := rows.Scan(&r.RequestID, &r.Source, &r.RunID, &r.AuthMethod,
			&r.CredentialID, &r.IdentityID, &r.IdentityName, &r.AuthStatus, &r.KeyVersion, &r.Destination, &r.ObservedAt); err != nil {
			return nil, err
		}
		out[r.RequestID] = append(out[r.RequestID], r)
	}
	return out, rows.Err()
}
