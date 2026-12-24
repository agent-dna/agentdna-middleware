package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/lib/pq"
)

const (
	homeTopErrors       = 4  // error codes in HomeReport.TopErrors
	homeLatestIncidents = 12 // newest incidents, overall and per top error
)

// HomePeriod is the period a home report covers: [Start, End). The previous
// period is as long and ends at Start.
type HomePeriod struct {
	Start time.Time
	End   time.Time
	Slot  time.Duration // timeline slot; slots begin at Start
}

// PreviousStart is when the previous period begins.
func (p HomePeriod) PreviousStart() time.Time {
	return p.Start.Add(-p.End.Sub(p.Start))
}

// Slots is how many timeline slots the period has.
func (p HomePeriod) Slots() int {
	return int((p.End.Sub(p.Start) + p.Slot - 1) / p.Slot)
}

// HomeUsage counts agents, tools or apps: all of them, those used in the
// period, and those involved in an incident in the period.
type HomeUsage struct {
	Total        int
	Active       int
	WithIncident int
}

// HomeCodeCount is how many incidents carried a threat code. Code is as
// stored: 0 when the incident has none, and possibly one that is not in
// threat_codes.
type HomeCodeCount struct {
	Code  int
	Count int
}

type HomeSlotCount struct {
	Slot int
	HomeCodeCount
}

type HomeIncident struct {
	InteractionID string
	IntentID      string
	Prompt        string // the intent's first message, as IntentRecord.Title
	Code          int
	Time          time.Time
	Agents        []IntentApp // did and name of each agent in this interaction
	Tools         IntentApps  // every tool its intent called; did is the key_hash
	Apps          []HomeApp   // every destination its intent's tools called
}

// HomeApp is a destination tools call: a resource, as /resources-list has it.
type HomeApp struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type HomeCritical struct {
	IntentID string
	Code     int
	Message  string
	FromName string
	ToName   string
	Time     time.Time
}

// HomeReport is the period's data for the Home page. An incident is an
// interaction with threat = 1. They are counted as rows, as /threats-list
// does, not by signature (see "Counting" in hopid.go).
type HomeReport struct {
	IntentsTotal        int
	IntentsWithIncident int
	Agents              HomeUsage
	Tools               HomeUsage
	Apps                HomeUsage
	Slots               []HomeSlotCount // incidents in the period, by slot and code
	Previous            []HomeCodeCount // incidents in the previous period, by code
	TopErrors           []HomeCodeCount // most common codes in the period, highest first
	Latest              []HomeIncident  // newest first
	LatestCritical      *HomeCritical   // nil when there is none
}

// homeScopeFilter limits rows of new_interactions or new_intents, aliased x,
// to the org ($1) and, unless $2 (the whole org), to the intents in $3.
const homeScopeFilter = `x.organization_id = $1 AND ($2::bool OR x.intent_id = ANY($3::text[]))`

// GetHomeReport builds the Home page's report for the org, or for a user only
// the intents they may see (user_intent_ids) and the agents they may see
// (user_visible_agents). criticalCodes are the codes of critical severity.
//
// Everything is read from one snapshot, so the counts agree with each other
// while new transactions are being stored.
func (d *DB) GetHomeReport(ctx context.Context, orgID string, scope Scope, p HomePeriod, criticalCodes []int64) (*HomeReport, error) {
	tx, err := d.conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// A user's scope is resolved once: the functions are too slow to run
	// again in every query below.
	intentIDs, agentDIDs := []string{}, []string{}
	if !scope.AllOrg {
		if err := tx.QueryRowContext(ctx, `
			SELECT ARRAY(SELECT user_intent_ids($1)), ARRAY(SELECT user_visible_agents($1))`,
			scope.UserDID,
		).Scan(pq.Array(&intentIDs), pq.Array(&agentDIDs)); err != nil {
			return nil, fmt.Errorf("user scope: %w", err)
		}
	}
	scoped := func(args ...any) []any {
		return append([]any{orgID, scope.AllOrg, pq.Array(intentIDs)}, args...)
	}

	r := &HomeReport{}
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COUNT(*) FILTER (WHERE EXISTS (
		           SELECT 1 FROM new_interactions i WHERE i.intent_id = x.intent_id AND i.threat = 1))
		FROM new_intents x
		WHERE `+homeScopeFilter+` AND x.started_at >= $4 AND x.started_at < $5`,
		scoped(p.Start, p.End)...,
	).Scan(&r.IntentsTotal, &r.IntentsWithIncident); err != nil {
		return nil, fmt.Errorf("intents: %w", err)
	}
	if err := homeUsage(ctx, tx, r, scoped(p.Start, p.End, pq.Array(agentDIDs))); err != nil {
		return nil, fmt.Errorf("agents and tools: %w", err)
	}
	if err := homeApps(ctx, tx, r, scoped(p.Start, p.End)); err != nil {
		return nil, fmt.Errorf("apps: %w", err)
	}
	if err := homeIncidentCounts(ctx, tx, r, scoped(p.PreviousStart(), p.End, p.Start, p.Slot.Seconds())); err != nil {
		return nil, fmt.Errorf("incident counts: %w", err)
	}
	r.TopErrors = topHomeCodes(r.Slots)
	if len(r.TopErrors) == 0 {
		return r, nil // no incidents in the period
	}

	top := make([]int64, len(r.TopErrors))
	for i, c := range r.TopErrors {
		top[i] = int64(c.Code)
	}
	if err := homeLatest(ctx, tx, r, scoped(p.Start, p.End, homeLatestIncidents, pq.Array(top))); err != nil {
		return nil, fmt.Errorf("latest incidents: %w", err)
	}

	c := &HomeCritical{}
	err = tx.QueryRowContext(ctx, `
		SELECT x.intent_id, t.threat_code, t.message,
		       COALESCE(x.initiator_name, ''), COALESCE(x.interacted_to_name, ''), x.time
		FROM new_interactions x
		JOIN threats t ON t.id = x.threat_id
		WHERE `+homeScopeFilter+` AND x.threat = 1 AND x.time >= $4 AND x.time < $5
		  AND t.threat_code = ANY($6)
		ORDER BY x.time DESC, x.interaction_id DESC
		LIMIT 1`,
		scoped(p.Start, p.End, pq.Array(criticalCodes))...,
	).Scan(&c.IntentID, &c.Code, &c.Message, &c.FromName, &c.ToName, &c.Time)
	if err == nil {
		r.LatestCritical = c
	} else if err != sql.ErrNoRows {
		return nil, fmt.Errorf("latest critical: %w", err)
	}
	return r, nil
}

// homeUsage fills r.Agents and r.Tools. args: scope, start, end, visible agents.
//
// The agents are those /agents-list counts, and the tools those /tools-list
// does; a user's tools are the ones in their intents, since tools have no
// owner. "Active" classifies hops as obsHopKind does: an agent is active when
// it met a user, a tool or another agent, and a tool when an agent called it.
func homeUsage(ctx context.Context, tx *sql.Tx, r *HomeReport, args []any) error {
	return tx.QueryRowContext(ctx, `
		WITH users AS MATERIALIZED (
			SELECT DISTINCT unnest(dids) AS did FROM user_dids
		), agents AS MATERIALIZED (
			SELECT a.did FROM new_agents a
			WHERE a.organization_id = $1
			  AND CASE WHEN $2::bool THEN a.did NOT IN (
			               SELECT unnest(ud.dids) FROM user_dids ud
			               JOIN new_org_users u ON u.email = ud.email WHERE u.organization_id = $1)
			           ELSE a.did = ANY($6::text[]) END
		), tools AS MATERIALIZED (
			SELECT t.key_hash FROM new_tools t
			WHERE t.organization_id = $1
			  AND ($2::bool OR t.key_hash IN (
			           SELECT unnest(x.tool_keys) FROM new_interactions x WHERE `+homeScopeFilter+`))
		), pairs AS MATERIALIZED (
			SELECT x.initiator_did AS f, COALESCE(tool.key_hash, x.interacted_to_did) AS t,
			       tool.key_hash IS NOT NULL AS to_tool, BOOL_OR(x.threat = 1) AS incident
			FROM new_interactions x
			LEFT JOIN LATERAL unnest(x.tool_keys) AS tool(key_hash) ON TRUE
			WHERE `+homeScopeFilter+` AND x.time >= $4 AND x.time < $5
			GROUP BY 1, 2, 3
		), kinds AS MATERIALIZED (
			SELECT p.f, p.t, CASE
				WHEN p.f IN (SELECT did FROM users) AND ta.did IS NOT NULL THEN 'user_agent'
				WHEN fa.did IS NOT NULL AND p.to_tool THEN 'agent_tool'
				WHEN fa.did IS NOT NULL AND ta.did IS NOT NULL AND p.f <> p.t THEN 'agent_agent'
				END AS kind
			FROM pairs p
			LEFT JOIN new_agents fa ON fa.did = p.f
			LEFT JOIN new_agents ta ON ta.did = p.t
		), active AS (
			SELECT f AS did FROM kinds WHERE kind IN ('agent_tool', 'agent_agent')
			UNION
			SELECT t FROM kinds WHERE kind IS NOT NULL
		), hit AS (
			SELECT f AS did FROM pairs WHERE incident
			UNION
			SELECT t FROM pairs WHERE incident
		)
		SELECT (SELECT COUNT(*) FROM agents),
		       (SELECT COUNT(*) FROM agents WHERE did IN (SELECT did FROM active)),
		       (SELECT COUNT(*) FROM agents WHERE did IN (SELECT did FROM hit)),
		       (SELECT COUNT(*) FROM tools),
		       (SELECT COUNT(*) FROM tools WHERE key_hash IN (SELECT t FROM kinds WHERE kind = 'agent_tool')),
		       (SELECT COUNT(*) FROM tools WHERE key_hash IN (SELECT did FROM hit))`,
		args...,
	).Scan(&r.Agents.Total, &r.Agents.Active, &r.Agents.WithIncident,
		&r.Tools.Total, &r.Tools.Active, &r.Tools.WithIncident)
}

// homeApps fills r.Apps: the destinations tools called, grouped as
// /resources-list does. A destination belongs to the interaction whose
// evidence reported it, so it is active, or has an incident, when that
// interaction is in the period. args: scope, start, end.
func homeApps(ctx context.Context, tx *sql.Tx, r *HomeReport, args []any) error {
	return tx.QueryRowContext(ctx, `
		WITH used AS (
			SELECT e.destination, BOOL_OR(x.threat = 1) AS incident
			FROM new_interactions x
			JOIN auth_evidence e ON e.request_id = x.signature
			WHERE `+homeScopeFilter+` AND x.time >= $4 AND x.time < $5
			  AND x.signature <> '' AND e.source = 'server_out' AND e.destination <> ''
			GROUP BY e.destination
		), apps AS (
			SELECT g.resource_id, BOOL_OR(u.incident) AS incident
			FROM used u CROSS JOIN LATERAL resource_for_url(u.destination) g
			WHERE g.resource_id <> ''
			GROUP BY g.resource_id
		)
		SELECT (SELECT COUNT(DISTINCT g.resource_id) FROM resource_access_groups g
		        JOIN new_intents x ON x.intent_id = g.intent_id WHERE `+homeScopeFilter+`),
		       (SELECT COUNT(*) FROM apps),
		       (SELECT COUNT(*) FROM apps WHERE incident)`,
		args...,
	).Scan(&r.Apps.Total, &r.Apps.Active, &r.Apps.WithIncident)
}

// homeIncidentCounts fills r.Slots and r.Previous. Every incident total in
// the report is a sum of these, so they always add up. args: scope, previous
// start, end, start, slot seconds.
func homeIncidentCounts(ctx context.Context, tx *sql.Tx, r *HomeReport, args []any) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT CASE WHEN x.time < $6::timestamptz THEN -1
		            ELSE FLOOR(EXTRACT(EPOCH FROM x.time - $6::timestamptz) / $7::numeric)::int END,
		       COALESCE(t.threat_code, 0), COUNT(*)
		FROM new_interactions x
		LEFT JOIN threats t ON t.id = x.threat_id
		WHERE `+homeScopeFilter+` AND x.threat = 1 AND x.time >= $4 AND x.time < $5
		GROUP BY 1, 2
		ORDER BY 1, 2`,
		args...,
	)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var c HomeSlotCount
		if err := rows.Scan(&c.Slot, &c.Code, &c.Count); err != nil {
			return err
		}
		if c.Slot < 0 {
			r.Previous = append(r.Previous, c.HomeCodeCount)
		} else {
			r.Slots = append(r.Slots, c)
		}
	}
	return rows.Err()
}

// topHomeCodes returns the homeTopErrors most common codes, highest count
// first; equal counts go by code.
func topHomeCodes(slots []HomeSlotCount) []HomeCodeCount {
	byCode := map[int]int{}
	for _, s := range slots {
		byCode[s.Code] += s.Count
	}
	out := make([]HomeCodeCount, 0, len(byCode))
	for code, n := range byCode {
		out = append(out, HomeCodeCount{Code: code, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Code < out[j].Code
	})
	return out[:min(len(out), homeTopErrors)]
}

// homeLatest fills r.Latest with the newest incidents overall plus the newest
// of each top code, each once. args: scope, start, end, limit, top codes.
func homeLatest(ctx context.Context, tx *sql.Tx, r *HomeReport, args []any) error {
	rows, err := tx.QueryContext(ctx, `
		WITH ranked AS (
			SELECT x.interaction_id, x.intent_id, x.time, COALESCE(t.threat_code, 0) AS code,
			       x.initiator_did, x.initiator_name, x.interacted_to_did, x.interacted_to_name,
			       ROW_NUMBER() OVER (ORDER BY x.time DESC, x.interaction_id DESC) AS n,
			       ROW_NUMBER() OVER (PARTITION BY COALESCE(t.threat_code, 0)
			                          ORDER BY x.time DESC, x.interaction_id DESC) AS n_code
			FROM new_interactions x
			LEFT JOIN threats t ON t.id = x.threat_id
			WHERE `+homeScopeFilter+` AND x.threat = 1 AND x.time >= $4 AND x.time < $5
		)
		SELECT k.interaction_id, k.intent_id, k.time, k.code,
		       COALESCE((SELECT message FROM new_interactions
		                 WHERE intent_id = k.intent_id ORDER BY time ASC LIMIT 1), ''),
		       COALESCE(fa.did, ''), COALESCE(NULLIF(fa.name, ''), k.initiator_name, ''),
		       COALESCE(ta.did, ''), COALESCE(NULLIF(ta.name, ''), k.interacted_to_name, ''),
		       COALESCE((SELECT JSONB_AGG(DISTINCT JSONB_BUILD_OBJECT('did', a.key_hash, 'name', a.name))
		                 FROM new_interactions i JOIN new_tools a ON a.key_hash = ANY(i.tool_keys)
		                 WHERE i.intent_id = k.intent_id), '[]'),
		       COALESCE((SELECT JSONB_AGG(DISTINCT JSONB_BUILD_OBJECT('id', g.resource_id, 'name', g.resource_name))
		                 FROM resource_access_groups g WHERE g.intent_id = k.intent_id), '[]')
		FROM ranked k
		LEFT JOIN new_agents fa ON fa.did = k.initiator_did
		LEFT JOIN new_agents ta ON ta.did = k.interacted_to_did
		WHERE k.n <= $6 OR (k.n_code <= $6 AND k.code = ANY($7))
		ORDER BY k.n`,
		args...,
	)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var i HomeIncident
		var from, to IntentApp
		var apps []byte
		if err := rows.Scan(&i.InteractionID, &i.IntentID, &i.Time, &i.Code, &i.Prompt,
			&from.DID, &from.Name, &to.DID, &to.Name, &i.Tools, &apps); err != nil {
			return err
		}
		if err := json.Unmarshal(apps, &i.Apps); err != nil {
			return err
		}
		if from.DID != "" {
			i.Agents = append(i.Agents, from)
		}
		if to.DID != "" && to.DID != from.DID {
			i.Agents = append(i.Agents, to)
		}
		r.Latest = append(r.Latest, i)
	}
	return rows.Err()
}
