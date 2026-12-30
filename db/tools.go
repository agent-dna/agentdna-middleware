package db

import (
	"database/sql"
	"fmt"
	"log"
	"math"
	"time"

	"github.com/lib/pq"
)

// Tools. A tool is the MCP server or gateway an agent calls. It has no DID and
// never signs an envelope: it is known only from the auth evidence it sends.
// res_info in that evidence carries its name and the hash of its gateway API
// key, and the hash is the tool's id.
//
//	auth_evidence.request_id = new_interactions.signature
//
// ties a tool to the interactions that reached it. The tools of an interaction
// are kept in new_interactions.tool_keys, and new_tools holds each tool's
// totals over them. SyncTools keeps both current.
//
// Apps are something else: the destinations tools call (see "Resources" in
// db.go).

// toolEvidenceSources are the evidence sources that name a tool: what a server
// received, and what it sent when it called a destination. SDKs before the
// sealed credential fields named the tool only on server_out.
var toolEvidenceSources = []string{"server_in", "server_out"}

// ToolRecord is a new_tools row. Requests are counted once each, by signature
// (see "Counting" in hopid.go).
type ToolRecord struct {
	KeyHash           string
	Name              string
	TotalInteractions int
	Incidents         []int64  // the threat code of each incident, oldest first; 0 when it had none
	Intents           []string // ids of the intents that called the tool
	LastInteractedAt  *time.Time
	AgentsList        []string // DIDs of the agents that called the tool
}

// Score is the share of the tool's interactions without an incident, in
// percent; 100 for a tool with no interactions.
func (t *ToolRecord) Score() float64 {
	if t.TotalInteractions == 0 {
		return 100
	}
	s := (1 - float64(len(t.Incidents))/float64(t.TotalInteractions)) * 100
	return math.Round(s*100) / 100
}

// createToolsTable creates new_tools, and reports whether it did. A table from
// before tools were known by key_hash (it has a did column) is dropped with
// its rows: they can't be matched to a key hash.
func createToolsTable(conn *sql.DB) (created bool, err error) {
	var exists, old bool
	if err := conn.QueryRow(`
		SELECT COUNT(*) > 0, COALESCE(BOOL_OR(column_name = 'did'), FALSE)
		FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'new_tools'`,
	).Scan(&exists, &old); err != nil {
		return false, fmt.Errorf("new_tools: read columns: %w", err)
	}
	if exists && !old {
		return false, nil
	}

	tx, err := conn.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() // no-op after Commit
	if _, err := tx.Exec(`SET LOCAL lock_timeout = '` + migrationLockTimeout + `'`); err != nil {
		return false, err
	}
	if old {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM new_tools`).Scan(&n); err != nil {
			return false, fmt.Errorf("new_tools: count old rows: %w", err)
		}
		if _, err := tx.Exec(`DROP TABLE new_tools`); err != nil {
			return false, fmt.Errorf("new_tools: drop the old table: %w", err)
		}
		log.Printf("[db] new_tools: dropped the did-based table and its %d row(s)", n)
	}
	if _, err := tx.Exec(`
		CREATE TABLE new_tools (
			key_hash           TEXT PRIMARY KEY,
			name               TEXT NOT NULL DEFAULT '',
			organization_id    TEXT NOT NULL DEFAULT '',
			total_interactions INTEGER NOT NULL DEFAULT 0,
			incidents          INT[] NOT NULL DEFAULT '{}',
			intents            TEXT[] NOT NULL DEFAULT '{}',
			last_interacted_at TIMESTAMPTZ,
			agents_list        TEXT[] NOT NULL DEFAULT '{}'
		)`); err != nil {
		return false, fmt.Errorf("new_tools: create: %w", err)
	}
	return true, tx.Commit()
}

// addToolKeysColumn adds new_interactions.tool_keys: the key_hash of every
// tool that reported evidence for the interaction. Usually none or one; more
// when a gateway and the server behind it both report.
func addToolKeysColumn(conn *sql.DB) error {
	return addMissingColumns(conn, "new_interactions", []column{
		{"tool_keys", "TEXT[] NOT NULL DEFAULT '{}'"},
	},
		`CREATE INDEX IF NOT EXISTS idx_interactions_tool_keys ON new_interactions USING GIN (tool_keys)`,
	)
}

// SyncTools registers the tools named in the evidence of the requests with
// these signatures, links them to those requests' interactions, and refreshes
// the tools' totals.
//
// Evidence and the signed chain arrive in either order, so it is called after
// either is committed; the later call finds both. Until the interaction lands
// the tool is registered with nothing counted. Running it again changes
// nothing.
//
// The steps are separate transactions so that no two row locks of different
// tables are ever held together.
func (d *DB) SyncTools(signatures []string) error {
	if len(signatures) == 0 {
		return nil
	}
	sigs := pq.Array(signatures)

	// The newest name wins, so a renamed server shows its new name.
	rows, err := d.conn.Query(`
		INSERT INTO new_tools AS t (key_hash, name, organization_id)
		SELECT DISTINCT ON (res_key_hash) res_key_hash, res_name, COALESCE(organization_id, '')
		FROM auth_evidence
		WHERE request_id = ANY($1) AND source = ANY($2) AND res_key_hash <> ''
		ORDER BY res_key_hash, res_name = '', observed_at DESC
		ON CONFLICT (key_hash) DO UPDATE
			SET name = COALESCE(NULLIF(EXCLUDED.name, ''), t.name)
		RETURNING key_hash`,
		sigs, pq.Array(toolEvidenceSources))
	if err != nil {
		return fmt.Errorf("register tools: %w", err)
	}
	keys, err := scanStrings(rows)
	if err != nil {
		return fmt.Errorf("register tools: %w", err)
	}
	if len(keys) == 0 {
		return nil
	}

	if err := d.linkTools(sigs); err != nil {
		return fmt.Errorf("link tools: %w", err)
	}
	return d.refreshTools(keys)
}

// linkTools sets tool_keys on the interactions with these signatures. Rows are
// locked in interaction_id order, as recomputeWarningChunk does, so the two
// queue rather than deadlock.
func (d *DB) linkTools(sigs any) error {
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() // no-op after Commit
	if _, err := tx.Exec(`
		SELECT 1 FROM new_interactions WHERE signature = ANY($1)
		ORDER BY interaction_id FOR UPDATE`, sigs); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE new_interactions i SET tool_keys = e.keys
		FROM (
			SELECT request_id, organization_id, ARRAY_AGG(DISTINCT res_key_hash ORDER BY res_key_hash) AS keys
			FROM auth_evidence
			WHERE request_id = ANY($1) AND request_id <> '' AND source = ANY($2) AND res_key_hash <> ''
			GROUP BY request_id, organization_id
		) e
		WHERE i.signature = e.request_id AND i.organization_id = e.organization_id
		  AND i.tool_keys <> e.keys`,
		sigs, pq.Array(toolEvidenceSources)); err != nil {
		return err
	}
	return tx.Commit()
}

// refreshTools recomputes the totals of these tools from the interactions
// linked to them. The rows are locked first, so of two refreshes the later one
// reads everything the earlier one saw, and an older result never overwrites a
// newer one.
func (d *DB) refreshTools(keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	tx, err := d.conn.Begin()
	if err != nil {
		return fmt.Errorf("refresh tools: %w", err)
	}
	defer tx.Rollback() // no-op after Commit
	if _, err := tx.Exec(`
		SELECT 1 FROM new_tools WHERE key_hash = ANY($1)
		ORDER BY key_hash FOR UPDATE`, pq.Array(keys)); err != nil {
		return fmt.Errorf("refresh tools: lock: %w", err)
	}
	if _, err := tx.Exec(`
		WITH hops AS (
			-- One row per request: every txn of an intent stores its own copy.
			SELECT DISTINCT ON (t.key_hash, COALESCE(NULLIF(i.signature, ''), i.interaction_id))
			       t.key_hash, i.interaction_id, i.intent_id, i.initiator_did, i.time, i.threat,
			       COALESCE(th.threat_code, 0) AS code
			FROM new_tools t
			JOIN new_interactions i ON i.tool_keys @> ARRAY[t.key_hash]
			LEFT JOIN threats th ON th.id = i.threat_id
			WHERE t.key_hash = ANY($1)
			ORDER BY t.key_hash, COALESCE(NULLIF(i.signature, ''), i.interaction_id), i.threat DESC, i.interaction_id
		), totals AS (
			SELECT t.key_hash,
			       COUNT(h.key_hash) AS total,
			       COALESCE(ARRAY_AGG(h.code ORDER BY h.time, h.interaction_id) FILTER (WHERE h.threat = 1), '{}') AS incidents,
			       COALESCE(ARRAY_AGG(DISTINCT h.intent_id) FILTER (WHERE h.intent_id <> ''), '{}') AS intents,
			       MAX(h.time) AS last_at,
			       COALESCE(ARRAY_AGG(DISTINCT a.did) FILTER (WHERE a.did IS NOT NULL), '{}') AS agents
			FROM new_tools t
			LEFT JOIN hops h ON h.key_hash = t.key_hash
			LEFT JOIN new_agents a ON a.did = h.initiator_did
			WHERE t.key_hash = ANY($1)
			GROUP BY t.key_hash
		)
		UPDATE new_tools t
		SET total_interactions = s.total, incidents = s.incidents, intents = s.intents,
		    last_interacted_at = s.last_at, agents_list = s.agents
		FROM totals s
		WHERE t.key_hash = s.key_hash`, pq.Array(keys)); err != nil {
		return fmt.Errorf("refresh tools: %w", err)
	}
	return tx.Commit()
}

// backfillTools fills an empty new_tools from the server_out evidence already
// stored. Requests that named a tool only on server_in are left out on purpose:
// those count from the evidence that arrives, not from old records.
func (d *DB) backfillTools() error {
	rows, err := d.conn.Query(`
		SELECT DISTINCT request_id FROM auth_evidence WHERE source = 'server_out' AND res_key_hash <> ''`)
	if err != nil {
		return err
	}
	sigs, err := scanStrings(rows)
	if err != nil {
		return err
	}
	return d.SyncTools(sigs)
}

func scanStrings(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

const toolSelect = `
	SELECT key_hash, name, total_interactions, incidents, intents, last_interacted_at, agents_list
	FROM new_tools`

func scanTool(s interface{ Scan(...any) error }) (*ToolRecord, error) {
	r := &ToolRecord{}
	var last sql.NullTime
	if err := s.Scan(&r.KeyHash, &r.Name, &r.TotalInteractions, pq.Array(&r.Incidents), pq.Array(&r.Intents),
		&last, pq.Array(&r.AgentsList)); err != nil {
		return nil, err
	}
	if last.Valid {
		r.LastInteractedAt = &last.Time
	}
	return r, nil
}

// GetTool finds an org's tool by key hash, or else by name. When several share
// the name, the most recently used one is returned.
func (d *DB) GetTool(keyHashOrName, orgID string) (*ToolRecord, error) {
	return scanTool(d.conn.QueryRow(toolSelect+`
		WHERE organization_id = $1 AND (key_hash = $2 OR name = $2)
		ORDER BY key_hash = $2 DESC, last_interacted_at DESC NULLS LAST, key_hash
		LIMIT 1`, orgID, keyHashOrName))
}

// CountToolsByOrg counts every tool of the org, including ones whose
// interactions have not landed yet.
func (d *DB) CountToolsByOrg(orgID string) (int, error) {
	var total int
	err := d.conn.QueryRow(`SELECT COUNT(*) FROM new_tools WHERE organization_id = $1`, orgID).Scan(&total)
	return total, err
}

// GetToolsByOrg returns a page of the org's tools, most used first.
func (d *DB) GetToolsByOrg(orgID string, limit, offset int) ([]*ToolRecord, error) {
	rows, err := d.conn.Query(toolSelect+`
		WHERE organization_id = $1
		ORDER BY total_interactions DESC, key_hash
		LIMIT $2 OFFSET $3`, orgID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ToolRecord
	for rows.Next() {
		r, err := scanTool(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ToolVolume is a tool's traffic, within whatever scope it was read for.
type ToolVolume struct {
	Name              string
	TotalInteractions int
	TotalThreats      int
}
