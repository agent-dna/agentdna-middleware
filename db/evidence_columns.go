package db

import (
	"database/sql"
	"fmt"
	"log"
	"strings"

	"github.com/lib/pq"
)

// AuthCheck is one check an observation point ran on a request, as it reported
// it: check_type such as "grade", "cbac" or "safelist", status such as
// "passed", "failed" or "skipped". Values are kept as sent, so a new check
// type needs no change here. Stored in auth_evidence.checks as JSONB.
type AuthCheck struct {
	CheckType string `json:"check_type"`
	Status    string `json:"status"`
	Message   string `json:"message"`
}

// column is one column addMissingColumns may add: its name and the rest of its
// definition, as it goes after ADD COLUMN.
type column struct {
	name string
	def  string
}

// migrationLockTimeout bounds how long a startup ALTER waits for its table.
const migrationLockTimeout = "10s"

// addMissingColumns adds the columns of table that don't exist yet, then runs
// after (such as CREATE INDEX for them), all in one transaction.
//
// It only takes a lock when there is something to add. ALTER TABLE takes an
// ACCESS EXCLUSIVE lock even when every column already exists, and a waiting
// lock request queues every later reader and writer behind it, so an
// unconditional ALTER on each start can stall the whole table behind one long
// query. When a column is missing it waits at most migrationLockTimeout and
// returns an error rather than queue.
func addMissingColumns(conn *sql.DB, table string, cols []column, after ...string) error {
	names := make([]string, len(cols))
	for i, c := range cols {
		names[i] = c.name
	}
	rows, err := conn.Query(`
		SELECT column_name FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1 AND column_name = ANY($2)`,
		table, pq.Array(names))
	if err != nil {
		return fmt.Errorf("%s: read columns: %w", table, err)
	}
	have := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return fmt.Errorf("%s: read columns: %w", table, err)
		}
		have[n] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%s: read columns: %w", table, err)
	}

	var adds, added []string
	for _, c := range cols {
		if !have[c.name] {
			adds = append(adds, "ADD COLUMN IF NOT EXISTS "+c.name+" "+c.def)
			added = append(added, c.name)
		}
	}
	if len(adds) == 0 {
		return nil
	}

	tx, err := conn.Begin()
	if err != nil {
		return fmt.Errorf("%s: begin: %w", table, err)
	}
	defer tx.Rollback() // no-op after Commit
	stmts := append([]string{
		`SET LOCAL lock_timeout = '` + migrationLockTimeout + `'`,
		`ALTER TABLE ` + table + ` ` + strings.Join(adds, ", "),
	}, after...)
	for _, stmt := range stmts {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("%s: add %s: %w", table, strings.Join(added, ", "), err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%s: commit: %w", table, err)
	}
	log.Printf("[db] %s: added column(s) %s", table, strings.Join(added, ", "))
	return nil
}

// addInteractionColumns adds the new_interactions columns added after the
// table was first created.
func addInteractionColumns(conn *sql.DB) error {
	return addMissingColumns(conn, "new_interactions", []column{
		{"type", "TEXT DEFAULT ''"},
		{"direction", "TEXT DEFAULT ''"},
		{"signature", "TEXT NOT NULL DEFAULT ''"},
		{"hash", "TEXT NOT NULL DEFAULT ''"},
		// JSON (not JSONB): JSON keeps the input text exactly, JSONB reorders
		// keys and strips whitespace. raw_data must be the envelope exactly as
		// received.
		{"raw_data", "JSON NOT NULL DEFAULT '{}'::json"},
		{"message", "TEXT DEFAULT ''"},
		{"threat_id", "TEXT NOT NULL DEFAULT ''"},
		// warning_codes: the 51xx codes that currently apply to this
		// interaction, computed by RecomputeWarnings from its auth evidence,
		// the destinations' trust status and the credentials' status. Rebuilt
		// whole on every recompute, so a code that stops applying disappears.
		{"warning_codes", "INT[] NOT NULL DEFAULT '{}'"},
	})
}

// addAuthEvidenceColumns adds the auth_evidence columns added after the table
// was first created, among them the ones observation points started sending
// later: the intent the request ran under, the checks run on it, and the API /
// MCP gateway or server that saw it (res_info).
//
// intent_id is as the observer reported it, never verified: which intent a
// record belongs to is still decided by joining request_id to a signed
// interaction (GetAuthEvidenceByIntent).
func addAuthEvidenceColumns(conn *sql.DB) error {
	return addMissingColumns(conn, "auth_evidence", []column{
		{"identity_name", "TEXT"},
		{"intent_id", "TEXT NOT NULL DEFAULT ''"},
		{"checks", "JSONB NOT NULL DEFAULT '[]'"},
		{"res_name", "TEXT NOT NULL DEFAULT ''"},
		{"res_key_hash", "TEXT NOT NULL DEFAULT ''"},
		// NULL in any of these means the observer could not tell, never "none"
		// or "no limits". The last four are the token's own unverified claims.
		{"status_code", "INTEGER"},
		{"sealed_credential_id", "TEXT"},
		{"audience", "TEXT[]"},
		{"expires_at", "TIMESTAMPTZ"},
		{"scopes", "TEXT[]"},
		{"roles", "TEXT[]"},
	},
		// CREATE INDEX locks the table too, so it is only made with the columns.
		`CREATE INDEX IF NOT EXISTS idx_auth_evidence_intent ON auth_evidence (intent_id) WHERE intent_id <> ''`,
	)
}

// keepEveryCall makes auth_evidence unique by request, source, destination and
// time. The primary key it had before left out the time, so only the first call
// a request made to each destination was kept. Like addMissingColumns, it takes
// a lock only when there is something to change.
func keepEveryCall(conn *sql.DB) error {
	var done bool
	if err := conn.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_indexes
		WHERE schemaname = current_schema() AND indexname = 'auth_evidence_call_idx')`).Scan(&done); err != nil {
		return fmt.Errorf("auth_evidence: read indexes: %w", err)
	}
	if done {
		return nil
	}
	tx, err := conn.Begin()
	if err != nil {
		return fmt.Errorf("auth_evidence: begin: %w", err)
	}
	defer tx.Rollback() // no-op after Commit
	for _, stmt := range []string{
		`SET LOCAL lock_timeout = '` + migrationLockTimeout + `'`,
		`ALTER TABLE auth_evidence DROP CONSTRAINT IF EXISTS auth_evidence_pkey`,
		`CREATE UNIQUE INDEX IF NOT EXISTS auth_evidence_call_idx ON auth_evidence (request_id, source, destination, observed_at)`,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("auth_evidence: keep every call: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("auth_evidence: commit: %w", err)
	}
	log.Printf("[db] auth_evidence: now keeps every call a request makes")
	return nil
}

// createIndexIfMissing runs ddl, a CREATE INDEX IF NOT EXISTS, only when no
// index called name exists yet. CREATE INDEX locks its table against writes
// before it checks IF NOT EXISTS, so running it on every start waits for any
// write in progress and holds up every write queued behind it.
func createIndexIfMissing(conn *sql.DB, name, ddl string) {
	var exists bool
	if err := conn.QueryRow(
		`SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1)`, name,
	).Scan(&exists); err != nil {
		log.Printf("[db] index %s: check failed: %v", name, err)
		return
	}
	if exists {
		return
	}
	if _, err := conn.Exec(ddl); err != nil {
		log.Printf("[db] index %s: create failed: %v", name, err)
		return
	}
	log.Printf("[db] index %s: created", name)
}
