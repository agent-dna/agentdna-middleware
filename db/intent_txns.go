package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ChainStatus is where a txn stands on chain. It is stored per txn in
// intent_txns.chain_status, and summed up per intent in
// new_intents.chain_status (see refreshChainStatus). It says nothing about the
// workflow itself: a failed txn's hops, threats and tools are stored and
// counted like any other's.
type ChainStatus int

const (
	ChainProcessing ChainStatus = 0 // stored, outcome not known yet
	ChainSuccessful ChainStatus = 1 // confirmed by /rubix/v1/signature
	ChainFailed     ChainStatus = 2 // the node rejected it or never took it
)

// IntentTxn is one txn of an intent. Branch is the number its interaction ids
// carry (<intentID>-<branch>.<n>).
type IntentTxn struct {
	Branch        int
	ChainStatus   ChainStatus
	TransactionID string // on-chain id, once confirmed
	Error         string // why it failed, or why its outcome is unknown
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// createIntentTxns adds new_intents.chain_status and the intent_txns table,
// and carries over the unresolved txns of pending_branches, which it replaces.
func createIntentTxns(conn *sql.DB) error {
	// Default 1: until now a failed txn's rows were deleted, so the intents
	// already stored are successful ones.
	if err := addMissingColumns(conn, "new_intents", []column{
		{"chain_status", "INTEGER NOT NULL DEFAULT 1"},
	}); err != nil {
		return err
	}
	if _, err := conn.Exec(`
		CREATE TABLE IF NOT EXISTS intent_txns (
			id             BIGSERIAL PRIMARY KEY,
			intent_id      TEXT NOT NULL,
			branch         INTEGER NOT NULL,
			chain_status   INTEGER NOT NULL DEFAULT 0, -- 0 processing, 1 successful, 2 failed
			req_id         TEXT UNIQUE,                -- the /tx response's result.id, which /signature names
			transaction_id TEXT NOT NULL DEFAULT '',
			error          TEXT NOT NULL DEFAULT '',
			raw_body       BYTEA,                      -- the /tx request exactly as received
			created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (intent_id, branch)
		)`); err != nil {
		return fmt.Errorf("intent_txns: %w", err)
	}

	// A row in pending_branches is a txn whose /signature was never resolved.
	// The old table is left in place; running this again copies nothing twice.
	var hasPending bool
	if err := conn.QueryRow(`SELECT to_regclass('pending_branches') IS NOT NULL`).Scan(&hasPending); err != nil {
		return fmt.Errorf("pending_branches: %w", err)
	}
	if !hasPending {
		return nil
	}
	if _, err := conn.Exec(`
		WITH moved AS (
			INSERT INTO intent_txns (intent_id, branch, chain_status, req_id, created_at, updated_at)
			SELECT p.intent_id, p.branch::int, 0, p.req_id, p.created_at, p.created_at
			FROM (SELECT req_id, intent_id, created_at,
			             substring(payload::json->'insertedIds'->>0 FROM '-([0-9]+)\.[0-9]+$') AS branch
			      FROM pending_branches) p
			JOIN new_intents ni ON ni.intent_id = p.intent_id
			WHERE p.branch IS NOT NULL
			ON CONFLICT DO NOTHING
			RETURNING intent_id
		)
		UPDATE new_intents SET chain_status = 0 WHERE intent_id IN (SELECT intent_id FROM moved)`); err != nil {
		return fmt.Errorf("copy pending_branches: %w", err)
	}
	return nil
}

// StoreTxn records a txn of intentID, in the same transaction as its hops, and
// returns the id the later status updates use. The intent row must be stored
// already.
func (t *IntentTx) StoreTxn(intentID string, branch int, status ChainStatus, rawBody []byte) (int64, error) {
	var id int64
	if err := t.tx.QueryRow(
		`INSERT INTO intent_txns (intent_id, branch, chain_status, raw_body) VALUES ($1, $2, $3, $4) RETURNING id`,
		intentID, branch, status, rawBody,
	).Scan(&id); err != nil {
		return 0, err
	}
	return id, refreshChainStatus(t.tx, intentID)
}

// refreshChainStatus recomputes new_intents.chain_status from the intent's
// txns: failed if any failed, else processing if any is unresolved, else
// successful. It must run under the intent's lock.
func refreshChainStatus(tx *sql.Tx, intentID string) error {
	_, err := tx.Exec(`
		UPDATE new_intents SET chain_status = (
			SELECT CASE WHEN bool_or(chain_status = 2) THEN 2
			            WHEN bool_or(chain_status = 0) THEN 0
			            ELSE 1 END
			FROM intent_txns WHERE intent_id = $1)
		WHERE intent_id = $1`, intentID)
	return err
}

// SetTxnReqID records the /tx response's result.id, the only way to find the
// txn again when /signature arrives as a separate HTTP request.
func (d *DB) SetTxnReqID(txnID int64, reqID string) error {
	_, err := d.conn.Exec(`UPDATE intent_txns SET req_id = $2, updated_at = NOW() WHERE id = $1`, txnID, reqID)
	return err
}

// FailTxn marks a txn failed because of what /tx answered.
func (d *DB) FailTxn(txnID int64, reason string) error {
	_, err := d.resolveTxn(`id = $1`, txnID, ChainFailed, "", reason)
	return err
}

// FailTxnByReqID marks the txn /signature named failed. A confirmed txn stays
// successful. found is false when no txn has that id.
func (d *DB) FailTxnByReqID(reqID, reason string) (found bool, err error) {
	return d.resolveTxn(`req_id = $1`, reqID, ChainFailed, "", reason)
}

// ConfirmTxn marks the txn /signature named successful.
func (d *DB) ConfirmTxn(reqID, transactionID string) (found bool, err error) {
	return d.resolveTxn(`req_id = $1`, reqID, ChainSuccessful, transactionID, "")
}

// NoteTxnError records why an unresolved txn's outcome is unknown. It stays
// processing: it may have reached the chain.
func (d *DB) NoteTxnError(reqID, reason string) error {
	_, err := d.conn.Exec(
		`UPDATE intent_txns SET error = $2, updated_at = NOW() WHERE req_id = $1 AND chain_status = 0`, reqID, cleanText(reason))
	return err
}

// cleanText drops what a TEXT column rejects. These strings come from the
// node, and a status update must not be lost over one of them.
func cleanText(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
}

func (d *DB) resolveTxn(where string, key any, status ChainStatus, transactionID, reason string) (found bool, err error) {
	var id int64
	var intentID string
	err = d.conn.QueryRow(`SELECT id, intent_id FROM intent_txns WHERE `+where, key).Scan(&id, &intentID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, d.WithIntentLock(intentID, func(t *IntentTx) error {
		if _, err := t.tx.Exec(`
			UPDATE intent_txns SET chain_status = $2, transaction_id = $3, error = $4, updated_at = NOW()
			WHERE id = $1 AND chain_status <> 1`, id, status, cleanText(transactionID), cleanText(reason)); err != nil {
			return err
		}
		return refreshChainStatus(t.tx, intentID)
	})
}

// GetIntentTxns returns the intent's txns in branch order. Txns stored before
// intent_txns existed have no row; they were successful.
func (d *DB) GetIntentTxns(intentID string) ([]*IntentTxn, error) {
	rows, err := d.conn.Query(`
		SELECT branch, chain_status, transaction_id, error, created_at, updated_at
		FROM intent_txns WHERE intent_id = $1 ORDER BY branch`, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*IntentTxn
	for rows.Next() {
		t := &IntentTxn{}
		if err := rows.Scan(&t.Branch, &t.ChainStatus, &t.TransactionID, &t.Error, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
