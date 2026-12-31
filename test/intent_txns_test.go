package test

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	"agentdna-ratelimit-auth/db"
)

// Needs a disposable Postgres: TEST_DATABASE_URL=postgres://... go test ./test/
//
// A txn that fails on chain keeps everything it stored; only its chain status
// and the intent's change.
func TestIntentTxnStatus(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	d := db.New(dsn)
	defer d.Close()
	conn := openConn(t, dsn)

	const org, id = "txtest-org", "txtest-i1"
	cleanup := func() {
		conn.Exec(`DROP TABLE IF EXISTS pending_branches`)
		conn.Exec(`DELETE FROM intent_txns WHERE intent_id LIKE 'txtest-%'`)
		conn.Exec(`DELETE FROM new_interactions WHERE organization_id = $1`, org)
		conn.Exec(`DELETE FROM new_intents WHERE organization_id = $1`, org)
	}
	cleanup()
	defer cleanup()

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	store := func(branch int) (txnID int64) {
		t.Helper()
		must(d.WithIntentLock(id, func(tx *db.IntentTx) error {
			ids, err := tx.GetIntentHopIDs(id)
			if err != nil {
				return err
			}
			hop := db.HopID(id, branch, 1)
			if err := tx.StoreNewInteraction(hop, "txtest-u", "", "txtest-a", "", "trigger", "", false, id, org, "hi", hop, hop, "", json.RawMessage("{}"), time.Now()); err != nil {
				return err
			}
			if len(ids) == 0 {
				err = tx.StoreIntent(id, "txtest-u", "", org, "simple", "", 1, false, []string{hop})
			} else {
				err = tx.MergeIntentBranch(id, 1, false, append(ids, hop))
			}
			if err != nil {
				return err
			}
			txnID, err = tx.StoreTxn(id, branch, db.ChainProcessing, []byte("raw\xff\x00body"))
			return err
		}))
		return txnID
	}
	check := func(what string, intent db.ChainStatus, txns ...db.ChainStatus) []*db.IntentTxn {
		t.Helper()
		info, err := d.GetIntentInfo(id)
		must(err)
		list, err := d.GetIntentTxns(id)
		must(err)
		var got []db.ChainStatus
		for _, x := range list {
			got = append(got, x.ChainStatus)
		}
		if info.ChainStatus != intent || !reflect.DeepEqual(got, txns) || info.InteractionsCount != len(txns) {
			t.Fatalf("%s: intent %d, txns %v, %d hops; want %d, %v, %d", what, info.ChainStatus, got, info.InteractionsCount, intent, txns, len(txns))
		}
		return list
	}
	resolved := func(found bool, err error) {
		t.Helper()
		must(err)
		if !found {
			t.Fatal("req_id not found")
		}
	}

	const P, S, F = db.ChainProcessing, db.ChainSuccessful, db.ChainFailed
	must(d.SetTxnReqID(store(1), "txtest-r1"))
	check("stored", P, P)
	resolved(d.ConfirmTxn("txtest-r1", "chain-1"))
	if l := check("confirmed", S, S); l[0].TransactionID != "chain-1" {
		t.Errorf("transactionID = %q", l[0].TransactionID)
	}
	resolved(d.FailTxnByReqID("txtest-r1", "late"))
	check("a confirmed txn can't fail", S, S)

	second := store(2)
	check("second stored", P, S, P)
	must(d.FailTxn(second, "node said \x00no\xff"))
	if l := check("second failed", F, S, F); l[1].Error != "node said no" {
		t.Errorf("error = %q", l[1].Error)
	}

	must(d.SetTxnReqID(store(3), "txtest-r3"))
	must(d.NoteTxnError("txtest-r3", "unreadable"))
	if l := check("failed outranks processing", F, S, F, P); l[2].Error != "unreadable" {
		t.Errorf("error = %q", l[2].Error)
	}
	if found, err := d.ConfirmTxn("txtest-nope", "x"); found || err != nil {
		t.Errorf("unknown req_id: %v, %v", found, err)
	}

	ctx := context.Background()
	counts, err := d.IntentCountsByOrg(ctx, org, db.TimeWindow{})
	must(err)
	list, err := d.GetIntentsByOrg(ctx, org, db.IntentFilterFailed, db.TimeWindow{}, 10, 0)
	must(err)
	if counts.Failed != 1 || counts.Total(db.IntentFilterFailed) != 1 || len(list) != 1 || list[0].ChainStatus != F {
		t.Errorf("failed filter: counts %+v, list %v", counts, list)
	}

	// Upgrade: an intent stored before intent_txns counts as successful, and an
	// unresolved pending_branches row becomes a processing txn. Starting again
	// after it is resolved must not reset it.
	for _, q := range []string{
		`INSERT INTO new_intents (intent_id, organization_id) VALUES ('txtest-old', 'txtest-org'), ('txtest-pend', 'txtest-org')`,
		`CREATE TABLE pending_branches (req_id TEXT PRIMARY KEY, intent_id TEXT NOT NULL, payload TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW())`,
		`INSERT INTO pending_branches VALUES ('txtest-r9', 'txtest-pend', '{"insertedIds":["txtest-pend-12.1","txtest-pend-12.2"]}'),
			('txtest-r8', 'txtest-gone', '{"insertedIds":["txtest-gone-1.1"]}'), ('txtest-r7', 'txtest-old', '{"insertedIds":null}')`,
	} {
		_, err := conn.Exec(q)
		must(err)
	}
	status := func(intent string) (s db.ChainStatus) {
		must(conn.QueryRow(`SELECT chain_status FROM new_intents WHERE intent_id = $1`, intent).Scan(&s))
		return s
	}
	db.New(dsn).Close()
	pend, err := d.GetIntentTxns("txtest-pend")
	must(err)
	if status("txtest-old") != S || status("txtest-pend") != P || len(pend) != 1 || pend[0].Branch != 12 {
		t.Errorf("upgrade: old %d, pending %d, txns %+v", status("txtest-old"), status("txtest-pend"), pend)
	}
	resolved(d.ConfirmTxn("txtest-r9", "chain-9"))
	db.New(dsn).Close()
	if status("txtest-pend") != S {
		t.Error("a second start reset a resolved txn")
	}
}
