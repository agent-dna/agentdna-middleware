package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lib/pq"
)

// Ix is one stored new_interactions row.
type Ix struct {
	ID, From, To, Type, ThreatID, Message, Sig, Hash string
	Threat                                           bool
	RawLen                                           int
}

type IntentRow struct {
	Initiator, InitiatorName, Status, Flow, Executor string
	Threat                                           bool
	Depth, ChainStatus                               int
	IDs                                              []string
}

type ThreatRow struct {
	ID, BlockID, Message string
	Code                 int
}

// TxnRow is one intent_txns row. Status is 0 processing, 1 successful, 2 failed.
type TxnRow struct {
	Branch, Status     int
	ReqID, TxID, Error string
	RawBody            []byte
}

type AgentRow struct {
	Name, Deployer, Org, Policy, NFTID string
}

type Counts struct {
	Intents, Interactions, Threats, Txns, Agents int
}

func (h *Harness) Interactions(intentID string) ([]Ix, error) {
	rows, err := h.db.Query(`
		SELECT interaction_id, initiator_did, interacted_to_did, COALESCE(type,''), threat,
		       COALESCE(threat_id,''), COALESCE(message,''), COALESCE(signature,''), COALESCE(hash,''),
		       length(raw_data::text)
		FROM new_interactions WHERE intent_id = $1 ORDER BY interaction_id`, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ix
	for rows.Next() {
		var x Ix
		var threat int
		if err := rows.Scan(&x.ID, &x.From, &x.To, &x.Type, &threat, &x.ThreatID, &x.Message, &x.Sig, &x.Hash, &x.RawLen); err != nil {
			return nil, err
		}
		x.Threat = threat == 1
		out = append(out, x)
	}
	return out, rows.Err()
}

// Intent returns nil (and no error) when the intent row doesn't exist.
func (h *Harness) Intent(intentID string) (*IntentRow, error) {
	var r IntentRow
	var threat int
	var ids string
	err := h.db.QueryRow(`
		SELECT COALESCE(initiator_did,''), COALESCE(initiator_name,''), COALESCE(status,''), threat_detected,
		       COALESCE(flow_type,''), COALESCE(executor,''), COALESCE(chain_depth,0), COALESCE(interaction_ids,'[]'), chain_status
		FROM new_intents WHERE intent_id = $1`, intentID).
		Scan(&r.Initiator, &r.InitiatorName, &r.Status, &threat, &r.Flow, &r.Executor, &r.Depth, &ids, &r.ChainStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Threat = threat == 1
	if err := json.Unmarshal([]byte(ids), &r.IDs); err != nil {
		return nil, fmt.Errorf("interaction_ids is not a JSON array: %q", ids)
	}
	return &r, nil
}

func (h *Harness) Threats(intentID string) ([]ThreatRow, error) {
	rows, err := h.db.Query(`SELECT id, interaction_id, threat_code, message FROM threats WHERE intent_id = $1 ORDER BY id`, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ThreatRow
	for rows.Next() {
		var t ThreatRow
		if err := rows.Scan(&t.ID, &t.BlockID, &t.Code, &t.Message); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Txns returns the intent's txns in branch order.
func (h *Harness) Txns(intentID string) ([]TxnRow, error) {
	rows, err := h.db.Query(`SELECT branch, chain_status, COALESCE(req_id, ''), transaction_id, error, raw_body
		FROM intent_txns WHERE intent_id = $1 ORDER BY branch`, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TxnRow
	for rows.Next() {
		var x TxnRow
		if err := rows.Scan(&x.Branch, &x.Status, &x.ReqID, &x.TxID, &x.Error, &x.RawBody); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (h *Harness) Agent(did string) (*AgentRow, error) {
	var a AgentRow
	err := h.db.QueryRow(`
		SELECT COALESCE(name,''), COALESCE(deployer_did,''), COALESCE(organization_id,''), COALESCE(policy,''), COALESCE(nft_id,'')
		FROM new_agents WHERE did = $1`, did).Scan(&a.Name, &a.Deployer, &a.Org, &a.Policy, &a.NFTID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &a, err
}

// ToolAgents returns the agents a tool lists, or nil if it isn't registered.
func (h *Harness) ToolAgents(keyHash string) ([]string, error) {
	var list []string
	err := h.db.QueryRow(`SELECT agents_list FROM new_tools WHERE key_hash = $1`, keyHash).Scan(pq.Array(&list))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return list, err
}

func (h *Harness) CountAll() (Counts, error) {
	var c Counts
	err := h.db.QueryRow(`SELECT
		(SELECT COUNT(*) FROM new_intents), (SELECT COUNT(*) FROM new_interactions),
		(SELECT COUNT(*) FROM threats), (SELECT COUNT(*) FROM intent_txns), (SELECT COUNT(*) FROM new_agents)`).
		Scan(&c.Intents, &c.Interactions, &c.Threats, &c.Txns, &c.Agents)
	return c, err
}

func (h *Harness) CountIntentsByInitiator(did string) (int, error) {
	var n int
	err := h.db.QueryRow(`SELECT COUNT(*) FROM new_intents WHERE initiator_did = $1`, did).Scan(&n)
	return n, err
}

// CheckInvariants verifies the stored state of one intent is internally
// consistent, whatever path produced it. fails are data-integrity violations;
// warns are drift the dashboard tolerates (e.g. it re-derives the value).
func (h *Harness) CheckInvariants(intentID string) (fails, warns []string) {
	rows, err := h.Interactions(intentID)
	if err != nil {
		return []string{"read interactions: " + err.Error()}, nil
	}
	intent, err := h.Intent(intentID)
	if err != nil {
		return []string{"read intent: " + err.Error()}, nil
	}
	threats, err := h.Threats(intentID)
	if err != nil {
		return []string{"read threats: " + err.Error()}, nil
	}
	txns, err := h.Txns(intentID)
	if err != nil {
		return []string{"read txns: " + err.Error()}, nil
	}

	stored := map[string]Ix{}
	for _, r := range rows {
		stored[r.ID] = r
	}

	if intent == nil {
		if len(rows) > 0 {
			fails = append(fails, fmt.Sprintf("%d interaction row(s) exist but the intent row is gone (orphans: %s)", len(rows), idList(rows)))
		}
		if len(threats) > 0 {
			fails = append(fails, fmt.Sprintf("%d threat row(s) left behind for an intent that no longer exists", len(threats)))
		}
	} else {
		listed := map[string]bool{}
		for _, id := range intent.IDs {
			if listed[id] {
				fails = append(fails, "interaction_ids lists "+id+" twice")
			}
			listed[id] = true
		}
		var notStored, notListed []string
		for id := range listed {
			if _, ok := stored[id]; !ok {
				notStored = append(notStored, id)
			}
		}
		for id := range stored {
			if !listed[id] {
				notListed = append(notListed, id)
			}
		}
		if len(notStored) > 0 || len(notListed) > 0 {
			sort.Strings(notStored)
			sort.Strings(notListed)
			fails = append(fails, fmt.Sprintf("new_intents.interaction_ids out of sync with new_interactions: listed-but-missing=%v stored-but-unlisted=%v", notStored, notListed))
		}
		anyThreat := false
		for _, r := range rows {
			anyThreat = anyThreat || r.Threat
		}
		if intent.Threat != anyThreat {
			warns = append(warns, fmt.Sprintf("new_intents.threat_detected=%v but the stored interactions say %v (intent-list shows the stale column)", intent.Threat, anyThreat))
		}
	}

	linked := map[string]bool{}
	for _, r := range rows {
		if r.ThreatID != "" {
			linked[r.ThreatID] = true
		}
	}
	threatIDs := map[string]bool{}
	for _, t := range threats {
		threatIDs[t.ID] = true
		if !linked[t.ID] && intent != nil {
			fails = append(fails, fmt.Sprintf("orphan threat row %s (code %d) is not linked to any interaction — still counted by threat queries", t.ID, t.Code))
		}
	}
	for _, r := range rows {
		if r.ThreatID != "" && !threatIDs[r.ThreatID] {
			fails = append(fails, fmt.Sprintf("interaction %s links missing threat %s", r.ID, r.ThreatID))
		}
		if r.Threat && r.ThreatID == "" {
			warns = append(warns, fmt.Sprintf("interaction %s is flagged as a threat but has no threat row", r.ID))
		}
	}

	// Every stored branch has its txn, every txn its hops, and the intent's
	// chain_status sums them up: failed, else processing, else successful.
	branches := map[int]bool{}
	for _, r := range rows {
		if m := hopIDTail.FindStringSubmatch(r.ID); m != nil {
			b, _ := strconv.Atoi(m[1])
			branches[b] = true
		}
	}
	want := 1
	for _, x := range txns {
		if !branches[x.Branch] {
			fails = append(fails, fmt.Sprintf("txn %d of the intent has no stored hops", x.Branch))
		}
		delete(branches, x.Branch)
		if x.Status == 2 || (x.Status == 0 && want == 1) {
			want = x.Status
		}
	}
	if len(branches) > 0 {
		fails = append(fails, fmt.Sprintf("branches without an intent_txns row: %v", branches))
	}
	if intent != nil && intent.ChainStatus != want {
		fails = append(fails, fmt.Sprintf("new_intents.chain_status=%d but its txns say %d", intent.ChainStatus, want))
	}

	fails = append(fails, checkHopIDs(intentID, rows)...)
	return fails, warns
}

var hopIDTail = regexp.MustCompile(`-([1-9][0-9]*)\.([1-9][0-9]*)$`)

// checkHopIDs validates the "<intent>-<branch>.<n>" id scheme (see db.HopID).
func checkHopIDs(intentID string, rows []Ix) []string {
	var fails []string
	for _, r := range rows {
		m := hopIDTail.FindString(r.ID)
		if m == "" || r.ID != intentID+m {
			fails = append(fails, fmt.Sprintf("interaction id %s isn't %s-<branch>.<n>", r.ID, intentID))
		}
	}
	return fails
}

func idList(rows []Ix) string {
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	return strings.Join(ids, ", ")
}
