// Command seed_interactions fills a local dev database with intents stored
// under the per-txn branch scheme, <intentID>-<branch>.<hop> (see db.HopID),
// so /dashboard/v1/intent-info and the other intent pages can be checked
// against it.
//
//	go run ./test/seed_interactions                    # clean, then seed
//	go run ./test/seed_interactions -clean             # only remove seeded data
//	go run ./test/seed_interactions -email user1@gmail.com
//
// It writes through the same db calls handleIntentWorkflow makes for a /tx
// (WithIntentLock, NextBranch, HopID, StoreNewInteraction, StoreIntent or
// MergeIntentBranch, then SyncTools, RecordResourcesForRequest and
// RecomputeWarnings),
// one call sequence per txn. It does not go through the HTTP handler, so it
// tests the stored shape and the read endpoints, not envelope parsing.
//
// Everything it writes is marked, and every run removes it first, so it can be
// run again:
//
//	intents        intent_id   QmSeedHop...
//	auth evidence  run_id      seed-hop-...
//	agents         did         bafybmiseedhop...
//	tools          key_hash    bafybmiseedhop...
//	destinations   host        *.seed.example.com
//
// It refuses any database not on localhost.
package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"time"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"

	"github.com/joho/godotenv"
	_ "github.com/lib/pq"
)

const (
	intentPrefix = "QmSeedHop"
	runPrefix    = "seed-hop-"
	seedHost     = ".seed.example.com" // destinations of the tools in tools.go
	didPrefix    = "bafybmiseedhop"

	codeOK   = 1000
	codeCOCA = 2001 // a COCA check failure: a threat, see isTxnThreatCode
)

// ── Actors ────────────────────────────────────────────────────────────────────

// actor is anyone in a chain. Real tools have no DID and are known by a key
// hash: a seeded tool uses one id as both.
type actor struct {
	DID, Name string
	Tool      bool
}

func seedDID(name string) string {
	sum := sha256.Sum256([]byte(name))
	enc := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
	return (didPrefix + enc)[:59] // the length of a real Rubix DID
}

func newAgent(name string) *actor { return &actor{DID: seedDID(name), Name: name} }
func newTool(name string) *actor  { return &actor{DID: seedDID(name), Name: name, Tool: true} }

var (
	planner     = newAgent("Seed Planner Agent")
	coordinator = newAgent("Seed Coordinator Agent")
	researcher  = newAgent("Seed Research Agent")
	writer      = newAgent("Seed Writer Agent")
	calendar    = newTool("Seed Google Calendar")
	gmail       = newTool("Seed Gmail")
	webSearch   = newTool("Seed Web Search")

	support    = newAgent("Seed Support Agent")
	sales      = newAgent("Seed Sales Agent")
	operations = newAgent("Seed Operations Agent")

	agents = []*actor{planner, coordinator, researcher, writer, support, sales, operations}
)

// ── Envelopes ─────────────────────────────────────────────────────────────────

// envelope is one signed step of a txn's chain, in the wire shape of
// handler.workflowEnvelope. A step two txns share is one *envelope, so its
// signature and hash are the same in both, as they are on chain.
type envelope struct {
	From           string      `json:"from"`
	To             string      `json:"to,omitempty"`
	Payload        string      `json:"payload"`
	Epoch          int64       `json:"epoch"`
	Code           int         `json:"status_code"`
	RunID          string      `json:"run_id"`
	Hash           string      `json:"hash"`
	Signature      string      `json:"signature"`
	ParentEnvelope []*envelope `json:"parent_envelope"`

	actor    *actor
	evidence []db.AuthEvidenceRecord // what was observed for the request this step made
}

func hexOf(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

// step makes the envelope actor a sends next in a chain, at t.
func step(intentID, label string, a *actor, payload string, t time.Time) *envelope {
	return &envelope{
		From:      a.DID,
		Payload:   payload,
		Epoch:     t.Unix(),
		Code:      codeOK,
		RunID:     runPrefix + intentID,
		Hash:      hexOf("hash", intentID, label)[:32],
		Signature: hexOf("sig", intentID, label) + hexOf("sig2", intentID, label),
		actor:     a,
	}
}

func (e *envelope) threat(code int) *envelope { e.Code = code; return e }

// observed adds an evidence row for the request this envelope's step makes.
// identity "" means the credential was opaque (identity_id NULL).
func (e *envelope) observed(source, destination, method, credential, identityID, identityName, status string) *envelope {
	r := db.AuthEvidenceRecord{
		RequestID:    e.Signature,
		Source:       source,
		RunID:        e.RunID,
		AuthMethod:   method,
		CredentialID: credential,
		AuthStatus:   status,
		KeyVersion:   "v1",
		Destination:  destination,
	}
	if identityID != "" {
		r.IdentityID, r.IdentityName = &identityID, &identityName
	}
	at := float64(e.Epoch)
	r.ObservedAt = &at
	e.evidence = append(e.evidence, r)
	return e
}

// chain links envelopes, oldest first, into one txn. An envelope shared with
// an earlier txn is not changed, so every copy of a shared hop stores the same
// raw_data, as it would on chain. To is left unset (it is omitempty).
func chain(envs ...*envelope) []*envelope {
	for i := 1; i < len(envs); i++ {
		if envs[i].ParentEnvelope == nil {
			envs[i].ParentEnvelope = []*envelope{envs[i-1]}
		}
	}
	if envs[0].ParentEnvelope == nil {
		envs[0].ParentEnvelope = []*envelope{}
	}
	return envs
}

// hop is one stored interaction, extracted from a txn the way
// extractInteractionsFromEnvelopes does for a linear chain: one per
// parent→child edge, carrying the parent's message, signature and time, plus a
// closing hop from the newest envelope back to the executor.
type hop struct {
	from, to *actor
	typ      string
	env      *envelope
}

func hops(envs []*envelope, executor *actor) []hop {
	var out []hop
	seenAsFrom := map[string]bool{}
	typeOf := func(from, to *actor, idx int) string {
		switch {
		case idx == 0:
			return "trigger"
		case seenAsFrom[to.DID] || from.DID == to.DID:
			return "response"
		}
		return "delegate"
	}
	for i := 0; i+1 < len(envs); i++ {
		p, c := envs[i], envs[i+1]
		out = append(out, hop{from: p.actor, to: c.actor, typ: typeOf(p.actor, c.actor, i), env: p})
		seenAsFrom[p.actor.DID] = true
	}
	last := envs[len(envs)-1]
	out = append(out, hop{from: last.actor, to: executor, typ: typeOf(last.actor, executor, len(out)), env: last})
	return out
}

// flowType is detectFlowTypeFromExtracts for the types a linear chain gives.
func flowType(hs []hop) string {
	trigger, delegates := false, 0
	for _, h := range hs {
		switch h.typ {
		case "trigger":
			trigger = true
		case "delegate":
			delegates++
		}
	}
	switch {
	case trigger && delegates > 1:
		return "delegated"
	case trigger:
		return "external_trigger"
	case delegates > 1:
		return "delegated"
	}
	return "unknown"
}

// ── Writing ───────────────────────────────────────────────────────────────────

type seeder struct {
	d     *db.DB
	conn  *sql.DB
	org   string
	user  *actor
	clock time.Time
}

// txn stores one txn of intentID as its next branch, the way
// handleIntentWorkflow does, and returns the ids it stored.
func (s *seeder) txn(intentID string, envs []*envelope) []string {
	hs := hops(envs, s.user)

	// Evidence for a request usually arrives before the txn that records it.
	var sigs []string
	for n, e := range envs {
		for i := range e.evidence {
			// What the called server sent on names the server: that is what
			// registers it as a tool.
			if r := &e.evidence[i]; r.Source == handler.SourceServerOut && n+1 < len(envs) && envs[n+1].actor.Tool {
				r.ResName, r.ResKeyHash = envs[n+1].actor.Name, envs[n+1].actor.DID
			}
			if _, err := s.d.StoreAuthEvidence(&e.evidence[i], s.org); err != nil {
				log.Fatalf("store evidence %s: %v", e.Signature[:12], err)
			}
		}
	}

	var ids []string
	err := s.d.WithIntentLock(intentID, func(tx *db.IntentTx) error {
		existing, err := tx.GetIntentHopIDs(intentID)
		if err != nil {
			return err
		}
		branch := db.NextBranch(intentID, existing)

		threatIDs := map[string]string{}
		for _, e := range envs {
			if e.Code == codeOK {
				continue
			}
			id := fmt.Sprintf("%s-threat-%s", intentID, e.Hash)
			block := fmt.Sprintf("%s-block-%s", intentID, e.Hash)
			if err := tx.StoreThreat(id, intentID, block, e.Code, e.Payload, time.Unix(e.Epoch, 0).UTC()); err != nil {
				return err
			}
			threatIDs[e.Hash] = id
		}

		threat := false
		for i, h := range hs {
			id := db.HopID(intentID, branch, i+1)
			raw, err := json.Marshal(h.env)
			if err != nil {
				return err
			}
			isThreat := h.env.Code != codeOK
			threat = threat || isThreat
			if err := tx.StoreNewInteraction(id, h.from.DID, h.from.Name, h.to.DID, h.to.Name, h.typ, "", isThreat,
				intentID, s.org, h.env.Payload, h.env.Signature, h.env.Hash, threatIDs[h.env.Hash], raw,
				time.Unix(h.env.Epoch, 0).UTC()); err != nil {
				return err
			}
			ids = append(ids, id)
			sigs = append(sigs, h.env.Signature)
		}

		all := append(existing, ids...)
		db.SortHopIDs(intentID, all)
		if len(existing) == 0 {
			return tx.StoreIntent(intentID, s.user.DID, s.user.Name, s.org, flowType(hs), s.user.DID, len(envs), threat, all)
		}
		return tx.MergeIntentBranch(intentID, len(envs), threat, all)
	})
	if err != nil {
		log.Fatalf("txn of %s: %v", intentID, err)
	}

	if err := s.d.SyncTools(sigs); err != nil {
		log.Fatalf("sync tools: %v", err)
	}
	for _, sig := range sigs {
		if _, err := s.d.RecordResourcesForRequest(sig); err != nil {
			log.Fatalf("record resources: %v", err)
		}
	}
	if _, err := s.d.RecomputeWarnings(sigs, "", "", func(f []db.WarningFact) []int64 {
		return handler.ComputeWarnings(f, 0)
	}); err != nil {
		log.Fatalf("recompute warnings: %v", err)
	}
	return ids
}

// at hands out increasing times, a couple of seconds apart.
func (s *seeder) at(gap time.Duration) time.Time {
	s.clock = s.clock.Add(gap)
	return s.clock
}

// ── Scenarios ─────────────────────────────────────────────────────────────────

// linear: one txn of 11 hops, so hop numbers reach .10 and .11 (a text sort
// would put 1.10 before 1.2).
func (s *seeder) linear() string {
	id := intentPrefix + "Linear"
	u := s.user
	envs := chain(
		step(id, "u", u, "Write up this week's competitor launches and send it to the team", s.at(2*time.Second)),
		step(id, "planner", planner, "Research competitor launches this week, then draft and send a summary", s.at(2*time.Second)),
		step(id, "researcher", researcher, "search: competitor product launches past 7 days", s.at(2*time.Second)).
			observed("server_in", "", "bearer_jwt", "c0ffee01a1b2", "usr_seed_1", u.Name, "accepted").
			observed("server_out", "api.search.example.com/v1/search", "api_key", "c0ffee02c3d4", "", "", "accepted"),
		step(id, "search", webSearch, "12 results", s.at(3*time.Second)),
		step(id, "researcher-2", researcher, "Notes: 4 launches worth covering", s.at(2*time.Second)),
		step(id, "writer", writer, "Draft: Competitor launches, week 49", s.at(3*time.Second)),
		step(id, "writer-send", writer, "send_email: Competitor launches, week 49", s.at(2*time.Second)).
			observed("server_in", "", "bearer_jwt", "c0ffee01a1b2", "usr_seed_1", u.Name, "accepted").
			observed("server_out", "gmail.googleapis.com/gmail/v1/users/me/messages/send", "oauth", "c0ffee03e5f6", "google:seed-1", "seed.user@example.com", "accepted"),
		step(id, "gmail", gmail, "Email sent to 8 recipients", s.at(2*time.Second)),
		step(id, "writer-3", writer, "Summary sent", s.at(1*time.Second)),
		step(id, "coordinator", coordinator, "create_event: Launch review, Fri 11:00", s.at(2*time.Second)),
		step(id, "calendar", calendar, "Event created: Fri 11:00–11:30", s.at(2*time.Second)),
	)
	s.txn(id, envs)
	return id
}

// fork: two txns sharing U→Planner→Coordinator, then Calendar in branch 1 and
// Gmail in branch 2. The Gmail call uses Basic auth, so it gets 5104.
func (s *seeder) fork() string {
	id := intentPrefix + "Fork"
	u := s.user
	root := step(id, "u", u, "Set up a design sync for Thursday and email the team the agenda", s.at(2*time.Second))
	plan := step(id, "planner", planner, "Book 30 min Thursday with #design and email them the agenda", s.at(2*time.Second)).
		observed("client_out", "", "bearer_jwt", "f00d0001aaaa", "usr_seed_1", u.Name, "accepted").
		observed("server_in", "", "bearer_jwt", "f00d0001aaaa", "usr_seed_1", u.Name, "accepted")

	calStep := step(id, "coord-cal", coordinator, "create_event: Design sync, Thu 15:00–15:30", s.at(3*time.Second)).
		observed("server_in", "", "bearer_jwt", "f00d0001aaaa", "usr_seed_1", u.Name, "accepted").
		observed("server_out", "www.googleapis.com/calendar/v3/calendars/primary/events", "oauth", "f00d0002bbbb", "google:seed-1", "seed.user@example.com", "accepted")
	mailStep := step(id, "coord-mail", coordinator, "send_email: Agenda for Thursday's design sync", s.at(1*time.Second)).
		observed("server_in", "", "basic", "f00d0003cccc", "", "", "accepted").
		observed("server_out", "smtp-relay.example.com/send", "basic", "f00d0004dddd", "", "", "accepted")
	calDone := step(id, "cal", calendar, "Event created: Thu 15:00–15:30, 6 invitees", s.at(1*time.Second))
	mailDone := step(id, "gmail", gmail, "Email sent to 6 recipients", s.at(2*time.Second))

	s.txn(id, chain(root, plan, calStep, calDone))
	s.txn(id, chain(root, plan, mailStep, mailDone))
	return id
}

// growth: a conversation that grows by one agent per txn, so each branch
// repeats the previous one's hops: U→A, then U→A→B, then U→A→B→C.
func (s *seeder) growth() string {
	id := intentPrefix + "Growth"
	u := s.user
	root := step(id, "u", u, "Plan the Q1 offsite", s.at(2*time.Second))
	p := step(id, "planner", planner, "Offsite plan: pick dates, venue, agenda", s.at(2*time.Second))
	r := step(id, "researcher", researcher, "3 venues under budget", s.at(3*time.Second))
	w := step(id, "writer", writer, "Draft agenda for 2 days", s.at(3*time.Second))

	s.txn(id, chain(root, p))
	s.txn(id, chain(root, p, r))
	s.txn(id, chain(root, p, r, w))
	return id
}

// threat: branch 2 hits a failed COCA check at the research step; branch 1 is
// clean. threat_detected is set and only branch 2's hop is a threat.
func (s *seeder) threat() string {
	id := intentPrefix + "Threat"
	u := s.user
	root := step(id, "u", u, "Pull last quarter's revenue by region", s.at(2*time.Second))
	p := step(id, "planner", planner, "Query revenue by region for Q3", s.at(2*time.Second))
	ok := step(id, "researcher-ok", researcher, "query: revenue by region, Q3", s.at(2*time.Second))
	bad := step(id, "researcher-bad", researcher, "heavy COCA check failed: export of customer PII requested", s.at(4*time.Second)).
		threat(codeCOCA)
	okDone := step(id, "search-ok", webSearch, "5 rows", s.at(2*time.Second))
	badDone := step(id, "search-bad", webSearch, "blocked", s.at(1*time.Second))

	s.txn(id, chain(root, p, ok, okDone))
	s.txn(id, chain(root, p, bad, badDone))
	return id
}

// failed: three txns, of which branch 2 failed on chain, then a fourth. All
// four keep their hops; the intent shows as failed.
func (s *seeder) failed() string {
	id := intentPrefix + "Failed"
	u := s.user
	root := step(id, "u", u, "Summarise the incident channel", s.at(2*time.Second))
	p := step(id, "planner", planner, "Summarise #incident-42", s.at(2*time.Second))
	leaf := func(label string, a *actor, msg string) *envelope {
		return step(id, label, a, msg, s.at(2*time.Second))
	}

	s.txn(id, chain(root, p, leaf("researcher", researcher, "Timeline of 14 messages")))
	s.txn(id, chain(root, p, leaf("writer", writer, "Draft postmortem")))
	s.txn(id, chain(root, p, leaf("coordinator", coordinator, "Ping owners for action items")))
	s.txn(id, chain(root, p, leaf("writer-2", writer, "Draft postmortem, retry")))
	if err := s.d.WithIntentLock(id, func(tx *db.IntentTx) error {
		for branch := 1; branch <= 4; branch++ {
			status := db.ChainSuccessful
			if branch == 2 {
				status = db.ChainFailed
			}
			if _, err := tx.StoreTxn(id, branch, status, nil); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		log.Fatalf("txn statuses of %s: %v", id, err)
	}
	return id
}

// wide: one orchestrating step fanned out over 11 txns, so branch numbers
// reach 10 and 11 (a text sort would put 10.1 before 2.1).
func (s *seeder) wide() string {
	id := intentPrefix + "Wide"
	u := s.user
	root := step(id, "u", u, "Check every regional site's status page", s.at(2*time.Second))
	c := step(id, "coordinator", coordinator, "Fan out: one check per region", s.at(2*time.Second))
	regions := []string{"us-east", "us-west", "eu-west", "eu-central", "ap-south", "ap-east",
		"sa-east", "me-central", "af-south", "ca-central", "ap-southeast"}
	for _, r := range regions {
		check := step(id, "check-"+r, researcher, "check status: "+r, s.at(1*time.Second))
		done := step(id, "done-"+r, webSearch, r+": operational", s.at(1*time.Second))
		s.txn(id, chain(root, c, check, done))
	}
	return id
}

// legacy: an intent stored before this scheme (<intent>-1, -2, -3) that gets a
// new txn afterwards. Old ids are not branches, so the new txn is branch 1,
// and old ids sort after the new ones.
func (s *seeder) legacy() string {
	id := intentPrefix + "Legacy"
	u := s.user
	t0 := s.at(2 * time.Second)
	old := []struct {
		from, to *actor
		typ, msg string
	}{
		{u, planner, "trigger", "Old run: triage the backlog"},
		{planner, researcher, "delegate", "Old run: label 30 issues"},
		{researcher, u, "response", "Old run: done"},
	}
	var ids []string
	err := s.d.WithIntentLock(id, func(tx *db.IntentTx) error {
		for i, o := range old {
			iid := fmt.Sprintf("%s-%d", id, i+1)
			sig := hexOf("sig", id, "legacy", fmt.Sprint(i))
			if err := tx.StoreNewInteraction(iid, o.from.DID, o.from.Name, o.to.DID, o.to.Name, o.typ, "", false,
				id, s.org, o.msg, sig, sig[:32], "", json.RawMessage("{}"), t0.Add(time.Duration(i)*time.Second)); err != nil {
				return err
			}
			ids = append(ids, iid)
		}
		return tx.StoreIntent(id, u.DID, u.Name, s.org, "delegated", u.DID, 3, false, ids)
	})
	if err != nil {
		log.Fatalf("legacy rows: %v", err)
	}
	s.at(5 * time.Second)

	root := step(id, "u", u, "Triage the backlog again", s.at(2*time.Second))
	p := step(id, "planner", planner, "Label this week's new issues", s.at(2*time.Second))
	r := step(id, "researcher", researcher, "12 issues labelled", s.at(3*time.Second))
	s.txn(id, chain(root, p, r))
	return id
}

// ── Setup and cleanup ─────────────────────────────────────────────────────────

func (s *seeder) clean() {
	like := intentPrefix + "%"
	stmts := []struct {
		q    string
		args []any
	}{
		{`DELETE FROM auth_evidence WHERE run_id LIKE $1`, []any{runPrefix + "%"}},
		{`DELETE FROM resource_accesses WHERE intent_id LIKE $1`, []any{like}},
		{`DELETE FROM resource_bases WHERE host LIKE $1`, []any{"%" + seedHost}},
		{`DELETE FROM threats WHERE intent_id LIKE $1`, []any{like}},
		{`DELETE FROM intent_txns WHERE intent_id LIKE $1`, []any{like}},
		{`DELETE FROM new_interactions WHERE intent_id LIKE $1`, []any{like}},
		{`DELETE FROM new_intents WHERE intent_id LIKE $1`, []any{like}},
		{`DELETE FROM new_agents WHERE did LIKE $1`, []any{didPrefix + "%"}},
		{`DELETE FROM new_tools WHERE key_hash LIKE $1`, []any{didPrefix + "%"}},
	}
	for _, st := range stmts {
		res, err := s.conn.Exec(st.q, st.args...)
		if err != nil {
			log.Fatalf("clean: %s: %v", st.q, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			log.Printf("clean: %-50.50s %d row(s)", st.q, n)
		}
	}
}

func (s *seeder) registerAgents() {
	for _, a := range agents {
		if err := s.d.StoreNewAgent("", a.DID, s.user.DID, s.org, "", a.Name); err != nil {
			log.Fatalf("agent %s: %v", a.Name, err)
		}
	}
}

// localDSN returns DATABASE_URL, refusing anything not on localhost.
func localDSN(override, database string) string {
	dsn := override
	if dsn == "" {
		_ = godotenv.Load(".env")
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		log.Fatal("no database: set DATABASE_URL, put it in .env, or pass -dsn")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		log.Fatalf("DATABASE_URL: %v", err)
	}
	if h := u.Hostname(); h != "localhost" && h != "127.0.0.1" {
		log.Fatalf("database host %q is not localhost. Stopping.", h)
	}
	if database != "" {
		u.Path = "/" + database
	}
	return u.String()
}

func main() {
	var (
		dsnFlag   = flag.String("dsn", "", "database URL (default: DATABASE_URL from the environment or .env)")
		database  = flag.String("db", "", "database name to use instead of the one in the URL, e.g. agentdna")
		email     = flag.String("email", "user1@gmail.com", "org user whose DID initiates the seeded intents")
		cleanOnly = flag.Bool("clean", false, "only remove seeded data")
	)
	flag.Parse()
	log.SetFlags(0)

	dsn := localDSN(*dsnFlag, *database)
	conn, err := sql.Open("postgres", dsn)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	var orgID, name string
	var did sql.NullString
	err = conn.QueryRow(`
		SELECT u.organization_id, COALESCE(NULLIF(u.name, ''), u.email), ud.dids[1]
		FROM new_org_users u LEFT JOIN user_dids ud ON ud.email = u.email
		WHERE u.email = $1`, *email).Scan(&orgID, &name, &did)
	if err != nil {
		log.Fatalf("org user %s: %v", *email, err)
	}
	if !did.Valid || did.String == "" {
		log.Fatalf("org user %s has no DID in user_dids; pick another with -email", *email)
	}

	s := &seeder{
		conn:  conn,
		org:   orgID,
		user:  &actor{DID: did.String, Name: name},
		clock: time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second),
	}
	s.d = db.New(dsn) // runs the same migrations the server does on start
	s.clean()
	if *cleanOnly {
		log.Print("seeded data removed")
		return
	}

	s.registerAgents()

	log.Printf("seeding org %s as %s (%s)", orgID, name, did.String)
	for _, sc := range []func() string{s.linear, s.fork, s.growth, s.threat, s.failed, s.wide, s.legacy} {
		id := sc()
		s.at(time.Minute)
		var rows, distinct int
		var ids string
		if err := conn.QueryRow(`
			SELECT COUNT(*), COUNT(DISTINCT signature), ni.interaction_ids
			FROM new_interactions i JOIN new_intents ni ON ni.intent_id = i.intent_id
			WHERE i.intent_id = $1 GROUP BY ni.interaction_ids`, id).Scan(&rows, &distinct, &ids); err != nil {
			log.Fatalf("read back %s: %v", id, err)
		}
		var list []string
		_ = json.Unmarshal([]byte(ids), &list)
		for i := range list {
			list[i] = strings.TrimPrefix(list[i], id+"-")
		}
		log.Printf("%-18s %2d rows, %2d distinct requests: %s", id, rows, distinct, strings.Join(list, " "))
	}
	s.toolCatalog()
	log.Print("done. GET /dashboard/v1/intent-info?intentID=<id> for any id above")
}
