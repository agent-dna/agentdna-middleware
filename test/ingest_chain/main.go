// Command ingest_chain stores intent_workflow txns read back from a Rubix
// node's NFT chain data into a local dev database, through the same code a
// /rubix/v1/tx call runs (handler.IngestIntentTxn), without sending anything
// to the node.
//
//	go run ./test/ingest_chain test/ingest_chain/chains/<intentID>.json
//	go run ./test/ingest_chain -replace <file>    # drop the intent first, then store
//	go run ./test/ingest_chain -remove  <file>    # only drop the intent
//
// The file is the node's response as is: {"status", "message", "result": [
// {"transactionId", "initiator", "epoch", "data"}, ...]}. Txns are stored
// oldest first, each as the intent's next branch, so branch numbers follow
// chain order.
//
// Each txn becomes a new branch, so storing the same file twice would store
// every txn twice. An intent already in the database is refused unless
// -replace is given. -replace and -remove delete the intent's interactions,
// intent row, threats, resource accesses and pending rows; auth evidence is
// keyed by request, not intent, and is kept.
//
// It refuses any database not on localhost.
package main

import (
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"sort"
	"strings"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"

	"github.com/joho/godotenv"
	_ "github.com/lib/pq"
)

type chainResponse struct {
	Status  bool       `json:"status"`
	Message string     `json:"message"`
	Result  []chainTxn `json:"result"`
}

type chainTxn struct {
	TransactionID string `json:"transactionId"`
	Initiator     string `json:"initiator"`
	Epoch         int64  `json:"epoch"`
	Data          string `json:"data"`
}

func main() {
	var (
		dsnFlag  = flag.String("dsn", "", "database URL (default: DATABASE_URL from the environment or .env)")
		database = flag.String("db", "", "database name to use instead of the one in the URL, e.g. agentdna")
		replace  = flag.Bool("replace", false, "delete intents in the file that are already stored, then store them")
		remove   = flag.Bool("remove", false, "only delete the intents in the file")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: go run ./test/ingest_chain [flags] <chain-data.json>\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	log.SetFlags(0)
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	raw, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		log.Fatal(err)
	}
	var resp chainResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		log.Fatalf("%s: %v", flag.Arg(0), err)
	}
	if len(resp.Result) == 0 {
		log.Fatalf("%s: no txns in result", flag.Arg(0))
	}
	sort.SliceStable(resp.Result, func(i, j int) bool { return resp.Result[i].Epoch < resp.Result[j].Epoch })

	// The intents the file touches, from each txn's data.id.
	var intentIDs []string
	seen := map[string]bool{}
	for _, t := range resp.Result {
		var d struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(t.Data), &d); err != nil || d.ID == "" {
			log.Fatalf("txn %s: data has no id (%v)", t.TransactionID, err)
		}
		if !seen[d.ID] {
			seen[d.ID] = true
			intentIDs = append(intentIDs, d.ID)
		}
	}

	_ = godotenv.Load(".env")
	dsn := localDSN(*dsnFlag, *database)
	conn, err := sql.Open("postgres", dsn)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	for _, id := range intentIDs {
		var n int
		if err := conn.QueryRow(`SELECT COUNT(*) FROM new_interactions WHERE intent_id = $1`, id).Scan(&n); err != nil {
			log.Fatal(err)
		}
		switch {
		case *remove || (*replace && n > 0):
			removeIntent(conn, id)
		case n > 0:
			log.Fatalf("intent %s already has %d interaction(s) stored. Storing again would add its txns as new branches; use -replace", id, n)
		}
	}
	if *remove {
		return
	}

	orgID := os.Getenv("ORG_ID")
	if orgID == "" {
		log.Fatal("ORG_ID is not set (it is read from .env)")
	}
	d := db.New(dsn)
	defer d.Close()
	// The proxy is never used: nothing is sent to a node.
	node, _ := url.Parse("http://127.0.0.1:0")
	h := handler.New(d, node, handler.SessionConfig{}, orgID,
		os.Getenv("ADMIN_SERVICE_URL"), os.Getenv("CBAC_SERVICE_URL"),
		os.Getenv("CREATE_AGENT_ENDPOINT"), os.Getenv("UPDATE_AGENT_ENDPOINT"))

	for _, t := range resp.Result {
		id, ids, err := h.IngestIntentTxn(handler.NFTInfo{Data: t.Data, Initiator: t.Initiator})
		if err != nil {
			log.Fatalf("txn %s: %v", t.TransactionID, err)
		}
		short := make([]string, len(ids))
		for i, iid := range ids {
			short[i] = strings.TrimPrefix(iid, id+"-")
		}
		log.Printf("txn %.12s… → %s: %s", t.TransactionID, id, strings.Join(short, " "))
	}

	for _, id := range intentIDs {
		var rows, threats int
		if err := conn.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE threat = 1) FROM new_interactions WHERE intent_id = $1`, id).Scan(&rows, &threats); err != nil {
			log.Fatal(err)
		}
		log.Printf("%s: %d interaction(s), %d threat(s). GET /dashboard/v1/intent-info?intentID=%s", id, rows, threats, id)
	}
}

func removeIntent(conn *sql.DB, id string) {
	for _, q := range []string{
		`DELETE FROM resource_accesses WHERE intent_id = $1`,
		`DELETE FROM threats WHERE intent_id = $1`,
		`DELETE FROM pending_branches WHERE intent_id = $1`,
		`DELETE FROM new_interactions WHERE intent_id = $1`,
		`DELETE FROM new_intents WHERE intent_id = $1`,
	} {
		if _, err := conn.Exec(q, id); err != nil {
			log.Fatalf("remove %s: %v", id, err)
		}
	}
	log.Printf("removed intent %s", id)
}

// localDSN returns DATABASE_URL, refusing anything not on localhost.
func localDSN(override, database string) string {
	dsn := override
	if dsn == "" {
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
