package db

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Interaction ids. Every txn of an intent is one branch, numbered in the order
// the txns arrived, and its hops are numbered in chain order:
//
//	<intentID>-<branch>.<n>     nft1-1.1, nft1-1.2, nft1-1.3, nft1-2.1, ...
//
// A txn stores its whole chain as it came, so hops it shares with an earlier
// txn are stored again under its own branch.
//
// Counting. Every copy of a shared hop carries the same signature, so stats
// (totals, threat counts, safety scores, warning counts, the time series)
// count distinct signatures, not rows:
//
//	COUNT(DISTINCT COALESCE(NULLIF(i.signature, ''), i.interaction_id))
//
// A row with no signature (stored before signatures were recorded) counts
// once by its own id. The totals of paged interaction and threat lists stay
// row counts, because those lists return every copy.

// HopID is the interaction_id of hop n (1-based) of the given branch.
func HopID(intentID string, branch, n int) string {
	return fmt.Sprintf("%s-%d.%d", intentID, branch, n)
}

// ParseHopID reads the branch and hop number back from an interaction_id of
// intentID. ok is false for ids of any other shape, such as rows stored
// before this scheme.
func ParseHopID(intentID, id string) (branch, n int, ok bool) {
	rest, found := strings.CutPrefix(id, intentID+"-")
	if !found {
		return 0, 0, false
	}
	b, s, found := strings.Cut(rest, ".")
	if !found {
		return 0, 0, false
	}
	branch, err1 := strconv.Atoi(b)
	n, err2 := strconv.Atoi(s)
	if err1 != nil || err2 != nil || branch < 1 || n < 1 {
		return 0, 0, false
	}
	return branch, n, true
}

// NextBranch is the branch number for a new txn of intentID: one more than
// the highest branch stored. That is the number of txns stored so far, unless
// one was deleted (failed txns were, before intent_txns), in which case a
// count would hand out a number still in use.
func NextBranch(intentID string, ids []string) int {
	last := 0
	for _, id := range ids {
		if b, _, ok := ParseHopID(intentID, id); ok && b > last {
			last = b
		}
	}
	return last + 1
}

// SortHopIDs orders ids by branch, then by hop number. Ids of any other shape
// go last, in the order they were given.
func SortHopIDs(intentID string, ids []string) {
	sort.SliceStable(ids, func(i, j int) bool {
		bi, ni, oki := ParseHopID(intentID, ids[i])
		bj, nj, okj := ParseHopID(intentID, ids[j])
		if oki != okj {
			return oki
		}
		if !oki {
			return false
		}
		if bi != bj {
			return bi < bj
		}
		return ni < nj
	})
}
