package db

import (
	"reflect"
	"testing"
)

func TestHopID(t *testing.T) {
	if got := HopID("nft1", 2, 3); got != "nft1-2.3" {
		t.Errorf("HopID = %q, want nft1-2.3", got)
	}
}

func TestParseHopID(t *testing.T) {
	cases := []struct {
		id        string
		branch, n int
		ok        bool
	}{
		{"nft1-1.1", 1, 1, true},
		{"nft1-12.30", 12, 30, true},
		{"nft1-3", 0, 0, false},     // before branches were per txn
		{"nft1-3-a-1", 0, 0, false}, // old letter branch
		{"nft1-0.1", 0, 0, false},   // numbers start at 1
		{"nft1-1.x", 0, 0, false},   // not a number
		{"nft2-1.1", 0, 0, false},   // another intent
		{"nft1-1.1.1", 0, 0, false}, // one dot only
	}
	for _, c := range cases {
		b, n, ok := ParseHopID("nft1", c.id)
		if b != c.branch || n != c.n || ok != c.ok {
			t.Errorf("ParseHopID(%q) = %d, %d, %v; want %d, %d, %v", c.id, b, n, ok, c.branch, c.n, c.ok)
		}
	}
}

func TestNextBranch(t *testing.T) {
	cases := []struct {
		name string
		ids  []string
		want int
	}{
		{"new intent", nil, 1},
		{"after two txns", []string{"nft1-1.1", "nft1-1.2", "nft1-2.1", "nft1-2.2"}, 3},
		{"a rolled-back branch's number is not reused while a later one exists",
			[]string{"nft1-1.1", "nft1-3.1"}, 4},
		{"older ids are not counted", []string{"nft1-1", "nft1-2-a-1"}, 1},
	}
	for _, c := range cases {
		if got := NextBranch("nft1", c.ids); got != c.want {
			t.Errorf("%s: NextBranch = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestSortHopIDs(t *testing.T) {
	ids := []string{"nft1-2.1", "legacy-b", "nft1-1.10", "nft1-1.2", "legacy-a", "nft1-10.1", "nft1-1.1"}
	SortHopIDs("nft1", ids)
	want := []string{"nft1-1.1", "nft1-1.2", "nft1-1.10", "nft1-2.1", "nft1-10.1", "legacy-b", "legacy-a"}
	if !reflect.DeepEqual(ids, want) {
		t.Errorf("SortHopIDs = %v, want %v", ids, want)
	}
}
