package handler

import "testing"

// Every CBAC decision code must be tracked, have its reason looked up, and be
// classified as the CBAC service defines it.
func TestCbacCodes(t *testing.T) {
	codes, _, err := loadThreatCodes()
	if err != nil {
		t.Fatal(err)
	}
	tracked := map[int]bool{}
	for _, c := range codes {
		tracked[c.Code] = c.Title != "" && c.Severity != "" && c.Description != ""
	}
	for outcome, list := range map[string][]int{
		"flagged": {3001, 3002, 3003, 3004, 3005, 3006, 3007, 3008, 3009, 3010, 3011, 3012,
			3101, 3102, 3103, 3105, 3204, 3205, 3401},
		"allowed":  {3301, 3302},
		"elevated": {9001},
	} {
		for _, code := range list {
			if !tracked[code] {
				t.Errorf("%d is missing or incomplete in error_code.json", code)
			}
			if !cbacGuardCodes[code] {
				t.Errorf("%d is not in cbacGuardCodes", code)
			}
			if got := isTxnThreatCode(code); got != (outcome != "allowed") {
				t.Errorf("isTxnThreatCode(%d) = %v", code, got)
			}
			// true: rows stored before a code changed meaning may still have threat=1.
			if got := obsHopOutcome(true, code); got != outcome {
				t.Errorf("%d is %s, want %s", code, got, outcome)
			}
		}
	}
}
