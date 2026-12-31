package handler

import (
	"net/url"
	"testing"
	"time"
)

func TestParseHomePeriod(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 123456789, time.UTC)
	for _, c := range []struct {
		query, start, end, previous string
		slot                        time.Duration
		slots                       int
	}{
		{"range=24h", "2026-12-22T10:00:00Z", "2026-12-23T10:00:00Z", "2026-12-21T10:00:00Z", time.Hour, 24},
		{"range=7d", "2026-12-16T10:00:00Z", "2026-12-23T10:00:00Z", "2026-12-09T10:00:00Z", homeDay, 7},
		{"range=30d", "2026-11-23T10:00:00Z", "2026-12-23T10:00:00Z", "2026-10-24T10:00:00Z", homeDay, 30},
		{"from=2026-12-01&to=2026-12-15", "2026-12-01T00:00:00Z", "2026-12-16T00:00:00Z", "2026-11-16T00:00:00Z", homeDay, 15},
		{"from=2026-12-01&to=2026-12-01", "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", "2026-11-30T00:00:00Z", time.Hour, 24},
		{"from=2026-01-01&to=2026-03-31", "2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z", "2025-10-03T00:00:00Z", homeDay, 90},
	} {
		q, _ := url.ParseQuery(c.query)
		p, err := parseHomePeriod(q, now)
		if err != nil || p == nil {
			t.Errorf("%s: %v, %v", c.query, p, err)
			continue
		}
		got := [3]string{p.Start.Format(time.RFC3339Nano), p.End.Format(time.RFC3339Nano), p.PreviousStart().Format(time.RFC3339Nano)}
		if got != [3]string{c.start, c.end, c.previous} || p.Slot != c.slot || p.Slots() != c.slots {
			t.Errorf("%s: %v slot %v x %d", c.query, got, p.Slot, p.Slots())
		}
	}

	for query, want := range map[string]error{
		"":                              nil,
		"page=2":                        nil,
		"range=1h":                      errHomeRange,
		"range=all":                     errHomeRange,
		"range=7d&from=2026-12-01":      errHomeBoth,
		"from=2026-12-01":               errHomeDates,
		"to=2026-12-01":                 errHomeDates,
		"from=2026-12-01&to=2026-02-30": errHomeDates,
		"from=01/12/2026&to=2026-12-02": errHomeDates,
		"from=2026-12-02&to=2026-12-01": errHomeOrder,
		"from=2026-01-01&to=2026-04-01": errHomeLong,
		"from=0001-01-01&to=9999-12-31": errHomeLong,
	} {
		q, _ := url.ParseQuery(query)
		if p, err := parseHomePeriod(q, now); err != want || p != nil {
			t.Errorf("%q: %v, %v; want nil, %v", query, p, err, want)
		}
	}
}

func TestHomeChecks(t *testing.T) {
	for code, want := range map[int]homeChecks{
		1001: {Safe: 1}, 1002: {Other: 1}, 0: {Other: 1}, 403: {Other: 1},
		1999: {Other: 1}, 2000: {Grade: 1}, 2999: {Grade: 1},
		3000: {Cbac: 1}, 3999: {Cbac: 1}, 4000: {Other: 1}, 5001: {Other: 1},
		8999: {Other: 1}, 9000: {Cbac: 1}, 9001: {Cbac: 1}, 9100: {Cbac: 1}, 9199: {Cbac: 1}, 9200: {Other: 1},
	} {
		var got homeChecks
		if got.add(code, 1); got != want {
			t.Errorf("code %d = %+v, want %+v", code, got, want)
		}
	}
}
