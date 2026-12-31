package handler

import (
	"net/url"
	"testing"
	"time"
)

func TestParseListPeriod(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct{ query, label, from, to, start, end string }{
		{"", "24h", "", "", "2026-12-22T10:00:00Z", ""},
		{"range=24h", "24h", "", "", "2026-12-22T10:00:00Z", ""},
		{"range=7d", "7d", "", "", "2026-12-16T10:00:00Z", ""},
		{"range=30d", "30d", "", "", "2026-11-23T10:00:00Z", ""},
		{"range=all", "all", "", "", "", ""},
		{"from=2026-12-01&to=2026-12-05", "custom", "2026-12-01", "2026-12-05", "2026-12-01T00:00:00Z", "2026-12-06T00:00:00Z"},
		{"from=2026-12-01&to=2026-12-01", "custom", "2026-12-01", "2026-12-01", "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"},
		{"from=2026-01-01&to=2026-03-31", "custom", "2026-01-01", "2026-03-31", "2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z"}, // 90 days
	} {
		q, _ := url.ParseQuery(c.query)
		p, err := parseListPeriod(q, now, "24h")
		if err != nil {
			t.Errorf("%q: %v", c.query, err)
			continue
		}
		show := func(at time.Time) string {
			if at.IsZero() {
				return ""
			}
			return at.Format(time.RFC3339Nano)
		}
		got := [5]string{p.label, p.from, p.to, show(p.window.Start), show(p.window.End)}
		if want := [5]string{c.label, c.from, c.to, c.start, c.end}; got != want {
			t.Errorf("%q = %q, want %q", c.query, got, want)
		}
	}
	for query, want := range map[string]error{
		"range=1h":                                errListRange,
		"range=custom":                            errListRange,
		"range=7d&from=2026-12-01&to=2026-12-02":  errHomeBoth,
		"range=all&from=2026-12-01&to=2026-12-02": errHomeBoth,
		"range=7d&to=2026-12-02":                  errHomeBoth,
		"from=2026-12-01":                         errHomeDates,
		"to=2026-12-01":                           errHomeDates,
		"from=2026-12-01&to=2026-02-30":           errHomeDates,
		"from=2026-12-02&to=2026-12-01":           errHomeOrder,
		"from=2026-01-01&to=2026-04-01":           errHomeLong, // 91 days
	} {
		q, _ := url.ParseQuery(query)
		if _, err := parseListPeriod(q, now, "24h"); err != want {
			t.Errorf("%q: %v, want %v", query, err, want)
		}
	}
	if p, err := parseListPeriod(url.Values{}, now, "all"); err != nil || p.label != "all" || !p.window.Start.IsZero() {
		t.Errorf("default all: %+v, %v", p, err)
	}
}
