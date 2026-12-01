package test

import (
	"database/sql"
	"reflect"
	"testing"
	"time"

	"agentdna-ratelimit-auth/db"
	"agentdna-ratelimit-auth/handler"
)

func TestComputeWarnings(t *testing.T) {
	now := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	firstUse := func(daysAgo int) sql.NullTime {
		return sql.NullTime{Time: now.AddDate(0, 0, -daysAgo), Valid: true}
	}
	maxAge := 90 * 24 * time.Hour

	cases := []struct {
		name  string
		facts []db.WarningFact
		want  []int64
	}{
		{"no evidence", []db.WarningFact{{Time: now}}, []int64{}},
		{"trusted destination, clean credential", []db.WarningFact{{
			Time: now, Destination: "GET https://a.com", TrustStatus: "Trusted",
			CredentialID: "c1", CredentialStatus: "active", CredentialResourceCount: 1, CredentialFirstUse: firstUse(1),
		}}, []int64{}},
		{"unreviewed destination", []db.WarningFact{{Time: now, Destination: "GET https://a.com", TrustStatus: "Unreviewed"}}, []int64{5101}},
		{"flagged destination", []db.WarningFact{{Time: now, Destination: "GET https://a.com", TrustStatus: "Flagged"}}, []int64{5101}},
		{"no destination ignores trust status", []db.WarningFact{{Time: now, TrustStatus: "Unreviewed"}}, []int64{}},
		// 5105 is disabled for now: a key on several resources gives no warning.
		{"credential on two resources", []db.WarningFact{{Time: now, CredentialID: "c1", CredentialResourceCount: 2}}, []int64{}},
		{"compromised credential", []db.WarningFact{{Time: now, CredentialID: "c1", CredentialStatus: "compromised", CredentialResourceCount: 1}}, []int64{5107}},
		{"flagged credential", []db.WarningFact{{Time: now, CredentialID: "c1", CredentialStatus: "flagged", CredentialResourceCount: 1}}, []int64{5107}},
		{"old credential", []db.WarningFact{{Time: now, CredentialID: "c1", CredentialStatus: "active", CredentialFirstUse: firstUse(91)}}, []int64{5108}},
		{"credential exactly at max age", []db.WarningFact{{Time: now, CredentialID: "c1", CredentialStatus: "active", CredentialFirstUse: firstUse(90)}}, []int64{}},
		{"basic auth to a destination", []db.WarningFact{{Time: now, Destination: "GET https://a.com", TrustStatus: "Trusted", AuthMethod: "basic"}}, []int64{5104}},
		{"no auth to a destination", []db.WarningFact{{Time: now, Destination: "GET https://a.com", TrustStatus: "Trusted", AuthMethod: "none"}}, []int64{5104}},
		{"auth method case and spaces", []db.WarningFact{
			{Time: now, Destination: "GET https://a.com", TrustStatus: "Trusted", AuthMethod: " Basic "},
			{Time: now, Destination: "GET https://b.com", TrustStatus: "Trusted", AuthMethod: "NONE"},
		}, []int64{5104}},
		{"strong auth methods", []db.WarningFact{
			{Time: now, Destination: "GET https://a.com", TrustStatus: "Trusted", AuthMethod: "api_key"},
			{Time: now, Destination: "GET https://a.com", TrustStatus: "Trusted", AuthMethod: "bearer_jwt"},
			{Time: now, Destination: "GET https://a.com", TrustStatus: "Trusted", AuthMethod: "oauth"},
		}, []int64{}},
		{"unreported auth method is not no auth", []db.WarningFact{{Time: now, Destination: "GET https://a.com", TrustStatus: "Trusted", AuthMethod: ""}}, []int64{}},
		// server_in / client_out rows carry no Destination: not a called service.
		{"no auth without a destination", []db.WarningFact{{Time: now, AuthMethod: "none"}}, []int64{}},
		{"no auth to an untrusted destination", []db.WarningFact{{Time: now, Destination: "GET https://a.com", TrustStatus: "Unreviewed", AuthMethod: "none"}}, []int64{5101, 5104}},
		{"basic auth with a flagged credential", []db.WarningFact{{
			Time: now, Destination: "GET https://a.com", TrustStatus: "Trusted", AuthMethod: "basic",
			CredentialID: "c1", CredentialStatus: "flagged", CredentialResourceCount: 1,
		}}, []int64{5104, 5107}},
		{"several rules across rows, deduped and sorted", []db.WarningFact{
			{Time: now, Destination: "GET https://a.com", TrustStatus: "Trusted", CredentialID: "c1", CredentialStatus: "flagged", CredentialResourceCount: 3},
			{Time: now, Destination: "GET https://b.com", TrustStatus: "Unreviewed", CredentialID: "c1", CredentialStatus: "flagged", CredentialResourceCount: 3},
		}, []int64{5101, 5107}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := handler.ComputeWarnings(tc.facts, maxAge); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ComputeWarnings = %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("max age 0 turns 5108 off", func(t *testing.T) {
		f := []db.WarningFact{{Time: now, CredentialID: "c1", CredentialStatus: "active", CredentialFirstUse: firstUse(1000)}}
		if got := handler.ComputeWarnings(f, 0); len(got) != 0 {
			t.Errorf("ComputeWarnings = %v, want none", got)
		}
	})
}

func TestParseCredentialMaxAge(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		"":      0,
		"90d":   90 * 24 * time.Hour,
		"2160h": 2160 * time.Hour,
	} {
		if got, err := handler.ParseCredentialMaxAge(raw); err != nil || got != want {
			t.Errorf("ParseCredentialMaxAge(%q) = %v, %v; want %v", raw, got, err, want)
		}
	}
	for _, raw := range []string{"abc", "-1d", "xd", "-5h"} {
		if _, err := handler.ParseCredentialMaxAge(raw); err == nil {
			t.Errorf("ParseCredentialMaxAge(%q): want error", raw)
		}
	}
}

func TestParseCredentialRejectionLimit(t *testing.T) {
	for raw, want := range map[string]int{"": 0, "0": 0, "5": 5, " 12 ": 12} {
		if got, err := handler.ParseCredentialRejectionLimit(raw); err != nil || got != want {
			t.Errorf("ParseCredentialRejectionLimit(%q) = %v, %v; want %v", raw, got, err, want)
		}
	}
	for _, raw := range []string{"abc", "-1", "2.5", "5x"} {
		if _, err := handler.ParseCredentialRejectionLimit(raw); err == nil {
			t.Errorf("ParseCredentialRejectionLimit(%q): want error", raw)
		}
	}
}
