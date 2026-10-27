// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package safety

import "testing"

func TestParseTargetKinds(t *testing.T) {
	cases := map[string]string{
		"192.0.2.5":               KindAddress,
		"192.0.2.0/24":            KindAddress,
		"192.0.2.0/255.255.255.0": KindAddress,
		"192.0.2.1-20":            KindAddress,
		"192.0.2.1-192.0.2.20":    KindAddress,
		"192.0.2-3.1-20":          KindAddress,
		"192.0.2.5:8443":          KindAddress,
		"web[192.0.2.5]":          KindAddress,
		"2001:db8::1":             KindAddress,
		"2001:db8::/64":           KindAddress,
		"lab01.example.com":       KindHostname,
		"'lab01.example.com'":     KindHostname, // quoted: Nessus treats it as a name
		"lab01":                   KindHostname,
		"lab01.example.com/24":    KindHostnameMask,
		"link6%eth0":              KindLink6,
		"192.0.2.0/255.0.255.0":   KindUnknown, // not a contiguous mask
		"10.0.0.5-3":              KindUnknown,
		"10.0.0/24":               KindUnknown,
		"300.1.1.1":               KindUnknown,
		"bad host!":               KindUnknown,
	}
	for raw, want := range cases {
		if got := ParseTarget(raw).Kind; got != want {
			t.Errorf("%q: kind %s, want %s", raw, got, want)
		}
	}
}

func TestMatch(t *testing.T) {
	cases := []struct{ query, target, want string }{
		{"192.0.2.5", "192.0.2.5", MatchExact},
		{"192.0.2.0/24", "192.0.2.0/255.255.255.0", MatchExact},
		{"192.0.2.5", "192.0.2.0/24", MatchContains},
		{"192.0.2.5", "192.0.2.1-20", MatchContains},
		{"192.0.2.5", "192.0.1-3.1-10", MatchContains},
		{"192.0.2.5", "web[192.0.2.5]", MatchExact},
		{"192.0.2.5", "192.0.2.5:443", MatchExact},
		{"192.0.2.0/24", "192.0.2.5", MatchWithin},
		{"192.0.2.0/24", "192.0.2.250-192.0.3.10", MatchOverlaps},
		{"192.0.2.5", "192.0.2.6", ""},
		{"192.0.2.5", "192.0.1-3.6-10", ""}, // octet ranges skip addresses between rows
		{"2001:db8::5", "2001:db8::/64", MatchContains},
		{"2001:db8::5", "192.0.2.5", ""},
		{"lab01.example.com", "LAB01.example.com.", MatchExact},
		{"lab01.example.com", "lab01", MatchPossible},
		{"lab01", "lab01.example.com", MatchPossible},
		{"lab01.example.com", "lab01.example.net", ""},
		{"lab01.example.com", "lab01.example.com/24", MatchHostMask},
		{"192.0.2.5", "lab01.example.com", ""}, // nothing is resolved
		{"lab01.example.com", "192.0.2.5", ""},
	}
	for _, c := range cases {
		if got := Match(ParseTarget(c.query), ParseTarget(c.target)); got != c.want {
			t.Errorf("Match(%q, %q) = %q, want %q", c.query, c.target, got, c.want)
		}
	}
}

func TestLargeOctetRangeIsApproximate(t *testing.T) {
	big := ParseTarget("10.0-255.0-255.1")
	if !big.Approximate {
		t.Fatal("a 65,536-row octet range should be matched by its bounds")
	}
	if Match(ParseTarget("10.7.7.1"), big) == "" {
		t.Error("an address inside the bounds should match")
	}
	if ParseTarget("10.0-1.0-1.1-5").Approximate {
		t.Error("a small octet range should be expanded exactly")
	}
}
