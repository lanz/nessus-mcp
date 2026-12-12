// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package safety

import "testing"

// IPv4 addresses written as IPv6 don't get past an allowlist of IPv6 entries.
func TestIPv4InIPv6IsRefused(t *testing.T) {
	a, err := ParseAllowlist("::/0, 2001:db8::/32")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"::ffff:8.8.8.8", "::ffff:808:808", "::8.8.8.8", "::ffff:0:0/96", "::ffff:8.8.8.0-::ffff:8.8.8.9", "::/64",
		// NAT64, which a gateway turns into the IPv4 address inside.
		"64:ff9b::808:808", "64:ff9b::8.8.8.8", "64:ff9b::/96", "64:ff9b:1::808:808", "64:ff9b::/32"} {
		if a.Check(target) == nil {
			t.Errorf("%s was allowed", target)
		}
	}
	for _, target := range []string{"2001:db8::5", "2001:db8::/48", "::1", "fe80::1"} {
		if err := a.Check(target); err != nil {
			t.Errorf("%s: %v", target, err)
		}
	}
	// They're refused even when the allowlist has the IPv4 address: write it as IPv4.
	b, err := ParseAllowlist("8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	if b.Check("::ffff:8.8.8.8") == nil || b.Check("8.8.8.8") != nil {
		t.Error("an IPv4 allowlist should take the IPv4 form only")
	}
}
