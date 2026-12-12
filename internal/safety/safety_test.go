// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package safety

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAllowlist(t *testing.T) {
	a, err := ParseAllowlist("192.0.2.0/25, 192.0.2.128/25\n198.51.100.10-198.51.100.20 203.0.113.5 2001:db8::/64, lab01.example.com, *.lab.example.net")
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{
		"192.0.2.0/24",                // spans two adjacent allowed blocks
		"192.0.2.7",                   //
		"192.0.2.200-192.0.2.210",     //
		"192.0.2.1-20",                // short range
		"198.51.100.12-198.51.100.20", //
		"203.0.113.5", "203.0.113.5/32",
		"2001:db8::1", "2001:db8::/80",
		"LAB01.example.com", "lab01.example.com.",
		"web.lab.example.net", "a.b.lab.example.net",
	}
	for _, target := range allowed {
		if err := a.Check(target); err != nil {
			t.Errorf("%s: %v", target, err)
		}
	}
	refused := []string{
		// IPv6 zones, whose text after the % netip doesn't check.
		"2001:db8::1%eth0", "2001:db8::1%x/0", "2001:db8::1%eth0-2001:db8:ffff::1", "2001:db8::1%;8.8.8.8",
		"2001:db8::1% 8.8.8.8",
		"192.0.2.0/23",               // larger than the allowlist
		"203.0.113.200",              //
		"198.51.100.9-198.51.100.12", // starts outside
		"198.51.100.0/24",            //
		"203.0.113.6",                //
		"2001:db8:0:1::1",            //
		"lab02.example.com",          //
		"lab.example.net",            // the wildcard covers subdomains only
		"evil-lab.example.net",       //
		"example.com",                //
		"0.0.0.0/0", "::/0",          //
		"192.0.2.300", "192.0.2.1-300", "192.0.2.20-10", "192.0.2.0/33", // malformed
		"https://lab01.example.com/",   // not a target format we can check
		"lab01.example.com[192.0.2.7]", //
	}
	for _, target := range refused {
		if err := a.Check(target); err == nil {
			t.Errorf("%s: allowed", target)
		}
	}
	// A list is allowed only if every entry is.
	if err := a.Check("192.0.2.7, 203.0.113.200"); err == nil || !strings.Contains(err.Error(), "203.0.113.200") || strings.Contains(err.Error(), "192.0.2.7") {
		t.Errorf("mixed list: %v", err)
	}
	if err := a.Check(" , "); err == nil {
		t.Error("an empty target list must be refused")
	}
}

// The allowlist also reads octet ranges, pasted dashes, and spaced ranges, and String
// says how it read them, in a form it reads back the same.
func TestAllowlistForms(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"10.1.2/3.200–254", "10.1.2.200-254, 10.1.3.200-254"},
		{"10.1.2-3.200-254", "10.1.2.200-254, 10.1.3.200-254"},
		{"192.0.2.10 - 192.0.2.20; 192.0.2.*", "192.0.2.0/24"},
		{"192.0.2.1 — 20, lab.example.com", "192.0.2.1-20, lab.example.com"},
		{"10.0.0-1.*", "10.0.0.0/23"},
		{"192.0.2.0/25, 192.0.2.128/25, 198.51.100.10-198.51.100.20, 203.0.113.5, 2001:db8::/64, 2001:db8:1::1-2001:db8:1::9, LAB01.example.com, *.lab.example.net",
			"192.0.2.0/24, 198.51.100.10-20, 203.0.113.5, 2001:db8::/64, 2001:db8:1::1-2001:db8:1::9, lab01.example.com, *.lab.example.net"},
	} {
		a, err := ParseAllowlist(c.in)
		if err != nil {
			t.Errorf("%q: %v", c.in, err)
			continue
		}
		if got := a.String(); got != c.want {
			t.Errorf("%q read as %q, want %q", c.in, got, c.want)
		}
		if again, err := ParseAllowlist(a.String()); err != nil || again.String() != a.String() {
			t.Errorf("%q doesn't read back: %v, %v", a.String(), again, err)
		}
	}
	a, _ := ParseAllowlist("10.1.2/3.200-254")
	for target, want := range map[string]bool{
		"10.1.2.200": true, "10.1.3.254": true, "10.1.3.200-10.1.3.210": true,
		"10.1.2.199": false, "10.1.4.200": false, "10.1.2.200-10.1.3.200": false,
	} {
		if got := a.Check(target) == nil; got != want {
			t.Errorf("%s: allowed %v, want %v", target, got, want)
		}
	}
	// Scan targets aren't read in the allowlist's extra forms.
	if err := a.Check("10.1.2/3.200"); err == nil {
		t.Error("an octet list as a scan target was allowed")
	}
}

// A host name or wildcard domain in the allowlist ending in a dot means the same name.
func TestAllowlistTrailingDot(t *testing.T) {
	a, err := ParseAllowlist("scan.example.com., *.lab.example.net.")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"scan.example.com", "scan.example.com.", "SCAN.example.com", "web.lab.example.net", "web.lab.example.net."} {
		if err := a.Check(target); err != nil {
			t.Errorf("%s: %v", target, err)
		}
	}
	for _, target := range []string{"lab.example.net", "other.example.com"} {
		if a.Check(target) == nil {
			t.Errorf("%s was allowed", target)
		}
	}
	if got := a.String(); got != "scan.example.com, *.lab.example.net" {
		t.Errorf("read as %q", got)
	}
}

func TestAllowlistParseErrors(t *testing.T) {
	for _, s := range []string{"", " , ", "192.0.2.0/33", "192.0.2.300", "*.", "*.-bad", "bad_host!", "192.0.2.5-192.0.2.1",
		"192.0.2.5/6.1", "192.0.2.20-10", "192.0.2.256-300", "*", "10.*.*.*", "192.0.2.0/24/25",
		"2001:db8::/64%eth0", "fe80::1%eth0", "2001:db8::1%x-2001:db8::9"} {
		if _, err := ParseAllowlist(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
	var nilList *Allowlist
	if !nilList.Empty() || nilList.Check("192.0.2.1") == nil {
		t.Error("a nil allowlist must refuse everything")
	}
}

func TestAuditLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "audit.log")
	l, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []string{"done", "declined"} {
		if err := l.Record(Entry{Scanner: "scanner:8834", Tool: "scan_launch", ScanID: 12, Targets: "192.0.2.7", Outcome: outcome}); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %q", lines)
	}
	var e Entry
	if err := json.Unmarshal([]byte(lines[1]), &e); err != nil || e.Outcome != "declined" || e.Time == "" || e.ScanID != 12 {
		t.Errorf("entry %+v, %v", e, err)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", info.Mode().Perm())
		}
	}
	if _, err := OpenAuditLog(""); err == nil {
		t.Error("an empty path must be an error")
	}
}
