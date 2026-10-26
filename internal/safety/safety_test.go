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
		"192.0.2.0/23",               // larger than the allowlist
		"203.0.113.200",                  //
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

func TestAllowlistParseErrors(t *testing.T) {
	for _, s := range []string{"", " , ", "192.0.2.0/33", "192.0.2.300", "*.", "*.-bad", "bad_host!", "192.0.2.5-192.0.2.1"} {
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
