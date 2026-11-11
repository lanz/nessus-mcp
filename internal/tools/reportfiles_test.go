// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A path outside the report folders is refused from its text, before anything looks at
// the file system, with the same message whether or not it exists.
func TestOutsideIsRefusedBeforeLooking(t *testing.T) {
	root := t.TempDir()
	reports := filepath.Join(root, "reports")
	if err := os.Mkdir(reports, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside.nessus")
	if err := os.WriteFile(outside, []byte("<NessusClientData_v2/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	rf, err := newReportFiles([]string{reports})
	if err != nil {
		t.Fatal(err)
	}
	var msgs []string
	for _, p := range []string{outside, filepath.Join(root, "missing.nessus"), filepath.Join(reports, "..", "outside.nessus")} {
		_, _, err := rf.resolve(p)
		if err == nil || !strings.Contains(err.Error(), "outside the report directories") {
			t.Errorf("%s: %v", p, err)
			continue
		}
		msgs = append(msgs, strings.Replace(err.Error(), filepath.Base(p), "NAME", 1))
	}
	if len(msgs) == 3 && (msgs[0] != msgs[1] || msgs[1] != msgs[2]) {
		t.Errorf("messages differ: %q", msgs)
	}
	if _, err := rf.list(root); err == nil || !strings.Contains(err.Error(), "outside the report directories") {
		t.Errorf("list outside: %v", err)
	}
	// Inside still works, and a missing file inside says so.
	if _, _, err := rf.resolve(filepath.Join(reports, "missing.nessus")); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing inside: %v", err)
	}
}

// Network and device paths are refused on Windows, with or without report folders.
func TestNetworkPathsAreRefused(t *testing.T) {
	if runtime.GOOS != "windows" {
		if remotePath("/srv/reports/a.nessus") || remotePath("//host/share/a.nessus") {
			t.Error("only Windows has network paths")
		}
		t.Skip("network paths are a Windows matter")
	}
	for _, p := range []string{`\\attacker.example@SSL\x\r.nessus`, `\\host\share\r.nessus`, `//host/share/r.nessus`,
		`\\?\UNC\host\share\r.nessus`, `\\.\pipe\x.nessus`} {
		if !remotePath(p) {
			t.Errorf("%s isn't seen as remote", p)
		}
		for _, dirs := range [][]string{nil, {t.TempDir()}} {
			rf, err := newReportFiles(dirs)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := rf.resolve(p); err == nil || !strings.Contains(err.Error(), "network and device paths") && !strings.Contains(err.Error(), "outside") {
				t.Errorf("%s with %v: %v", p, dirs, err)
			}
			if _, err := rf.list(strings.TrimSuffix(p, `\r.nessus`)); err == nil {
				t.Errorf("list %s with %v: no error", p, dirs)
			}
		}
	}
	if remotePath(`C:\reports\a.nessus`) {
		t.Error(`C:\ is local`)
	}
}
