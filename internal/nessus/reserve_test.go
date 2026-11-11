// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package nessus

import (
	"os"
	"path/filepath"
	"testing"
)

// Exports with the same name, as two in the same second have, never replace each other
// or any other file.
func TestReserveNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "scan-12-20261110T000000Z.nessus")
	if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{existing: true}
	for range 3 {
		p, err := reserve(dir, "scan-12-20261110T000000Z", ".nessus")
		if err != nil {
			t.Fatal(err)
		}
		if seen[p] {
			t.Fatalf("%s reserved twice", p)
		}
		seen[p] = true
	}
	if data, _ := os.ReadFile(existing); string(data) != "keep" {
		t.Error("the existing file changed")
	}
	if !seen[filepath.Join(dir, "scan-12-20261110T000000Z-3.nessus")] {
		t.Errorf("names: %v", seen)
	}
}
