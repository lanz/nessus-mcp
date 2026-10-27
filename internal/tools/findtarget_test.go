// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
)

type fakeScan struct {
	id      int
	name    string
	folder  int
	targets string
	file    any // file_targets
	agent   bool
	status  int // HTTP status for the editor; 0 means 200
	// imported: the editor has no target fields, and the targets are only in the
	// results (GET /scans/{id}), as for imported scan results.
	imported bool
}

// findSession serves a scan list and one editor response per scan.
func findSession(t *testing.T, scans []fakeScan, editorCalls *atomic.Int32) *mcp.ClientSession {
	t.Helper()
	props, err := os.ReadFile(filepath.Join("..", "nessus", "testdata", "properties_manager.json"))
	if err != nil {
		t.Fatal(err)
	}
	type summary struct {
		ID               int    `json:"id"`
		Name             string `json:"name"`
		Status           string `json:"status"`
		FolderID         int    `json:"folder_id"`
		LastModification int64  `json:"last_modification_date"`
	}
	list := struct {
		Folders []map[string]any `json:"folders"`
		Scans   []summary        `json:"scans"`
	}{Folders: []map[string]any{{"id": 2, "name": "Trash", "type": "trash"}, {"id": 3, "name": "My Scans", "type": "main"}}}
	editors := map[string]fakeScan{}
	for i, s := range scans {
		list.Scans = append(list.Scans, summary{s.id, s.name, "completed", s.folder, int64(1_790_000_000 - i)})
		editors[fmt.Sprintf("/editor/scan/%d", s.id)] = s
	}
	listJSON, _ := json.Marshal(list)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/session":
			_, _ = w.Write([]byte(`{"username":"reader","permissions":32}`))
		case p == "/server/properties":
			_, _ = w.Write(props)
		case p == "/server/status":
			_, _ = w.Write([]byte(`{"status":"ready"}`))
		case p == "/scans":
			_, _ = w.Write(listJSON)
		case strings.HasPrefix(p, "/scans/") && editors["/editor/scan"+strings.TrimPrefix(p, "/scans")].imported:
			targets, _ := json.Marshal(editors["/editor/scan"+strings.TrimPrefix(p, "/scans")].targets)
			fmt.Fprintf(w, `{"info": {"name": "x", "status": "imported", "targets": %s}, "hosts": []}`, targets)
		case strings.HasPrefix(p, "/editor/scan/"):
			editorCalls.Add(1)
			s, ok := editors[p]
			if !ok || s.status != 0 {
				w.WriteHeader(map[bool]int{true: s.status, false: http.StatusNotFound}[ok])
				_, _ = w.Write([]byte(`{"error":"denied"}`))
				return
			}
			if s.imported {
				_, _ = w.Write([]byte(`{"is_agent": false, "settings": {"basic": {"inputs": [{"id": "name", "default": "x"}, {"id": "description", "default": ""}]}}}`))
				return
			}
			targets, _ := json.Marshal(s.targets)
			file, _ := json.Marshal(s.file)
			fmt.Fprintf(w, `{"is_agent": %t, "settings": {"basic": {"inputs": [{"id": "text_targets", "default": %s}, {"id": "file_targets", "default": %s}]}}}`,
				s.agent, targets, file)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := nessus.New(nessus.Config{URL: srv.URL, AccessKey: "a", SecretKey: "b", Insecure: true, Retries: -1})
	if err != nil {
		t.Fatal(err)
	}
	sc := &Scanner{Client: c}
	if sc.Caps, sc.DetectErr = nessus.Detect(context.Background(), c); sc.DetectErr != nil {
		t.Fatal(sc.DetectErr)
	}
	return scannerSession(t, sc)
}

var findScans = []fakeScan{
	{id: 1, name: "Lab /24", folder: 3, targets: "192.0.2.0/24\nlab01.example.com"},
	{id: 2, name: "Single host", folder: 3, targets: "192.0.2.5, 198.51.100.1"},
	{id: 3, name: "Other network", folder: 3, targets: "198.51.100.0/24"},
	{id: 4, name: "Names only", folder: 3, targets: "web01.example.com, LAB01"},
	{id: 5, name: "Target file", folder: 3, file: "hosts.txt"},
	{id: 6, name: "Agents", folder: 3, agent: true},
	{id: 7, name: "Old, in trash", folder: 2, targets: "192.0.2.5"},
	{id: 8, name: "Not allowed", folder: 3, status: http.StatusForbidden},
	{id: 9, name: "Range and file", folder: 3, targets: "192.0.2.1-20", file: "more.txt"},
	{id: 10, name: "Imported results", folder: 3, targets: "192.0.2.0/26", imported: true},
}

func findTarget(t *testing.T, cs *mcp.ClientSession, args map[string]any) findTargetOut {
	t.Helper()
	var out findTargetOut
	if msg := call(t, cs, "scan_find_target", args, &out); msg != "" {
		t.Fatalf("scan_find_target %v: %s", args, msg)
	}
	return out
}

func matchedIDs(out findTargetOut) map[int]findMatch {
	m := map[int]findMatch{}
	for _, row := range out.Matches {
		m[row.ScanID] = row
	}
	return m
}

func uncheckedIDs(out findTargetOut) map[int]string {
	m := map[int]string{}
	for _, row := range out.NotChecked {
		m[row.ScanID] = row.Reason
	}
	return m
}

func TestFindTargetByAddress(t *testing.T) {
	var calls atomic.Int32
	cs := findSession(t, findScans, &calls)
	out := findTarget(t, cs, map[string]any{"target": "192.0.2.5"})
	got := matchedIDs(out)
	if len(got) != 4 || got[1].Targets[0].Relation != "contains" || got[2].Targets[0].Relation != "exact" ||
		got[9].Targets[0].Relation != "contains" || got[10].Targets[0].Relation != "contains" {
		t.Fatalf("matches: %+v", out.Matches)
	}
	if !strings.Contains(got[10].Note, "Imported scan results") {
		t.Errorf("an imported scan's match should say its targets come from the results: %q", got[10].Note)
	}
	if got[1].Targets[0].Target != "192.0.2.0/24" || len(got[1].Targets) != 1 {
		t.Errorf("scan 1 should match only its /24: %+v", got[1].Targets)
	}
	if !strings.Contains(got[9].Note, "uploaded target file") {
		t.Errorf("a match with a target file should say so: %q", got[9].Note)
	}
	if got[1].Folder != "My Scans" || got[1].Schedule != "on demand" {
		t.Errorf("scan row: %+v", got[1])
	}
	un := uncheckedIDs(out)
	for id, want := range map[int]string{4: "host names", 5: "uploaded target file", 6: "agent scan", 8: "403"} {
		if !strings.Contains(un[id], want) {
			t.Errorf("scan %d not checked: %q, want %q", id, un[id], want)
		}
	}
	if _, ok := un[3]; ok {
		t.Error("a scan of a different network was checked and doesn't target it")
	}
	if _, ok := un[1]; ok {
		t.Error("a matched scan shouldn't also be listed as not checked")
	}
	if out.ScansTotal != 9 || out.ScansChecked != 9 || calls.Load() != 9 {
		t.Errorf("trash should be skipped: total %d checked %d editor calls %d", out.ScansTotal, out.ScansChecked, calls.Load())
	}
	if !strings.Contains(out.Note, "Search for the host's name too") {
		t.Errorf("note: %q", out.Note)
	}
}

func TestFindTargetByNetworkAndTrash(t *testing.T) {
	cs := findSession(t, findScans, new(atomic.Int32))
	out := findTarget(t, cs, map[string]any{"target": "192.0.2.0/28", "include_trash": true})
	got := matchedIDs(out)
	want := map[int]string{1: "contains", 2: "within", 7: "within", 9: "overlaps", 10: "contains"}
	if len(got) != len(want) {
		t.Fatalf("matches: %+v", out.Matches)
	}
	for id, rel := range want {
		if got[id].Targets[0].Relation != rel {
			t.Errorf("scan %d: relation %q, want %q", id, got[id].Targets[0].Relation, rel)
		}
	}
}

func TestFindTargetByHostname(t *testing.T) {
	cs := findSession(t, findScans, new(atomic.Int32))
	out := findTarget(t, cs, map[string]any{"target": "lab01.example.com"})
	got := matchedIDs(out)
	if len(got) != 2 || got[1].Targets[0].Relation != "exact" || got[4].Targets[0].Relation != "possible" {
		t.Fatalf("matches: %+v", out.Matches)
	}
	if _, ok := uncheckedIDs(out)[2]; ok {
		t.Error("address-only scans aren't 'not checked' for a host name query; the note covers them")
	}
	if !strings.Contains(out.Note, "Search for the host's IP address too") {
		t.Errorf("note: %q", out.Note)
	}
}

func TestFindTargetLimitsAndInput(t *testing.T) {
	var calls atomic.Int32
	cs := findSession(t, findScans, &calls)
	out := findTarget(t, cs, map[string]any{"target": "192.0.2.5", "max_scans": 2})
	if out.ScansChecked != 2 || calls.Load() != 2 || !strings.Contains(out.Note, "2 most recently changed of 9") {
		t.Errorf("checked %d, editor calls %d, note %q", out.ScansChecked, calls.Load(), out.Note)
	}
	for _, bad := range []map[string]any{
		{"target": ""},
		{"target": "192.0.2.5, 192.0.2.6"},
		{"target": "10.0.0/24"},
		{"target": "link6"},
		{"target": "lab01.example.com/24"},
		{"target": "192.0.2.5", "max_scans": 5000},
	} {
		var o findTargetOut
		if msg := call(t, cs, "scan_find_target", bad, &o); msg == "" {
			t.Errorf("%v should be refused", bad)
		}
	}
}
