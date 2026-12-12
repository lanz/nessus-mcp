// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	week1 = filepath.Join("..", "report", "testdata", "week1.nessus")
	week2 = filepath.Join("..", "report", "testdata", "week2.nessus")
)

func client(t *testing.T, opts ReportOptions) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	if err := RegisterReports(s, opts); err != nil {
		t.Fatal(err)
	}
	serverT, clientT := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "client", Version: "0"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// call runs a tool and decodes its structured result into out. It returns the error
// text when the tool reports an error.
func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any, out any) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error: %v", name, err)
	}
	if res.IsError {
		var msgs []string
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				msgs = append(msgs, tc.Text)
			}
		}
		return strings.Join(msgs, " ")
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s: decoding %s: %v", name, raw, err)
		}
	}
	return ""
}

func TestSummary(t *testing.T) {
	var out summaryOut
	if msg := call(t, client(t, ReportOptions{}), "report_summary", map[string]any{"path": week1}, &out); msg != "" {
		t.Fatal(msg)
	}
	if out.Hosts != 3 || out.Findings != 6 || out.CredentialedHosts != 1 || out.Policy != "Weekly internal" {
		t.Errorf("summary = %+v", out)
	}
	if out.BySeverity["critical"] != 1 || out.BySeverity["medium"] != 2 || out.BySeverity["info"] != 1 {
		t.Errorf("by severity = %v", out.BySeverity)
	}
	if len(out.TopFindings) != 4 || out.TopFindings[0].PluginID != 200001 || !out.TopFindings[0].Exploit {
		t.Errorf("top findings = %+v", out.TopFindings)
	}
	if out.TopHosts[0].Name != "192.0.2.10" || out.ScanStart != "2026-01-01T00:58:20Z" {
		t.Errorf("top host %+v, start %s", out.TopHosts[0], out.ScanStart)
	}
}

func TestFindingsFiltersAndPaging(t *testing.T) {
	cs := client(t, ReportOptions{})
	var out findingsOut
	call(t, cs, "report_findings", map[string]any{"path": week1}, &out)
	if out.Total != 5 {
		t.Errorf("default excludes info: total %d, want 5", out.Total)
	}
	call(t, cs, "report_findings", map[string]any{"path": week1, "min_severity": "info"}, &out)
	if out.Total != 6 {
		t.Errorf("info included: total %d", out.Total)
	}
	call(t, cs, "report_findings", map[string]any{"path": week1, "cve": "CVE-2026-0001"}, &out)
	if out.Total != 1 || out.Findings[0].Host != "192.0.2.10" || len(out.Findings[0].CVEs) != 2 {
		t.Errorf("cve filter = %+v", out)
	}
	call(t, cs, "report_findings", map[string]any{"path": week1, "limit": 2, "offset": 4}, &out)
	if out.Total != 5 || len(out.Findings) != 1 {
		t.Errorf("paging: total %d, rows %d", out.Total, len(out.Findings))
	}
	for args, want := range map[string]map[string]any{
		"min_severity": {"path": week1, "min_severity": "severe"},
		"limit":        {"path": week1, "limit": 501},
		"offset":       {"path": week1, "offset": -1},
	} {
		if msg := call(t, cs, "report_findings", want, nil); !strings.Contains(msg, args) {
			t.Errorf("bad %s: error %q", args, msg)
		}
	}
}

func TestHostsAndPlugin(t *testing.T) {
	cs := client(t, ReportOptions{})
	var hosts hostsOut
	call(t, cs, "report_hosts", map[string]any{"path": week1}, &hosts)
	if hosts.Total != 3 || hosts.Hosts[1].NetBIOS != "FILESRV" || hosts.Hosts[0].OS == "" {
		t.Errorf("hosts = %+v", hosts)
	}
	var p pluginOut
	call(t, cs, "report_plugin", map[string]any{"path": week1, "plugin_id": 200002}, &p)
	if p.TotalAffected != 2 || p.Synopsis == "" || len(p.Affected) != 2 {
		t.Errorf("plugin = %+v", p)
	}
	if msg := call(t, cs, "report_plugin", map[string]any{"path": week1, "plugin_id": 1}, nil); !strings.Contains(msg, "isn't in this report") {
		t.Errorf("unknown plugin: %q", msg)
	}
}

// A long description comes back whole, and one past the cap is named as cut.
func TestReportPluginLongDescription(t *testing.T) {
	data, err := os.ReadFile(week1)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?s)<description>.*?</description>`)
	withDescription := func(desc string) string {
		path := filepath.Join(t.TempDir(), "long.nessus")
		if err := os.WriteFile(path, re.ReplaceAll(data, []byte("<description>"+desc+"</description>")), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cs := client(t, ReportOptions{})
	var p pluginOut
	call(t, cs, "report_plugin", map[string]any{"path": withDescription(longDescription), "plugin_id": 200001}, &p)
	if p.Description != longDescription || len(p.TruncatedFields) != 0 {
		t.Errorf("description: %d bytes of %d, truncated %v", len(p.Description), len(longDescription), p.TruncatedFields)
	}
	huge := strings.Repeat("x", maxDescription+100)
	call(t, cs, "report_plugin", map[string]any{"path": withDescription(huge), "plugin_id": 200001}, &p)
	if len(p.Description) != maxDescription || !slices.Equal(p.TruncatedFields, []string{"description"}) {
		t.Errorf("past the cap: %d bytes, truncated %v", len(p.Description), p.TruncatedFields)
	}
}

func TestPluginOutput(t *testing.T) {
	cs := client(t, ReportOptions{})
	var out outputOut
	call(t, cs, "report_plugin_output", map[string]any{"path": week1, "host": "192.0.2.10", "plugin_id": 200001}, &out)
	if len(out.Outputs) != 1 || !strings.Contains(out.Outputs[0].Text, "Installed version") || out.Warning == "" {
		t.Fatalf("output = %+v", out)
	}
	call(t, cs, "report_plugin_output", map[string]any{"path": week1, "host": "192.0.2.10", "plugin_id": 200001, "max_bytes": 20}, &out)
	if o := out.Outputs[0]; !o.Truncated || len(o.Text) > 20 || o.Bytes <= 20 {
		t.Errorf("truncation = %+v", o)
	}
	call(t, cs, "report_plugin_output", map[string]any{"path": week1, "host": "192.0.2.10", "plugin_id": 200001, "port": 22}, &out)
	if len(out.Outputs) != 0 {
		t.Errorf("port filter returned %d outputs", len(out.Outputs))
	}
}

func TestTruncateKeepsUTF8Valid(t *testing.T) {
	s := "ab€cd" // € is 3 bytes, at offsets 2–4
	for n := 0; n <= len(s); n++ {
		if got := truncate(s, n); !utf8.ValidString(got) || len(got) > n {
			t.Errorf("truncate(%d) = %q", n, got)
		}
	}
}

func TestCompare(t *testing.T) {
	var out compareOut
	if msg := call(t, client(t, ReportOptions{}), "report_compare", map[string]any{"old_path": week1, "new_path": week2}, &out); msg != "" {
		t.Fatal(msg)
	}
	if out.NewCount != 1 || out.FixedCount != 1 || out.Fixed[0].Plugin == "" || out.New[0].Plugin == "" {
		t.Errorf("compare = %+v", out)
	}
	if out.FindingsNotRescanned != 3 || len(out.HostsOnlyInOld) != 2 || len(out.HostsOnlyInNew) != 1 {
		t.Errorf("unmatched hosts = %+v", out)
	}
}

func TestPathPolicy(t *testing.T) {
	dir := t.TempDir()
	inside := filepath.Join(dir, "copy.nessus")
	data, err := os.ReadFile(week1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inside, data, 0o600); err != nil {
		t.Fatal(err)
	}
	notNessus := filepath.Join(dir, "keys.txt")
	if err := os.WriteFile(notNessus, []byte("secretKey=abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(dir, "fake.nessus")
	if err := os.WriteFile(fake, []byte("secretKey=abc"), 0o600); err != nil {
		t.Fatal(err)
	}

	open := client(t, ReportOptions{})
	for path, want := range map[string]string{
		notNessus:                      "only .nessus",
		fake:                           "isn't a Nessus v2 report",
		filepath.Join(dir, "x.nessus"): "not found",
		dir:                            "only .nessus",
		"":                             "path is required",
	} {
		msg := call(t, open, "report_summary", map[string]any{"path": path}, nil)
		if !strings.Contains(msg, want) {
			t.Errorf("%q: error %q, want %q", path, msg, want)
		}
		if strings.Contains(msg, "secretKey") {
			t.Errorf("%q: error echoes file content", path)
		}
	}

	restricted := client(t, ReportOptions{Dirs: []string{dir}})
	if msg := call(t, restricted, "report_summary", map[string]any{"path": inside}, nil); msg != "" {
		t.Errorf("inside the allowed dir: %s", msg)
	}
	if msg := call(t, restricted, "report_summary", map[string]any{"path": week1}, nil); !strings.Contains(msg, "outside the report directories") {
		t.Errorf("outside the allowed dir: %q", msg)
	}
	if msg := call(t, restricted, "report_summary", map[string]any{"path": filepath.Join(dir, "..", filepath.Base(dir)+"x", "a.nessus")}, nil); msg == "" {
		t.Error("a sibling directory with the same prefix must not count as inside")
	}

	var list listOut
	call(t, restricted, "report_list", map[string]any{}, &list)
	if len(list.Files) != 2 { // copy.nessus and fake.nessus; keys.txt isn't listed
		t.Errorf("list = %+v", list.Files)
	}
	if msg := call(t, restricted, "report_list", map[string]any{"dir": filepath.Dir(week1)}, nil); !strings.Contains(msg, "outside") {
		t.Errorf("listing outside the allowed dirs: %q", msg)
	}
	if msg := call(t, open, "report_list", map[string]any{}, nil); !strings.Contains(msg, "NESSUS_MCP_REPORT_DIRS") {
		t.Errorf("list with no dirs: %q", msg)
	}
}

func TestSymlinkToOtherFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secrets.txt")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "report.nessus")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	msg := call(t, client(t, ReportOptions{}), "report_summary", map[string]any{"path": link}, nil)
	if !strings.Contains(msg, "only .nessus") {
		t.Errorf("symlink to a non-.nessus file: %q", msg)
	}
}

func TestCacheReloadsChangedFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "r.nessus")
	for i, src := range []string{week1, week2} {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		var out summaryOut
		call(t, client(t, ReportOptions{}), "report_summary", map[string]any{"path": p}, &out)
		if want := []int{3, 2}[i]; out.Hosts != want {
			t.Errorf("round %d: hosts %d, want %d", i, out.Hosts, want)
		}
	}
}

// A link to a network share or device path is refused before it's followed, so the
// share is never contacted. Only Windows has these paths, and creating a link may need
// privileges. The links point at a named-pipe path, which the server refuses like a
// share: Windows' os.Symlink stats its target, and a share would make it wait on the
// network.
func TestSymlinkToShareIsRefused(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("network paths are Windows paths")
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "report.nessus")
	if err := os.Symlink(`\\.\pipe\nessus-mcp-test\report.nessus`, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	linkedDir := filepath.Join(dir, "reports")
	if err := os.Symlink(`\\.\pipe\nessus-mcp-test`, linkedDir); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	cs := client(t, ReportOptions{})
	for _, p := range []string{link, filepath.Join(linkedDir, "week1.nessus")} {
		if msg := call(t, cs, "report_summary", map[string]any{"path": p}, nil); !strings.Contains(msg, "network") {
			t.Errorf("%s: %q", p, msg)
		}
	}
	if msg := call(t, cs, "report_list", map[string]any{"dir": linkedDir}, nil); !strings.Contains(msg, "network") {
		t.Errorf("report_list: %q", msg)
	}
}
