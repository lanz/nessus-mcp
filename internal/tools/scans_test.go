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
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
)

// fullScanner serves detection plus the scan fixtures from internal/nessus/testdata.
func fullScanner(t *testing.T, edition string, scanAPI bool) *httptest.Server {
	t.Helper()
	td := filepath.Join("..", "nessus", "testdata")
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(td, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	props := string(read("properties_" + edition + ".json"))
	if !scanAPI {
		props = strings.ReplaceAll(props, `"scan_api": true`, `"scan_api": false`)
	}
	files := map[string]string{
		"/scans":                           "scans.json",
		"/scans/12":                        "scan_12.json",
		"/scans/12/hosts/2":                "host_12_2.json",
		"/scans/12/hosts/2/plugins/200001": "plugin_output_12_2_200001.json",
		"/plugins/plugin/200001":           "plugin_200001.json",
		"/plugins/families":                "plugin_families.json",
		"/plugins/families/1":              "plugin_family_1.json",
		"/policies":                        "policies.json",
		"/scanners":                        "scanners.json",
		"/scanners/1/agents":               "agents.json",
		"/scanners/1/agent-groups":         "agent_groups.json",
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/session":
			_, _ = w.Write([]byte(`{"username":"reader","permissions":32}`))
		case r.URL.Path == "/server/properties":
			_, _ = w.Write([]byte(props))
		case r.URL.Path == "/server/status":
			_, _ = w.Write([]byte(`{"status":"ready"}`))
		case r.URL.Path == "/plugins/plugin/200099":
			// A monthly rollup's description lists every vulnerability it fixes.
			p := map[string]any{"id": 200099, "name": "KB0000000: Example Monthly Rollup", "family_name": "Windows : Microsoft Bulletins",
				"attributes": []map[string]string{
					{"attribute_name": "description", "attribute_value": longDescription},
					{"attribute_name": "solution", "attribute_value": "Apply the rollup."},
					{"attribute_name": "plugin_type", "attribute_value": strings.Repeat("x", 5000)},
				}}
			_ = json.NewEncoder(w).Encode(p)
		case r.URL.Path == "/scans/14":
			// A scan whose target list is longer than scan_details shows.
			var d map[string]any
			_ = json.Unmarshal(read("scan_12.json"), &d)
			d["info"].(map[string]any)["targets"] = longTargets
			_ = json.NewEncoder(w).Encode(d)
		case r.URL.Path == "/scans/13":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"API is not available"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/scans/12/export":
			_, _ = w.Write([]byte(`{"file": 5, "token": "t"}`))
		case r.URL.Path == "/scans/12/export/5/status":
			_, _ = w.Write([]byte(`{"status":"ready"}`))
		case r.URL.Path == "/scans/12/export/5/download":
			_, _ = w.Write(read("../../report/testdata/week1.nessus"))
		case files[r.URL.Path] != "":
			_, _ = w.Write(read(files[r.URL.Path]))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"The requested file was not found."}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func scanSession(t *testing.T, edition string, scanAPI bool, exportDir string) *mcp.ClientSession {
	t.Helper()
	srv := fullScanner(t, edition, scanAPI)
	c, err := nessus.New(nessus.Config{URL: srv.URL, AccessKey: "a", SecretKey: "b", Insecure: true, Retries: -1})
	if err != nil {
		t.Fatal(err)
	}
	sc := &Scanner{Client: c, ExportDir: exportDir}
	if sc.Caps, sc.DetectErr = nessus.Detect(context.Background(), c); sc.DetectErr != nil {
		t.Fatal(sc.DetectErr)
	}
	ctx := context.Background()
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	if err := RegisterReports(s, ReportOptions{}); err != nil {
		t.Fatal(err)
	}
	RegisterScanner(s, sc)
	serverT, clientT := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func toolNames(t *testing.T, cs *mcp.ClientSession) map[string]*mcp.Tool {
	t.Helper()
	res, err := cs.ListTools(context.Background(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		out[tool.Name] = tool
	}
	return out
}

func TestToolsFollowTheLicense(t *testing.T) {
	scanTools := append(slices.Clone(scanToolNames), "plugin_details")
	full := toolNames(t, scanSession(t, "manager", true, t.TempDir()))
	for _, name := range append(scanTools, "scan_export", "server_status") {
		if full[name] == nil {
			t.Errorf("manager with an export dir: %s missing", name)
		}
	}
	restricted := toolNames(t, scanSession(t, "professional", false, t.TempDir()))
	for _, name := range append(slices.Clone(scanToolNames), "scan_export") {
		if restricted[name] != nil {
			t.Errorf("restricted license offers %s", name)
		}
	}
	if restricted["plugin_details"] == nil || restricted["server_status"] == nil {
		t.Error("restricted license should still offer plugin_details and server_status")
	}
	if noDir := toolNames(t, scanSession(t, "expert", true, "")); noDir["scan_export"] != nil || noDir["scan_list"] == nil {
		t.Error("scan_export needs an export directory; scan tools don't")
	}
	for name, tool := range full {
		readOnly := tool.Annotations != nil && tool.Annotations.ReadOnlyHint
		if readOnly == (name == "scan_export") {
			t.Errorf("%s: read-only hint %v", name, readOnly)
		}
	}
	if d := full["scan_export"].Annotations.DestructiveHint; d == nil || *d {
		t.Error("scan_export must be marked non-destructive")
	}
}

func TestScanList(t *testing.T) {
	cs := scanSession(t, "manager", true, "")
	var out scanListOut
	call(t, cs, "scan_list", map[string]any{}, &out)
	if out.Total != 2 || out.Scans[0].ID != 12 || out.Scans[0].Folder != "DMZ" || out.Scans[1].Schedule != "on demand" {
		t.Errorf("list = %+v", out)
	}
	call(t, cs, "scan_list", map[string]any{"include_trash": true}, &out)
	if out.Total != 3 {
		t.Errorf("with trash: %d", out.Total)
	}
	call(t, cs, "scan_list", map[string]any{"status": "canceled"}, &out)
	if out.Total != 1 || out.Scans[0].ID != 14 {
		t.Errorf("status filter = %+v", out)
	}
	call(t, cs, "scan_list", map[string]any{"name": "WEEKLY", "folder": "dmz"}, &out)
	if out.Total != 1 {
		t.Errorf("name and folder filter = %+v", out)
	}
}

func TestScanDetails(t *testing.T) {
	cs := scanSession(t, "manager", true, "")
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "scan_details", Arguments: map[string]any{"scan_id": 12}})
	if err != nil || res.IsError {
		t.Fatalf("err %v, result %+v", err, res)
	}
	raw, _ := json.Marshal(res)
	for _, secret := range []string{"SHOULD-NEVER-APPEAR", "********", "activation_code", "Community name"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("scan_details output contains %q", secret)
		}
	}
	var out scanDetailsOut
	call(t, cs, "scan_details", map[string]any{"scan_id": 12}, &out)
	if out.Name != "Weekly DMZ" || out.Policy != "Advanced Scan" || out.TotalHosts != 2 || out.Hosts[0].HostID != 2 {
		t.Errorf("details = %+v", out)
	}
	if out.BySeverity["critical"] != 1 || out.BySeverity["medium"] != 4 || out.BySeverity["info"] != 35 {
		t.Errorf("by severity = %v", out.BySeverity)
	}
	// Info-level rollups are left out by default; the most severe comes first.
	if out.TotalFindings != 2 || out.Findings[0].PluginID != 200001 || out.Findings[0].Severity != "critical" {
		t.Errorf("findings = %+v", out.Findings)
	}
	if out.HistoryCount != 2 || out.History[0].HistoryID != 102 {
		t.Errorf("history (newest first) = %+v", out.History)
	}
	call(t, cs, "scan_details", map[string]any{"scan_id": 12, "hosts_limit": 1, "findings_limit": 1, "min_severity": "info"}, &out)
	if len(out.Hosts) != 1 || len(out.Findings) != 1 || out.TotalFindings != 3 {
		t.Errorf("limits: %d hosts, %d of %d findings", len(out.Hosts), len(out.Findings), out.TotalFindings)
	}
}

// longDescription is about the size of a real rollup's (KB4022715's is 11,736 bytes),
// with its last vulnerability at the end, where a cut at 4,000 bytes used to drop it.
var longDescription = strings.Repeat("A remote code execution vulnerability exists in a Windows component. ", 170) +
	"The last one: CVE-2017-0000."

// longTargets is a target list of about 5,000 bytes.
var longTargets = func() string {
	var ts []string
	for i := range 400 {
		ts = append(ts, fmt.Sprintf("10.0.%d.%d", i/250, i%250))
	}
	return strings.Join(ts, ", ")
}()

// Text cut short says so: descriptions come back whole, and what's still cut is named.
func TestScannerTruncation(t *testing.T) {
	cs := scanSession(t, "manager", true, "")
	var p pluginDetailsOut
	call(t, cs, "plugin_details", map[string]any{"plugin_id": 200099}, &p)
	if got := p.Attributes["description"]; len(got) != 1 || got[0] != longDescription {
		t.Errorf("description: %d bytes of %d", len(strings.Join(got, "")), len(longDescription))
	}
	if !slices.Equal(p.TruncatedFields, []string{"plugin_type"}) || len(p.Attributes["plugin_type"][0]) != maxAttribute {
		t.Errorf("truncated fields = %v", p.TruncatedFields)
	}

	var d scanDetailsOut
	call(t, cs, "scan_details", map[string]any{"scan_id": 14}, &d)
	if len(d.Targets) > maxTargets || d.TargetsBytes != len(longTargets) {
		t.Errorf("targets: %d bytes shown, targets_bytes %d, want %d", len(d.Targets), d.TargetsBytes, len(longTargets))
	}
	d = scanDetailsOut{} // targets_bytes is left out when the list is whole
	call(t, cs, "scan_details", map[string]any{"scan_id": 12}, &d)
	if d.TargetsBytes != 0 {
		t.Errorf("a short target list reports targets_bytes %d", d.TargetsBytes)
	}
}

func TestScanHostAndOutput(t *testing.T) {
	cs := scanSession(t, "manager", true, "")
	var host scanHostOut
	call(t, cs, "scan_host", map[string]any{"scan_id": 12, "host_id": 2}, &host)
	if host.IP != "192.0.2.10" || host.OS != "Linux Kernel 6.8 on Ubuntu 24.04" || !host.Credentialed || host.Total != 2 {
		t.Errorf("host = %+v", host)
	}
	var out scanOutputOut
	call(t, cs, "scan_plugin_output", map[string]any{"scan_id": 12, "host_id": 2, "plugin_id": 200001}, &out)
	if out.Warning == "" || len(out.Outputs) != 2 || out.Outputs[0].Ports[0] != "443 / tcp / www" || out.RiskFactor != "Critical" || out.Solution == "" {
		t.Errorf("output = %+v", out)
	}
	call(t, cs, "scan_plugin_output", map[string]any{"scan_id": 12, "host_id": 2, "plugin_id": 200001, "max_bytes": 10}, &out)
	if !out.Outputs[0].Truncated || len(out.Outputs[0].Text) > 10 {
		t.Errorf("truncation = %+v", out.Outputs[0])
	}
}

func TestPluginDetails(t *testing.T) {
	var out pluginDetailsOut
	call(t, scanSession(t, "professional", false, ""), "plugin_details", map[string]any{"plugin_id": 200001}, &out)
	if out.Family != "Web Servers" || len(out.Attributes["cve"]) != 2 || out.Attributes["risk_factor"][0] != "Critical" {
		t.Errorf("plugin = %+v", out)
	}
}

func TestScanErrors(t *testing.T) {
	cs := scanSession(t, "manager", true, "")
	for args, want := range map[string]struct {
		tool string
		in   map[string]any
	}{
		"wasn't found":       {"scan_details", map[string]any{"scan_id": 99}},
		"license":            {"scan_details", map[string]any{"scan_id": 13}},
		"positive":           {"scan_host", map[string]any{"scan_id": 12, "host_id": -1}},
		"min_severity":       {"scan_details", map[string]any{"scan_id": 12, "min_severity": "worst"}},
		"max_bytes":          {"scan_plugin_output", map[string]any{"scan_id": 12, "host_id": 2, "plugin_id": 1, "max_bytes": 1 << 30}},
		"plugin 1 on host 2": {"scan_plugin_output", map[string]any{"scan_id": 12, "host_id": 2, "plugin_id": 1}},
	} {
		if msg := call(t, cs, want.tool, want.in, nil); !strings.Contains(msg, args) {
			t.Errorf("%s %v: error %q, want it to mention %q", want.tool, want.in, msg, args)
		}
	}
}

func TestScanExport(t *testing.T) {
	dir := t.TempDir()
	cs := scanSession(t, "manager", true, dir)
	var out exportOut
	if msg := call(t, cs, "scan_export", map[string]any{"scan_id": 12}, &out); msg != "" {
		t.Fatal(msg)
	}
	if filepath.Dir(out.Path) != dir || out.Bytes == 0 || out.Format != "nessus" || out.Next == "" {
		t.Fatalf("export = %+v", out)
	}
	// The export is readable by the report tools.
	var summary summaryOut
	if msg := call(t, cs, "report_summary", map[string]any{"path": out.Path}, &summary); msg != "" || summary.Hosts != 3 {
		t.Errorf("report_summary on the export: %q, %+v", msg, summary)
	}
}

// scan_export has a limit an hour, so a loop of calls can't fill the disk.
func TestScanExportLimit(t *testing.T) {
	old := maxExportsPerHour
	maxExportsPerHour = 2
	t.Cleanup(func() { maxExportsPerHour = old })
	cs := scanSession(t, "manager", true, t.TempDir())
	for i := range 2 {
		if msg := call(t, cs, "scan_export", map[string]any{"scan_id": 12}, nil); msg != "" {
			t.Fatalf("export %d: %s", i+1, msg)
		}
	}
	if msg := call(t, cs, "scan_export", map[string]any{"scan_id": 12}, nil); !strings.Contains(msg, "the limit") {
		t.Errorf("the third export: %q", msg)
	}
}

func TestExportDir(t *testing.T) {
	reports := t.TempDir()
	inside := filepath.Join(reports, "exports")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if got, err := ExportDir("", nil); got != "" || err != nil {
		t.Errorf("nothing set: %q, %v", got, err)
	}
	if got, err := ExportDir("", []string{reports}); err != nil || got == "" {
		t.Errorf("defaults to the report dir: %q, %v", got, err)
	}
	if _, err := ExportDir(inside, []string{reports}); err != nil {
		t.Errorf("inside the report dirs: %v", err)
	}
	if _, err := ExportDir(outside, []string{reports}); err == nil || !strings.Contains(err.Error(), "inside") {
		t.Errorf("outside the report dirs: %v", err)
	}
	if _, err := ExportDir(filepath.Join(outside, "missing"), nil); err == nil {
		t.Error("a missing directory should be an error")
	}
	if _, err := ExportDir(outside, nil); err != nil {
		t.Errorf("no report dirs: any directory is fine: %v", err)
	}
}

func TestPluginDetailsWithoutFeed(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"id": 7, "name": null, "family_name": null, "attributes": []}`))
	}))
	t.Cleanup(srv.Close)
	c, err := nessus.New(nessus.Config{URL: srv.URL, AccessKey: "a", SecretKey: "b", Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	st := &scanTools{c: c}
	_, out, err := st.pluginDetails(context.Background(), nil, pluginDetailsIn{PluginID: 7})
	if err != nil || out.Note == "" {
		t.Errorf("out %+v, err %v", out, err)
	}
}
