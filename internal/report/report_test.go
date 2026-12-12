// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func parseFile(t *testing.T, name string) *Report {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rep, err := Parse(f)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return rep
}

func TestParse(t *testing.T) {
	rep := parseFile(t, "week1.nessus")
	if rep.Name != "Weekly internal" || rep.Policy != "Weekly internal" {
		t.Errorf("name %q, policy %q", rep.Name, rep.Policy)
	}
	if len(rep.Hosts) != 3 || len(rep.Findings) != 6 || len(rep.Plugins) != 5 {
		t.Fatalf("hosts %d, findings %d, plugins %d", len(rep.Hosts), len(rep.Findings), len(rep.Plugins))
	}
	web := rep.Hosts[0]
	if web.IP != "192.0.2.10" || web.FQDN != "web01.example.com" || !web.Credentialed {
		t.Errorf("host 0 = %+v", web)
	}
	if web.OS != "Linux Kernel 6.8 on Ubuntu 24.04" {
		t.Errorf("OS %q: want the first guess only", web.OS)
	}
	if want := time.Unix(1767229200, 0).UTC(); !web.Start.Equal(want) {
		t.Errorf("start %v, want %v", web.Start, want)
	}
	if web.Counts != [5]int{1, 0, 1, 0, 1} {
		t.Errorf("host 0 counts %v", web.Counts)
	}
	if rep.Hosts[1].NetBIOS != "FILESRV" || rep.Hosts[1].Credentialed {
		t.Errorf("host 1 = %+v", rep.Hosts[1])
	}

	p := rep.Plugins[200001]
	if p.Name != "Example HTTP Server < 2.4.60 Multiple Vulnerabilities" {
		t.Errorf("plugin name %q", p.Name)
	}
	if strings.Join(p.CVEs, ",") != "CVE-2026-0001,CVE-2026-0002" || len(p.SeeAlso) != 2 {
		t.Errorf("CVEs %v, see also %v", p.CVEs, p.SeeAlso)
	}
	if p.CVSS3 == nil || *p.CVSS3 != 9.8 || p.VPR == nil || *p.VPR != 8.4 || p.EPSS == nil || *p.EPSS != 0.9123 {
		t.Errorf("scores %v %v %v", p.CVSS3, p.VPR, p.EPSS)
	}
	if !p.ExploitAvailable || p.CISAKnownExploit != "2026/01/15" || p.RiskFactor != "Critical" {
		t.Errorf("plugin = %+v", p)
	}
	if rep.Plugins[200004].CVSS3 != nil {
		t.Error("missing score should be nil")
	}
	// The plugin is described by its first ReportItem, even when a later one is sparse.
	if rep.Plugins[200002].Synopsis == "" {
		t.Error("plugin 200002 lost its synopsis")
	}
}

func TestPolicyPreferencesAreNeverRead(t *testing.T) {
	rep := parseFile(t, "week1.nessus")
	for _, p := range rep.Plugins {
		for _, s := range []string{p.Name, p.Synopsis, p.Description, p.Solution} {
			if strings.Contains(s, "not-a-real-secret") {
				t.Fatalf("policy preference leaked into plugin %d", p.ID)
			}
		}
	}
	all, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(all), "not-a-real-secret") {
		t.Fatal("policy preference leaked into the report")
	}
}

func TestPluginOutput(t *testing.T) {
	read := func(host string, plugin, port int) []Output {
		f, err := os.Open("testdata/week1.nessus")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		out, err := PluginOutput(f, host, plugin, port)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := read("192.0.2.10", 200001, -1)
	if len(out) != 1 || out[0].Port != 443 || !strings.Contains(out[0].Text, "Fixed version     : 2.4.60") {
		t.Fatalf("output = %+v", out)
	}
	if got := read("192.0.2.10", 200001, 80); len(got) != 0 {
		t.Errorf("port filter: got %d outputs", len(got))
	}
	if got := read("192.0.2.20", 200003, -1); len(got) != 0 {
		t.Errorf("finding without output: got %d", len(got))
	}
	if got := read("192.0.2.99", 200001, -1); len(got) != 0 {
		t.Errorf("unknown host: got %d", len(got))
	}
}

func TestRejectsOtherFiles(t *testing.T) {
	for name, body := range map[string]string{
		"other XML":    `<?xml version="1.0"?><NessusClientData><Report/></NessusClientData>`,
		"not XML":      "accessKey=abc\nsecretKey=def\n",
		"empty":        "",
		"HTML":         "<html><body>hi</body></html>",
		"v2 truncated": `<NessusClientData_v2><Report name="x"><ReportHost name="a"><ReportItem pluginID="1"`,
	} {
		_, err := Parse(strings.NewReader(body))
		if err == nil {
			t.Errorf("%s: parsed without error", name)
			continue
		}
		if name != "v2 truncated" && !errors.Is(err, ErrNotNessus) {
			t.Errorf("%s: err = %v, want ErrNotNessus", name, err)
		}
		if strings.Contains(err.Error(), "secretKey") {
			t.Errorf("%s: error echoes file content: %v", name, err)
		}
	}
}

func TestEntitiesAreNotExpanded(t *testing.T) {
	body := `<?xml version="1.0"?>
<!DOCTYPE NessusClientData_v2 [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<NessusClientData_v2><Report name="&xxe;"></Report></NessusClientData_v2>`
	if _, err := Parse(strings.NewReader(body)); err == nil {
		t.Fatal("an undefined entity should be an error, not expanded")
	}
}

func TestLargeReport(t *testing.T) {
	if testing.Short() {
		t.Skip("large file")
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><NessusClientData_v2><Report name="big">`)
	output := strings.Repeat("x", 512)
	for h := 0; h < 500; h++ {
		fmt.Fprintf(&b, `<ReportHost name="10.0.%d.%d"><HostProperties><tag name="host-ip">10.0.%d.%d</tag></HostProperties>`, h/250, h%250, h/250, h%250)
		for i := 0; i < 100; i++ {
			fmt.Fprintf(&b, `<ReportItem port="%d" protocol="tcp" severity="%d" pluginID="%d" pluginName="p%d" pluginFamily="f"><synopsis>s</synopsis><plugin_output>%s</plugin_output></ReportItem>`,
				i, i%5, 100000+i, i, output)
		}
		b.WriteString(`</ReportHost>`)
	}
	b.WriteString(`</Report></NessusClientData_v2>`)
	rep, err := Parse(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 50000 || len(rep.Plugins) != 100 {
		t.Fatalf("findings %d, plugins %d", len(rep.Findings), len(rep.Plugins))
	}
}

// TestRealReports parses real exports when NESSUS_MCP_REAL_REPORTS names a directory of
// .nessus files. They're never committed.
func TestRealReports(t *testing.T) {
	dir := os.Getenv("NESSUS_MCP_REAL_REPORTS")
	if dir == "" {
		t.Skip("set NESSUS_MCP_REAL_REPORTS to a directory of .nessus files")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.nessus"))
	if len(files) == 0 {
		t.Fatalf("no .nessus files in %s", dir)
	}
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := Parse(f)
		f.Close()
		if err != nil {
			t.Errorf("%s: %v", filepath.Base(name), err)
			continue
		}
		s := rep.Summarize()
		t.Logf("%s: hosts=%d findings=%d plugins=%d severity=%v credentialed=%d", filepath.Base(name), s.Hosts, s.Findings, s.Plugins, s.BySeverity, s.CredentialedHost)
		if s.Hosts == 0 || s.Findings == 0 {
			t.Errorf("%s: empty parse", filepath.Base(name))
		}
	}
}

// One huge element is refused rather than read into memory whole.
func TestHugeTextIsRefused(t *testing.T) {
	head := `<?xml version="1.0"?><NessusClientData_v2><Report name="r"><ReportHost name="h"><HostProperties></HostProperties>` +
		`<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="1" pluginName="p" pluginFamily="f"><description>`
	tail := `</description></ReportItem></ReportHost></Report></NessusClientData_v2>`
	huge := io.MultiReader(strings.NewReader(head), io.LimitReader(repeatReader('a'), MaxTextRun+1), strings.NewReader(tail))
	if _, err := Parse(huge); !errors.Is(err, ErrTextTooLarge) {
		t.Errorf("Parse: %v", err)
	}
	// Just under the limit is fine.
	fine := io.MultiReader(strings.NewReader(head), io.LimitReader(repeatReader('a'), 1<<20), strings.NewReader(tail))
	if _, err := Parse(fine); err != nil {
		t.Errorf("Parse, 1 MiB: %v", err)
	}
}

// PluginOutput cuts each block, and stops keeping blocks once it holds enough.
func TestPluginOutputIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><NessusClientData_v2><Report name="r"><ReportHost name="h"><HostProperties></HostProperties>`)
	block := strings.Repeat("x", MaxOutputBlock+10)
	for port := range 12 {
		fmt.Fprintf(&b, `<ReportItem port="%d" svc_name="s" protocol="tcp" severity="0" pluginID="7" pluginName="p" pluginFamily="f">`+
			`<plugin_output>%s</plugin_output></ReportItem>`, port+1, block)
	}
	b.WriteString(`</ReportHost></Report></NessusClientData_v2>`)
	out, err := PluginOutput(strings.NewReader(b.String()), "h", 7, -1)
	if err != nil {
		t.Fatal(err)
	}
	kept := 0
	for _, o := range out {
		if len(o.Text) > MaxOutputBlock {
			t.Errorf("port %d kept %d bytes", o.Port, len(o.Text))
		}
		kept += len(o.Text)
	}
	if len(out) != MaxOutputKept/MaxOutputBlock || kept > MaxOutputKept {
		t.Errorf("kept %d blocks, %d bytes", len(out), kept)
	}
}

type repeatReader byte

func (r repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}
