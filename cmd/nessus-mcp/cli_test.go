// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lanz/nessus-mcp/internal/tools"
)

func runCmd(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, func(k string) string { return env[k] }, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCommands(t *testing.T) {
	for _, c := range []struct {
		args       []string
		code       int
		out, err   string
		notOut     string
		emptyOut   bool
		emptyError bool
	}{
		{args: []string{"help"}, out: "COMMANDS", emptyError: true},
		{args: []string{"-h"}, out: "ENVIRONMENT"},
		{args: []string{"--help"}, out: "EXIT STATUS"},
		{args: []string{"help", "doctor"}, err: "doctor [-profile NAME | -env-prefix PREFIX]"},
		{args: []string{"help", "setup"}, err: "-from-env PREFIX"},
		{args: []string{"help", "config"}, err: "-client NAME"},
		{args: []string{"help", "serve"}, err: "does the same as serve"},
		{args: []string{"help", "version"}, out: "Print the version"},
		{args: []string{"help", "nope"}, code: 2, err: "unknown command"},
		{args: []string{"version"}, out: "nessus-mcp "},
		{args: []string{"version", "x"}, code: 2, emptyOut: true},
		{args: []string{"doctr"}, code: 2, err: `Did you mean "doctor"?`, emptyOut: true},
		{args: []string{"serve", "extra"}, code: 2, err: "unexpected argument"},
		{args: []string{"serve", "-h"}, err: "USAGE"},
		{args: []string{"serve", "-version"}, out: "nessus-mcp "},
		{args: []string{"config", "-client", "emacs"}, code: 2, emptyOut: true},
		{args: []string{"config", "-env-prefix", "lower"}, code: 2},
		{args: []string{"doctor", "extra"}, code: 2},
		{args: []string{"doctor", "-env-prefix", "a b"}, code: 2},
	} {
		code, out, errOut := runCmd(t, nil, c.args...)
		if code != c.code {
			t.Errorf("%v: exit %d, want %d (stderr %q)", c.args, code, c.code, errOut)
		}
		if !strings.Contains(out, c.out) {
			t.Errorf("%v: stdout lacks %q:\n%s", c.args, c.out, out)
		}
		if !strings.Contains(errOut, c.err) {
			t.Errorf("%v: stderr lacks %q:\n%s", c.args, c.err, errOut)
		}
		if c.emptyOut && out != "" {
			t.Errorf("%v: wrote to stdout: %q", c.args, out)
		}
		if c.emptyError && errOut != "" {
			t.Errorf("%v: wrote to stderr: %q", c.args, errOut)
		}
	}
}

// The help fits a default terminal.
func TestHelpWidth(t *testing.T) {
	_, out, _ := runCmd(t, nil, "help")
	for _, l := range strings.Split(out, "\n") {
		if n := len([]rune(l)); n > width {
			t.Errorf("%d columns: %q", n, l)
		}
	}
}

func fakeExecutable(t *testing.T, path string) {
	t.Helper()
	old := executable
	executable = func() (string, error) { return path, nil }
	t.Cleanup(func() { executable = old })
}

// config fills in the program's path and the scanner's URL, never the keys, and its
// JSON parses.
func TestConfig(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "nessus-mcp.exe")
	fakeExecutable(t, bin)
	env := map[string]string{
		"LAB_URL": "https://lab.example:8834", "LAB_ACCESS_KEY": "real-access", "LAB_SECRET_KEY": "real-secret",
		"NESSUS_MCP_REPORT_DIRS": "/reports", "NESSUS_MCP_EXPORT_DIR": "/reports/exports",
	}
	code, out, errOut := runCmd(t, env, "config", "-env-prefix", "LAB")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, w := range []string{"https://lab.example:8834", accessKeyPlaceholder, secretKeyPlaceholder, "NESSUS_MCP_REPORT_DIRS",
		"NESSUS_MCP_EXPORT_DIR", "claude mcp add", "[mcp_servers.nessus]", "\"servers\""} {
		if !strings.Contains(out, w) {
			t.Errorf("lacks %q", w)
		}
	}
	if strings.Contains(out, "real-") || strings.Contains(errOut, "real-") {
		t.Error("config printed an API key")
	}
	for _, c := range []string{"claude-desktop", "vscode", "cursor", "devin-desktop", "gemini"} {
		_, out, _ := runCmd(t, env, "config", "-client", c)
		body := out[strings.Index(out, "\n")+1:]
		var v map[string]map[string]map[string]any
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Errorf("%s: %v\n%s", c, err, body)
			continue
		}
		for _, servers := range v {
			if servers[serverName]["command"] != bin {
				t.Errorf("%s: command %v, want %s", c, servers[serverName]["command"], bin)
			}
		}
	}
	// With nothing set, the URL is the default.
	_, out, _ = runCmd(t, nil, "config", "-client", "cursor")
	if !strings.Contains(out, defaultScannerURL) {
		t.Errorf("no default URL:\n%s", out)
	}
}

func TestTomlAndShellQuoting(t *testing.T) {
	if got := tomlString(`C:\Program Files\nessus-mcp.exe`); got != `'C:\Program Files\nessus-mcp.exe'` {
		t.Errorf("tomlString = %s", got)
	}
	if got := tomlString("it's"); got != `"it's"` {
		t.Errorf("tomlString = %s", got)
	}
	if got := shellQuote("C:/Program Files/x"); got != `"C:/Program Files/x"` {
		t.Errorf("shellQuote = %s", got)
	}
	if got := shellQuote("/reports/$(id)"); got != `'/reports/$(id)'` {
		t.Errorf("shellQuote = %s", got)
	}
	if got := shellQuote("plain"); got != "plain" {
		t.Errorf("shellQuote = %s", got)
	}
	// A single quote inside single quotes, for each shell.
	if got := quoteFor(`/it's/$HOME`, false); got != `'/it'\''s/$HOME'` {
		t.Errorf("POSIX: %s", got)
	}
	if got := quoteFor(`C:/it's/$HOME`, true); got != `'C:/it''s/$HOME'` {
		t.Errorf("PowerShell: %s", got)
	}
}

// fakeScanner answers what Detect asks, as Nessus Manager with the scan API.
func fakeScanner(t *testing.T, keysOK bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !keysOK {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/session":
			_, _ = w.Write([]byte(`{"username":"api","permissions":128}`))
		case "/server/properties":
			_, _ = w.Write([]byte(`{"nessus_type":"Nessus Manager","nessus_ui_version":"10.13.0","loaded_plugin_set":"202611100000",` +
				`"features":{"scan_api":true,"agents":true},"license":{"type":"manager"}}`))
		case "/server/status":
			_, _ = w.Write([]byte(`{"status":"ready"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDoctor(t *testing.T) {
	fakeExecutable(t, filepath.Join(t.TempDir(), "nessus-mcp"))
	reports := t.TempDir()
	good := fakeScanner(t, true)
	scanner := map[string]string{"NESSUS_URL": good.URL, "NESSUS_ACCESS_KEY": "a", "NESSUS_SECRET_KEY": "b", "NESSUS_INSECURE": "true"}
	with := func(base map[string]string, extra ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	for _, c := range []struct {
		name string
		env  map[string]string
		code int
		want []string
	}{
		{"no scanner", nil, 0, []string{"! no scanner", "✓ report", "No problems found"}},
		{"connected", with(scanner, "NESSUS_MCP_REPORT_DIRS", reports), 0, []string{
			"✓ connected: Nessus Manager 10.13.0, as api (system administrator)", "✓ plugins loaded", "mode manager",
			"! TLS certificate verification is off", "✓ report folder", "✓ export folder", "✓ scan", "✓ manager", "- write"}},
		{"keys rejected", with(scanner, "NESSUS_URL", fakeScanner(t, false).URL), 1, []string{"✗ the scanner rejected the API keys"}},
		{"bad insecure", with(scanner, "NESSUS_INSECURE", "maybe"), 1, []string{"✗ ", "NESSUS_INSECURE"}},
		{"untrusted certificate", with(scanner, "NESSUS_INSECURE", ""), 1, []string{"✗ ", "certificate"}},
		{"missing report folder", map[string]string{"NESSUS_MCP_REPORT_DIRS": filepath.Join(reports, "nope")}, 1, []string{"✗ report folder"}},
		{"export outside reports", map[string]string{"NESSUS_MCP_REPORT_DIRS": reports, "NESSUS_MCP_EXPORT_DIR": t.TempDir()}, 1,
			[]string{"✗ export folder"}},
		{"writes without allowlist", map[string]string{"NESSUS_MCP_ENABLE_WRITES": "true"}, 1, []string{"✗ write tools", "NESSUS_MCP_ALLOWED_TARGETS"}},
	} {
		code, out, errOut := runCmd(t, c.env, "doctor")
		if code != c.code {
			t.Errorf("%s: exit %d, want %d:\n%s%s", c.name, code, c.code, out, errOut)
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: lacks %q:\n%s", c.name, w, out)
			}
		}
		if strings.Contains(out, "\"b\"") || errOut != "" {
			t.Errorf("%s: stderr %q", c.name, errOut)
		}
	}
}

// One problem that keeps several groups off is said once.
func TestGroupRowsMerge(t *testing.T) {
	rows := groupRows([]tools.ToolGroup{
		{Name: "report", Available: true, Reason: "always"},
		{Name: "plugin", Reason: "keys rejected"},
		{Name: "scan", Reason: "keys rejected"},
		{Name: "write", Reason: "off"},
	})
	if len(rows) != 3 || rows[1].left != "- plugin, scan" {
		t.Errorf("rows = %+v", rows)
	}
}

// doctor's marks: green for a check that passed, bold red for one that failed.
func TestCheckMarks(t *testing.T) {
	s := style{color: true}
	if s.pass("✓") != "\x1b[32m✓\x1b[0m" || s.fail("✗") != "\x1b[1;31m✗\x1b[0m" {
		t.Errorf("pass %q, fail %q", s.pass("✓"), s.fail("✗"))
	}
	if (style{}).pass("✓") != "✓" || (style{}).fail("✗") != "✗" {
		t.Error("marks colored without color")
	}
}

func TestLaunchScreen(t *testing.T) {
	for _, c := range []struct {
		sc   *tools.Scanner
		want string
	}{
		{&tools.Scanner{}, "none configured (LAB_URL isn't set; "},
		{&tools.Scanner{ConfigErr: errors.New("bad settings")}, "not used: bad settings"},
	} {
		var b bytes.Buffer
		launchScreen(&b, c.sc, source{getenv: noEnv, prefix: "LAB"})
		out := b.String()
		for _, w := range []string{"█", c.want, "nessus-mcp setup", "nessus-mcp config", "nessus-mcp doctor", "Ctrl+C"} {
			if !strings.Contains(out, w) {
				t.Errorf("lacks %q:\n%s", w, out)
			}
		}
	}
}

// Started by hand, the server shows the launch screen on stderr, and stdout stays
// clean for the protocol.
func TestServeByHand(t *testing.T) {
	old := stdinIsTerminal
	stdinIsTerminal = func() bool { return true }
	t.Cleanup(func() { stdinIsTerminal = old })
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldIn := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = oldIn })
	_ = w.Close() // EOF: the server stops at once.
	code, out, errOut := runCmd(t, nil)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if out != "" {
		t.Errorf("stdout %q", out)
	}
	if !strings.Contains(errOut, "none configured") || strings.Contains(errOut, "only the report tools are available") {
		t.Errorf("stderr:\n%s", errOut)
	}
}
