// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lanz/nessus-mcp/internal/tools"
)

// TestMain keeps the tests away from the real config file.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "nessus-mcp-test-")
	if err != nil {
		panic(err)
	}
	defaultSettingsPath = func() (string, error) { return filepath.Join(dir, "absent", "config.json"), nil }
	defaultAuditLog = func() (string, error) { return filepath.Join(dir, "audit", "audit.log"), nil }
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func writeSettings(t *testing.T, s Settings) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nessus-mcp", "config.json")
	if err := saveSettings(path, s); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSettingsRoundTrip(t *testing.T) {
	want := Settings{Default: "lab", Profiles: map[string]Profile{
		"lab":  {URL: "https://lab:8834", AccessKey: "a", SecretKey: "b", Insecure: true},
		"prod": {URL: "https://prod:8834", AccessKey: "c", SecretKey: "d", CABundle: "/ca.pem"},
	}}
	path := writeSettings(t, want)
	got, err := loadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Default != want.Default || len(got.Profiles) != 2 || got.Profiles["lab"] != want.Profiles["lab"] ||
		got.Profiles["prod"] != want.Profiles["prod"] {
		t.Errorf("got %+v", got)
	}
	if runtime.GOOS != "windows" {
		for p, perm := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
			if info, err := os.Stat(p); err != nil || info.Mode().Perm() != perm {
				t.Errorf("%s: mode %v, want %v (%v)", p, info.Mode().Perm(), perm, err)
			}
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("left temporary files: %v", entries)
	}
	if s, err := loadSettings(filepath.Join(t.TempDir(), "none.json")); err != nil || len(s.Profiles) != 0 {
		t.Errorf("missing file: %+v, %v", s, err)
	}
}

func TestLoadSettingsRejects(t *testing.T) {
	for name, body := range map[string]string{
		"unknown field":   `{"profiles": {"lab": {"url": "u", "password": "x"}}}`,
		"bad name":        `{"profiles": {"Lab Scanner": {"url": "u"}}}`,
		"missing default": `{"default": "prod", "profiles": {"lab": {"url": "u"}}}`,
		"not JSON":        `url = "u"`,
		"too large":       `{"profiles": {}, "x": "` + strings.Repeat("a", maxSettingsBytes) + `"}`,
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadSettings(path); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestResolveSource(t *testing.T) {
	path := writeSettings(t, Settings{Default: "lab", Profiles: map[string]Profile{
		"lab":  {URL: "https://lab:8834", AccessKey: "a", SecretKey: "b", Insecure: true},
		"prod": {URL: "https://prod:8834", AccessKey: "c", SecretKey: "d"},
	}})
	for _, c := range []struct {
		name, prefix, profile string
		env                   map[string]string
		wantProfile, wantURL  string
		wantErr               string
	}{
		{"default profile", "NESSUS", "", nil, "lab", "https://lab:8834", ""},
		{"environment wins over the default", "NESSUS", "", map[string]string{"NESSUS_URL": "https://env:8834"}, "", "https://env:8834", ""},
		{"named profile wins over the environment", "NESSUS", "prod", map[string]string{"NESSUS_URL": "https://env:8834"}, "prod", "https://prod:8834", ""},
		{"NESSUS_PROFILE", "NESSUS", "", map[string]string{"NESSUS_PROFILE": "prod"}, "prod", "https://prod:8834", ""},
		{"another prefix is the environment", "LAB", "", map[string]string{"LAB_URL": "https://other:8834"}, "", "https://other:8834", ""},
		{"another prefix with a profile", "LAB", "prod", nil, "prod", "https://prod:8834", ""},
		{"unknown profile", "NESSUS", "test", nil, "", "", "lab, prod"},
		{"bad name", "NESSUS", "Bad Name", nil, "", "", "lower case"},
	} {
		env := map[string]string{"NESSUS_MCP_CONFIG": path}
		for k, v := range c.env {
			env[k] = v
		}
		src, err := resolveSource(c.prefix, c.profile, func(k string) string { return env[k] })
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: error %v, want %q", c.name, err, c.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if src.profile != c.wantProfile || src.getenv(c.prefix+"_URL") != c.wantURL {
			t.Errorf("%s: profile %q, URL %q", c.name, src.profile, src.getenv(c.prefix+"_URL"))
		}
		// A profile's settings are never mixed with the environment's.
		if src.profile != "" && src.getenv(c.prefix+"_ACCESS_KEY") == "" {
			t.Errorf("%s: the profile's keys are missing", c.name)
		}
	}

	// With no config file, it's the environment, which has no scanner.
	empty := func(k string) string { return "" }
	if src, err := resolveSource("NESSUS", "", empty); err != nil || src.profile != "" {
		t.Errorf("no file: %+v, %v", src, err)
	}
	if _, err := resolveSource("NESSUS", "lab", empty); err == nil || !strings.Contains(err.Error(), "setup -profile lab") {
		t.Errorf("no file, named profile: %v", err)
	}
}

// setup -from-env checks and saves the settings, and config and doctor then use them,
// printing no keys.
func TestSetupFromEnv(t *testing.T) {
	fakeExecutable(t, filepath.Join(t.TempDir(), "nessus-mcp"))
	good := fakeScanner(t, true)
	path := filepath.Join(t.TempDir(), "nessus-mcp", "config.json")
	env := map[string]string{
		"NESSUS_MCP_CONFIG": path,
		"LAB_URL":           good.URL, "LAB_ACCESS_KEY": "real-access", "LAB_SECRET_KEY": "real-secret", "LAB_INSECURE": "true",
	}
	code, out, errOut := runCmd(t, env, "setup", "-profile", "lab", "-from-env", "LAB")
	if code != 0 {
		t.Fatalf("exit %d:\n%s%s", code, out, errOut)
	}
	for _, w := range []string{"✓ connected: Nessus Manager", "TLS certificate verification is off", "Saved the lab profile", "default profile"} {
		if !strings.Contains(out, w) {
			t.Errorf("setup lacks %q:\n%s", w, out)
		}
	}
	s, err := loadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Default != "lab" || s.Profiles["lab"] != (Profile{URL: good.URL, AccessKey: "real-access", SecretKey: "real-secret", Insecure: true}) {
		t.Errorf("saved %+v", s)
	}

	// A second profile isn't the default unless asked.
	if code, out, errOut := runCmd(t, env, "setup", "-profile", "lab2", "-from-env", "LAB"); code != 0 || !strings.Contains(out, "serve -profile lab2") {
		t.Errorf("second profile: exit %d:\n%s%s", code, out, errOut)
	}
	if s, _ := loadSettings(path); s.Default != "lab" || len(s.Profiles) != 2 {
		t.Errorf("after the second profile: %+v", s)
	}

	clean := map[string]string{"NESSUS_MCP_CONFIG": path}
	// config: the default profile needs no settings at all; a named one is named.
	code, out, errOut = runCmd(t, clean, "config", "-client", "cursor")
	if code != 0 || strings.Contains(out, "NESSUS_URL") || strings.Contains(out, "args") || !strings.Contains(errOut, "the lab profile") {
		t.Errorf("config, default profile: exit %d:\n%s%s", code, out, errOut)
	}
	code, out, _ = runCmd(t, clean, "config", "-client", "cursor", "-profile", "lab2")
	var v map[string]map[string]map[string]any
	if err := json.Unmarshal([]byte(out[strings.Index(out, "\n")+1:]), &v); err != nil {
		t.Fatalf("config JSON: %v\n%s", err, out)
	}
	if args, _ := json.Marshal(v["mcpServers"][serverName]["args"]); code != 0 || string(args) != `["serve","-profile","lab2"]` {
		t.Errorf("config, named profile: args %s", args)
	}
	for _, c := range configClients {
		_, out, errOut := runCmd(t, clean, "config", "-client", c, "-profile", "lab2")
		if strings.Contains(out+errOut, "real-") || !strings.Contains(out, "lab2") {
			t.Errorf("%s:\n%s%s", c, out, errOut)
		}
	}
	if code, _, errOut := runCmd(t, clean, "config", "-profile", "nope"); code != 1 || !strings.Contains(errOut, "no nope profile") {
		t.Errorf("config, unknown profile: exit %d: %s", code, errOut)
	}

	// doctor, from a terminal with no NESSUS_ variables.
	code, out, _ = runCmd(t, clean, "doctor")
	if code != 0 || !strings.Contains(out, "✓ settings: the lab profile in "+path) ||
		!strings.Contains(out, "the lab profile's insecure") || strings.Contains(out, "real-") {
		t.Errorf("doctor: exit %d:\n%s", code, out)
	}
}

func TestSetupChecksFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	bad := fakeScanner(t, false)
	env := map[string]string{
		"NESSUS_MCP_CONFIG": path,
		"NESSUS_URL":        bad.URL, "NESSUS_ACCESS_KEY": "a", "NESSUS_SECRET_KEY": "b", "NESSUS_INSECURE": "true",
	}
	code, out, _ := runCmd(t, env, "setup", "-from-env", "NESSUS")
	if code != 1 || !strings.Contains(out, "rejected the API keys") || !strings.Contains(out, "Not saved") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("saved settings that don't connect")
	}
	if code, out, _ := runCmd(t, env, "setup", "-from-env", "NESSUS", "-force"); code != 0 || !strings.Contains(out, "Saved") {
		t.Errorf("-force: exit %d:\n%s", code, out)
	}

	// Missing variables, and the mistakes in the command line.
	for _, c := range []struct {
		env  map[string]string
		args []string
		code int
		want string
	}{
		{map[string]string{"NESSUS_MCP_CONFIG": path}, []string{"-from-env", "LAB"}, 1, "LAB_ACCESS_KEY, LAB_SECRET_KEY, LAB_URL aren't set"},
		{env, []string{"-profile", "Bad"}, 2, "-profile must be"},
		{env, []string{"-from-env", "lab"}, 2, "-from-env must be"},
		{env, nil, 2, "run it in a terminal"},
	} {
		code, _, errOut := runCmd(t, c.env, append([]string{"setup"}, c.args...)...)
		if code != c.code || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: exit %d: %s", c.args, code, errOut)
		}
	}
}

// A profile can turn the write tools on, for the targets it lists; the server and doctor
// use them, setup keeps them unless told otherwise, and a profile that leaves them off
// leaves them to the environment.
func TestProfileWrites(t *testing.T) {
	fakeExecutable(t, filepath.Join(t.TempDir(), "nessus-mcp"))
	good := fakeScanner(t, true)
	path := filepath.Join(t.TempDir(), "config.json")
	env := map[string]string{
		"NESSUS_MCP_CONFIG": path,
		"LAB_URL":           good.URL, "LAB_ACCESS_KEY": "a", "LAB_SECRET_KEY": "b", "LAB_INSECURE": "true",
	}
	profileOf := func() Profile {
		t.Helper()
		s, err := loadSettings(path)
		if err != nil {
			t.Fatal(err)
		}
		return s.Profiles["lab"]
	}
	setup := func(args ...string) (int, string, string) {
		return runCmd(t, env, append([]string{"setup", "-profile", "lab", "-from-env", "LAB"}, args...)...)
	}

	// Off unless asked for.
	if code, out, errOut := setup(); code != 0 || profileOf().EnableWrites || !strings.Contains(out, "write tools: off") {
		t.Fatalf("default: exit %d:\n%s%s", code, out, errOut)
	}
	audit := filepath.Join(t.TempDir(), "writes.log")
	if code, out, errOut := setup("-allow-writes", "192.0.2.0/28", "-audit-log", audit); code != 0 ||
		!strings.Contains(out, "write tools: on, limited to 192.0.2.0/28; audit log "+audit) {
		t.Fatalf("-allow-writes: exit %d:\n%s%s", code, out, errOut)
	}
	if p := profileOf(); !p.EnableWrites || p.AllowedTargets != "192.0.2.0/28" || p.AuditLog != audit {
		t.Errorf("saved %+v", p)
	}

	// The server and doctor use the profile's write settings, with no variables set.
	clean := map[string]string{"NESSUS_MCP_CONFIG": path}
	src, err := resolveSource("NESSUS", "", func(k string) string { return clean[k] })
	if err != nil {
		t.Fatal(err)
	}
	if w := writes(src); w.Err != nil || !w.Enabled || w.Audit.Path() != audit {
		t.Errorf("writes from the profile: %+v", w)
	}
	_, out, _ := runCmd(t, clean, "doctor")
	if !strings.Contains(out, "write tools: on (the lab profile), limited to 192.0.2.0/28") {
		t.Errorf("doctor:\n%s", out)
	}
	// The profile's settings win over the environment's.
	both := map[string]string{"NESSUS_MCP_CONFIG": path, "NESSUS_MCP_ENABLE_WRITES": "true", "NESSUS_MCP_ALLOWED_TARGETS": "0.0.0.0/0"}
	src, _ = resolveSource("NESSUS", "", func(k string) string { return both[k] })
	if v := src.getenv("NESSUS_MCP_ALLOWED_TARGETS"); v != "192.0.2.0/28" {
		t.Errorf("the environment overrode the profile's targets: %q", v)
	}

	// Running setup again keeps them; -no-writes turns them off.
	if code, _, errOut := setup(); code != 0 || !profileOf().EnableWrites {
		t.Errorf("kept: exit %d: %s", code, errOut)
	}
	if code, out, errOut := setup("-no-writes"); code != 0 || profileOf() != (Profile{URL: good.URL, AccessKey: "a", SecretKey: "b", Insecure: true}) ||
		!strings.Contains(out, "write tools: off") {
		t.Errorf("-no-writes: exit %d: %s %+v", code, errOut, profileOf())
	}
	if _, out, _ := runCmd(t, clean, "doctor"); !strings.Contains(out, "write tools: off, so the scanner is read-only; `nessus-mcp setup -profile lab -allow-writes TARGETS`") {
		t.Errorf("doctor, writes off:\n%s", out)
	}
	// A profile without writes leaves them to the environment, as before.
	src, _ = resolveSource("NESSUS", "", func(k string) string { return both[k] })
	if w := writes(src); !w.Enabled || w.Err != nil || src.writesName("ALLOWED_TARGETS") != "NESSUS_MCP_ALLOWED_TARGETS" {
		t.Errorf("writes from the environment: %+v", w)
	}

	// Mistakes in the command line.
	for _, args := range [][]string{
		{"-allow-writes", "192.0.2.0/28", "-no-writes"},
		{"-audit-log", audit},
		{"-allow-writes", "192.0.2.0/33"},
	} {
		if code, _, _ := setup(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

// The Claude Desktop extension passes every one of its settings, empty when they aren't
// filled in. A profile it names is used, write tools and all; with nothing filled in,
// the default profile is.
func TestExtensionEnvironment(t *testing.T) {
	path := writeSettings(t, Settings{Default: "prod", Profiles: map[string]Profile{
		"prod": {URL: "https://prod:8834", AccessKey: "a", SecretKey: "b"},
		"lab":  {URL: "https://lab:8834", AccessKey: "c", SecretKey: "d", EnableWrites: true, AllowedTargets: "192.0.2.0/28"},
	}})
	extension := func(profile, url string) func(string) string {
		env := map[string]string{
			"NESSUS_MCP_CONFIG": path, "NESSUS_PROFILE": profile, "NESSUS_URL": url, "NESSUS_ACCESS_KEY": "",
			"NESSUS_SECRET_KEY": "", "NESSUS_CA_BUNDLE": "", "NESSUS_INSECURE": "", "NESSUS_MCP_REPORT_DIRS": "",
			"NESSUS_MCP_EXPORT_DIR": "",
			// The extension empties the write settings, so only a profile turns them on.
			"NESSUS_MCP_ENABLE_WRITES": "", "NESSUS_MCP_ALLOWED_TARGETS": "", "NESSUS_MCP_AUDIT_LOG": "",
		}
		return func(k string) string { return env[k] }
	}

	src, err := resolveSource("NESSUS", "", extension("lab", ""))
	if err != nil || src.profile != "lab" || !writes(src).Enabled || src.getenv("NESSUS_URL") != "https://lab:8834" {
		t.Errorf("a named profile: %+v (%v)", src, err)
	}
	// A named profile wins over the URL fields too.
	if src, _ := resolveSource("NESSUS", "", extension("lab", "https://other:8834")); src.profile != "lab" {
		t.Errorf("a named profile and a URL: profile %q", src.profile)
	}
	src, err = resolveSource("NESSUS", "", extension("", ""))
	if err != nil || src.profile != "prod" || writes(src).Enabled {
		t.Errorf("nothing filled in: %+v (%v)", src, err)
	}
	src, err = resolveSource("NESSUS", "", extension("", "https://other:8834"))
	if err != nil || src.profile != "" || src.getenv("NESSUS_URL") != "https://other:8834" || writes(src).Enabled {
		t.Errorf("a URL filled in: %+v (%v)", src, err)
	}
}

// Asked in a terminal, setup offers the saved settings as the answers' defaults.
func TestSetupAsks(t *testing.T) {
	old, oldIn := stdinIsTerminal, stdin
	stdinIsTerminal = func() bool { return true }
	t.Cleanup(func() { stdinIsTerminal, stdin = old, oldIn })
	good := fakeScanner(t, true)
	path := filepath.Join(t.TempDir(), "config.json")
	env := map[string]string{"NESSUS_MCP_CONFIG": path}

	// The answers: URL, keys, no CA file, don't verify, no report or export folders, and
	// Enter, which leaves the write tools off.
	stdin = strings.NewReader(good.URL + "\nreal-access\nreal-secret\n\nn\n\n\n\n")
	code, out, errOut := runCmd(t, env, "setup")
	if code != 0 {
		t.Fatalf("exit %d:\n%s%s", code, out, errOut)
	}
	if strings.Contains(out, "real-") {
		t.Errorf("printed a key:\n%s", out)
	}
	want := Profile{URL: good.URL, AccessKey: "real-access", SecretKey: "real-secret", Insecure: true}
	if s, _ := loadSettings(path); s.Default != "default" || s.Profiles["default"] != want {
		t.Errorf("saved %+v", s)
	}

	if !strings.Contains(out, "write tools: off") {
		t.Errorf("no word on the write tools:\n%s", out)
	}

	// Enter keeps every saved answer.
	stdin = strings.NewReader("\n\n\n\n\n\n\n\n")
	if code, out, errOut := runCmd(t, env, "setup"); code != 0 || !strings.Contains(out, "["+good.URL+"]") ||
		!strings.Contains(out, "Enter keeps the saved one") {
		t.Errorf("exit %d:\n%s%s", code, out, errOut)
	}
	if s, _ := loadSettings(path); s.Profiles["default"] != want {
		t.Errorf("after Enter: %+v", s)
	}

	// Turning the write tools on asks for their targets; Enter then keeps both.
	stdin = strings.NewReader("\n\n\n\n\n\n\ny\n10.0.0.0/24, lab.example.com\n")
	if code, out, errOut := runCmd(t, env, "setup"); code != 0 || !strings.Contains(out, "write tools: on, limited to 10.0.0.0/24, lab.example.com") {
		t.Errorf("writes on: exit %d:\n%s%s", code, out, errOut)
	}
	withWrites := want
	withWrites.EnableWrites, withWrites.AllowedTargets = true, "10.0.0.0/24, lab.example.com"
	if s, _ := loadSettings(path); s.Profiles["default"] != withWrites {
		t.Errorf("writes on: %+v", s.Profiles["default"])
	}
	stdin = strings.NewReader("\n\n\n\n\n\n\n\n\n")
	if code, out, errOut := runCmd(t, env, "setup"); code != 0 || !strings.Contains(out, "Turn on the write tools (Y/n)") ||
		!strings.Contains(out, "[10.0.0.0/24, lab.example.com]") {
		t.Errorf("writes kept: exit %d:\n%s%s", code, out, errOut)
	}
	if s, _ := loadSettings(path); s.Profiles["default"] != withWrites {
		t.Errorf("writes kept: %+v", s.Profiles["default"])
	}
	// Targets that don't parse are asked for again; ones in another form are saved as
	// they were read, which setup shows.
	stdin = strings.NewReader("\n\n\n\n\n\n\ny\n10.0.0.0/33\n10.1.2/3.200\u2013254\n")
	code, out, errOut = runCmd(t, env, "setup")
	if code != 0 || !strings.Contains(out, `✗ allowlist entry "10.0.0.0/33"`) ||
		!strings.Contains(out, "Read as: 10.1.2.200-254, 10.1.3.200-254") ||
		!strings.Contains(out, "write tools: on, limited to 10.1.2.200-254, 10.1.3.200-254") {
		t.Errorf("bad, then octet targets: exit %d:\n%s%s", code, out, errOut)
	}
	if s, _ := loadSettings(path); s.Profiles["default"].AllowedTargets != "10.1.2.200-254, 10.1.3.200-254" {
		t.Errorf("octet targets: %+v", s.Profiles["default"])
	}
	// The answers run out while asking again.
	stdin = strings.NewReader("\n\n\n\n\n\n\ny\n10.0.0.0/33\n")
	if code, _, errOut := runCmd(t, env, "setup"); code != 1 || !strings.Contains(errOut, "no answer") {
		t.Errorf("bad targets, then nothing: exit %d: %s", code, errOut)
	}

	// The answers run out.
	stdin = strings.NewReader(good.URL + "\n")
	if code, _, errOut := runCmd(t, map[string]string{"NESSUS_MCP_CONFIG": filepath.Join(t.TempDir(), "c.json")}, "setup"); code != 1 ||
		!strings.Contains(errOut, "no answer") {
		t.Errorf("no answers: exit %d: %s", code, errOut)
	}
}

// Setup asks for the report and export folders, asks again for one that isn't a
// folder or isn't inside a report folder, creates a missing one when told to, and saves
// them in the profile, which the server and doctor then use.
func TestSetupFolders(t *testing.T) {
	old, oldIn := stdinIsTerminal, stdin
	stdinIsTerminal = func() bool { return true }
	t.Cleanup(func() { stdinIsTerminal, stdin = old, oldIn })
	fakeExecutable(t, filepath.Join(t.TempDir(), "nessus-mcp"))
	good := fakeScanner(t, true)
	path := filepath.Join(t.TempDir(), "config.json")
	env := map[string]string{"NESSUS_MCP_CONFIG": path}
	reports := filepath.Join(t.TempDir(), "reports")
	file := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	exports := filepath.Join(reports, "exports")

	// A file, then a missing folder that setup creates; then an export folder outside
	// the reports, then a missing one inside them; then no write tools.
	stdin = strings.NewReader(good.URL + "\na\nb\n\nn\n" + file + "\n" + reports + "\ny\n" +
		outside + "\n" + exports + "\n\n\n")
	code, out, errOut := runCmd(t, env, "setup")
	if code != 0 {
		t.Fatalf("exit %d:\n%s%s", code, out, errOut)
	}
	// The export folder is shown as its real path, with symbolic links (macOS's /var is
	// /private/var) and Windows short names (RUNNER~1) resolved.
	realExports, err := filepath.EvalSymlinks(exports)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"isn't a folder", "Created " + reports, "inside", "Created " + exports,
		"✓ report folders: " + reports, "✓ export folder: " + realExports} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	s, _ := loadSettings(path)
	if p := s.Profiles["default"]; p.ReportDirs != reports || p.ExportDir != exports {
		t.Errorf("saved %+v", p)
	}
	_, out, _ = runCmd(t, env, "doctor")
	if !strings.Contains(out, "✓ report folder: "+reports) || !strings.Contains(out, "✓ export folder: "+realExports) {
		t.Errorf("doctor:\n%s", out)
	}
	// The profile's folders win over the environment's, as its other settings do.
	both := map[string]string{"NESSUS_MCP_CONFIG": path, "NESSUS_MCP_REPORT_DIRS": outside}
	if src, _ := resolveSource("NESSUS", "", func(k string) string { return both[k] }); src.getenv("NESSUS_MCP_REPORT_DIRS") != reports {
		t.Errorf("report folders: %q", src.getenv("NESSUS_MCP_REPORT_DIRS"))
	}

	// - clears a saved folder.
	stdin = strings.NewReader("\n\n\n\n\n-\n-\n\n")
	if code, out, errOut := runCmd(t, env, "setup"); code != 0 || !strings.Contains(out, "no report folders") {
		t.Errorf("clearing: exit %d:\n%s%s", code, out, errOut)
	}
	if s, _ := loadSettings(path); s.Profiles["default"].ReportDirs != "" || s.Profiles["default"].ExportDir != "" {
		t.Errorf("after clearing: %+v", s.Profiles["default"])
	}
}

// When the environment's settings are used instead of a saved default profile, a
// connection problem says so, and so does doctor.
func TestShadowedProfile(t *testing.T) {
	path := writeSettings(t, Settings{Default: "lab", Profiles: map[string]Profile{"lab": {URL: "https://lab:8834", AccessKey: "a", SecretKey: "b"}}})
	bad := fakeScanner(t, false)
	env := map[string]string{"NESSUS_MCP_CONFIG": path, "NESSUS_URL": bad.URL, "NESSUS_ACCESS_KEY": "x", "NESSUS_SECRET_KEY": "y", "NESSUS_INSECURE": "true"}
	src, err := resolveSource("NESSUS", "", func(k string) string { return env[k] })
	if err != nil || src.profile != "" || src.shadowed != "lab" {
		t.Fatalf("%+v, %v", src, err)
	}
	sc := connect(context.Background(), src, io.Discard)
	if sc.DetectErr == nil || !strings.Contains(sc.DetectErr.Error(), "take precedence over the lab profile in "+path) {
		t.Errorf("detect error: %v", sc.DetectErr)
	}
	if _, out, _ := runCmd(t, env, "doctor"); !strings.Contains(out, "NESSUS_URL is set, so the lab profile in "+path+" isn't used") {
		t.Errorf("doctor:\n%s", out)
	}
	// Another prefix, or no config file, isn't overriding anything.
	if src, _ := resolveSource("LAB", "", func(k string) string { return env[k] }); src.shadowed != "" {
		t.Errorf("another prefix: %+v", src)
	}
	delete(env, "NESSUS_MCP_CONFIG")
	if src, _ := resolveSource("NESSUS", "", func(k string) string { return env[k] }); src.shadowed != "" {
		t.Errorf("no file: %+v", src)
	}
}

// A named profile that can't be used means no scanner, and no write tools: never the
// environment's scanner and write settings, which weren't asked for.
func TestServeProfileError(t *testing.T) {
	good := fakeScanner(t, true)
	path := writeSettings(t, Settings{Profiles: map[string]Profile{"lab": {URL: "https://lab:8834", AccessKey: "a", SecretKey: "b"}}})
	env := map[string]string{
		"NESSUS_MCP_CONFIG": path, "NESSUS_URL": good.URL, "NESSUS_ACCESS_KEY": "x", "NESSUS_SECRET_KEY": "y",
		"NESSUS_INSECURE": "true", "NESSUS_MCP_ENABLE_WRITES": "true", "NESSUS_MCP_ALLOWED_TARGETS": "0.0.0.0/0",
	}
	getenv := func(k string) string { return env[k] }
	for name, profile := range map[string]string{"-profile": "labb", "NESSUS_PROFILE": ""} {
		if profile == "" {
			env["NESSUS_PROFILE"] = "labb"
		}
		var errOut strings.Builder
		sc, _, _ := startScanner(context.Background(), "NESSUS", profile, getenv, io.Discard, &errOut)
		if sc.Client != nil || sc.Caps != nil || sc.ConfigErr == nil || !strings.Contains(sc.ConfigErr.Error(), "no labb profile") {
			// Never print the client: it holds the API keys.
			t.Errorf("%s: client set %v, caps %+v, error %v", name, sc.Client != nil, sc.Caps, sc.ConfigErr)
		}
		if sc.Writes == nil || sc.Writes.Enabled {
			t.Errorf("%s: writes %+v", name, sc.Writes)
		}
		if sc.Mode() != tools.ModeUnavailable || !strings.Contains(errOut.String(), "no labb profile") {
			t.Errorf("%s: mode %s, stderr %q", name, sc.Mode(), errOut.String())
		}
		for _, g := range sc.ToolGroups() {
			if g.Available && g.Name != "report" {
				t.Errorf("%s: %s offered", name, g.Name)
			}
		}
	}
}

// config keeps NESSUS_INSECURE, with a warning, when the settings come from the
// environment.
func TestConfigKeepsInsecure(t *testing.T) {
	fakeExecutable(t, filepath.Join(t.TempDir(), "nessus-mcp"))
	env := map[string]string{"NESSUS_URL": "https://lab:8834", "NESSUS_INSECURE": "true"}
	_, out, errOut := runCmd(t, env, "config", "-client", "claude-code")
	if !strings.Contains(out, "NESSUS_INSECURE=true") || !strings.Contains(errOut, "Warning: NESSUS_INSECURE") {
		t.Errorf("%s%s", out, errOut)
	}
	env["NESSUS_INSECURE"] = "false"
	if _, out, _ := runCmd(t, env, "config", "-client", "claude-code"); strings.Contains(out, "INSECURE") {
		t.Errorf("false kept:\n%s", out)
	}
}
