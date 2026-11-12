// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestMain keeps the tests away from the real config file.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "nessus-mcp-test-")
	if err != nil {
		panic(err)
	}
	defaultSettingsPath = func() (string, error) { return filepath.Join(dir, "absent", "config.json"), nil }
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

// Asked in a terminal, setup offers the saved settings as the answers' defaults.
func TestSetupAsks(t *testing.T) {
	old, oldIn := stdinIsTerminal, stdin
	stdinIsTerminal = func() bool { return true }
	t.Cleanup(func() { stdinIsTerminal, stdin = old, oldIn })
	good := fakeScanner(t, true)
	path := filepath.Join(t.TempDir(), "config.json")
	env := map[string]string{"NESSUS_MCP_CONFIG": path}

	stdin = strings.NewReader(good.URL + "\nreal-access\nreal-secret\n\nn\n")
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

	// Enter keeps every saved answer.
	stdin = strings.NewReader("\n\n\n\n\n")
	if code, out, errOut := runCmd(t, env, "setup"); code != 0 || !strings.Contains(out, "["+good.URL+"]") ||
		!strings.Contains(out, "Enter keeps the saved one") {
		t.Errorf("exit %d:\n%s%s", code, out, errOut)
	}
	if s, _ := loadSettings(path); s.Profiles["default"] != want {
		t.Errorf("after Enter: %+v", s)
	}

	// The answers run out.
	stdin = strings.NewReader(good.URL + "\n")
	if code, _, errOut := runCmd(t, map[string]string{"NESSUS_MCP_CONFIG": filepath.Join(t.TempDir(), "c.json")}, "setup"); code != 1 ||
		!strings.Contains(errOut, "no answer") {
		t.Errorf("no answers: exit %d: %s", code, errOut)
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
