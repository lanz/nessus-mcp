// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestManifest(t *testing.T) {
	m, err := manifest("1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if m["version"] != "1.2.3" {
		t.Errorf("version %v", m["version"])
	}

	// Every tool, the write tools included, which say they're off unless a profile
	// turns them on.
	var names []string
	for _, tl := range m["tools"].([]tool) {
		names = append(names, tl.Name)
		if tl.Description == "" {
			t.Errorf("%s has no description", tl.Name)
		}
		if writeTools[tl.Name] != strings.HasPrefix(tl.Description, "Off unless a profile") {
			t.Errorf("%s: %q", tl.Name, tl.Description)
		}
	}
	for _, want := range []string{"server_status", "report_summary", "scan_list", "scan_export", "agent_list", "scanner_list",
		"scan_create", "scan_launch", "scan_pause", "scan_resume", "scan_stop"} {
		if !slices.Contains(names, want) {
			t.Errorf("lacks %s: %v", want, names)
		}
	}

	// The settings are listed in the order Claude Desktop shows them.
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	order := []string{"profile", "scanner_url", "access_key", "secret_key", "ca_bundle", "insecure", "report_dir", "export_dir"}
	section := string(data[strings.Index(string(data), `"user_config"`):])
	last := -1
	for _, name := range order {
		i := strings.Index(section, `"`+name+`":{`)
		if i < last {
			t.Errorf("%s is out of order in %s", name, section[:min(len(section), 400)])
		}
		last = i
	}

	// Every setting the environment refers to exists, every setting is used, the keys
	// are sensitive, and none is required.
	cfg := map[string]any{}
	for _, st := range m["user_config"].(settings) {
		cfg[st.name] = st.config
	}
	if len(cfg) != len(order) {
		t.Errorf("settings %v, want %v", cfg, order)
	}
	mcpConfig := m["server"].(map[string]any)["mcp_config"].(map[string]any)
	env := mcpConfig["env"].(map[string]string)
	ref := regexp.MustCompile(`^\$\{user_config\.([a-z_]+)\}$`)
	used := map[string]bool{}
	// The write tools come only from a profile, which the extension names: the write
	// settings are empty, so the environment Claude Desktop starts with can't set them.
	if env["NESSUS_PROFILE"] != "${user_config.profile}" {
		t.Errorf("NESSUS_PROFILE = %q, want the profile setting", env["NESSUS_PROFILE"])
	}
	for _, k := range []string{"NESSUS_MCP_ENABLE_WRITES", "NESSUS_MCP_ALLOWED_TARGETS", "NESSUS_MCP_AUDIT_LOG"} {
		if v, ok := env[k]; !ok || v != "" {
			t.Errorf("%s = %q (set %v), want empty", k, v, ok)
		}
	}
	// Each platform's launch is complete: the same arguments and environment.
	for platform, o := range mcpConfig["platform_overrides"].(map[string]any) {
		launch := o.(map[string]any)
		if args, _ := launch["args"].([]string); !slices.Equal(args, []string{"serve"}) || launch["env"] == nil ||
			!strings.HasSuffix(launch["command"].(string), Bin(platform)) {
			t.Errorf("%s launch: %+v", platform, launch)
		}
	}
	for k, v := range env {
		if strings.Contains(k, "WRITES") || strings.Contains(k, "ALLOWED") || strings.Contains(k, "AUDIT") {
			continue // empty, checked above
		}
		sub := ref.FindStringSubmatch(v)
		if sub == nil || cfg[sub[1]] == nil {
			t.Errorf("%s = %s refers to no setting", k, v)
			continue
		}
		used[sub[1]] = true
	}
	for name, v := range cfg {
		c := v.(map[string]any)
		if !used[name] {
			t.Errorf("setting %s isn't used", name)
		}
		if c["required"] != false {
			t.Errorf("setting %s is required", name)
		}
		if _, ok := c["default"]; !ok {
			t.Errorf("setting %s has no default", name)
		}
		if secret := strings.HasSuffix(name, "_key"); secret != (c["sensitive"] == true) {
			t.Errorf("setting %s: sensitive %v", name, c["sensitive"])
		}
	}
}
