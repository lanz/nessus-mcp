// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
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

	// Every tool but the write tools, which the extension doesn't offer.
	var names []string
	for _, tl := range m["tools"].([]tool) {
		names = append(names, tl.Name)
		if tl.Description == "" {
			t.Errorf("%s has no description", tl.Name)
		}
	}
	for _, want := range []string{"server_status", "report_summary", "scan_list", "scan_export", "agent_list", "scanner_list"} {
		if !slices.Contains(names, want) {
			t.Errorf("lacks %s: %v", want, names)
		}
	}
	for _, n := range names {
		if slices.Contains([]string{"scan_create", "scan_launch", "scan_pause", "scan_resume", "scan_stop"}, n) {
			t.Errorf("offers the write tool %s", n)
		}
	}

	// Every setting the environment refers to exists, every setting is used, the keys
	// are sensitive, and none is required.
	cfg := m["user_config"].(map[string]any)
	env := m["server"].(map[string]any)["mcp_config"].(map[string]any)["env"].(map[string]string)
	ref := regexp.MustCompile(`^\$\{user_config\.([a-z_]+)\}$`)
	used := map[string]bool{}
	// The write tools come only from a profile, which the extension names.
	if env["NESSUS_PROFILE"] != "${user_config.profile}" {
		t.Errorf("NESSUS_PROFILE = %q, want the profile setting", env["NESSUS_PROFILE"])
	}
	for k, v := range env {
		if strings.Contains(k, "WRITES") || strings.Contains(k, "ALLOWED") || strings.Contains(k, "AUDIT") {
			t.Errorf("the extension sets %s", k)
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
