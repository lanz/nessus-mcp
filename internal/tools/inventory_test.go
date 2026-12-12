// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The plugin and policy reads are on every connected scanner; the scanner and agent
// reads only on Nessus Manager.
func TestInventoryToolsFollowTheEdition(t *testing.T) {
	everywhere := []string{"plugin_families", "policy_list"}
	for _, c := range []struct {
		edition string
		scanAPI bool
		manager bool
	}{{"manager", true, true}, {"professional", false, false}, {"expert", true, false}} {
		tools := toolNames(t, scanSession(t, c.edition, c.scanAPI, ""))
		for _, name := range everywhere {
			if tools[name] == nil {
				t.Errorf("%s: %s missing", c.edition, name)
			}
		}
		for _, name := range managerToolNames {
			if (tools[name] != nil) != c.manager {
				t.Errorf("%s: %s offered = %v", c.edition, name, tools[name] != nil)
			}
		}
	}
	// server_status names the new groups and says why.
	var st statusOut
	call(t, scanSession(t, "professional", false, ""), "server_status", nil, &st)
	groups := map[string]toolGroup{}
	for _, g := range st.ToolGroups {
		groups[g.Name] = g
	}
	if !groups["policy"].Available || groups["manager"].Available || !strings.Contains(groups["manager"].Reason, "Nessus Manager") {
		t.Errorf("groups = %+v", st.ToolGroups)
	}
}

func TestPluginFamilies(t *testing.T) {
	cs := scanSession(t, "manager", true, "")
	var out familiesOut
	call(t, cs, "plugin_families", nil, &out)
	if len(out.Families) != 4 || out.Families[0].Name != "Default Unix Accounts" || out.Families[0].Plugins != 31 {
		t.Errorf("families = %+v", out.Families)
	}
	// A family by exact name, by ID, and by a part only one family's name contains.
	for _, f := range []string{"Windows", "1", "WINDOWS"} {
		out = familiesOut{}
		call(t, cs, "plugin_families", map[string]any{"family": f}, &out)
		if out.Family == nil || out.Family.ID != 1 || len(out.Plugins) != 3 || out.Plugins[0].ID != 300001 {
			t.Errorf("family %q: %+v", f, out)
		}
	}
	out = familiesOut{}
	call(t, cs, "plugin_families", map[string]any{"family": "Windows", "name": "smb"}, &out)
	if len(out.Plugins) != 1 || out.Matched != 1 {
		t.Errorf("name filter: %+v", out)
	}
	out = familiesOut{}
	call(t, cs, "plugin_families", map[string]any{"family": "Windows", "limit": 2}, &out)
	if len(out.Plugins) != 2 || out.Matched != 3 || !strings.Contains(out.Note, "Showing 2 of 3") {
		t.Errorf("limit: %+v", out)
	}
	for args, want := range map[string]string{
		`{"family":"Window"}`: "matches 2 families",
		`{"family":"Linux"}`:  "no plugin family matches",
		`{"family":"99"}`:     "no plugin family has ID 99",
		`{"name":"smb"}`:      "give family too",
	} {
		var a map[string]any
		_ = json.Unmarshal([]byte(args), &a)
		if msg := call(t, cs, "plugin_families", a, nil); !strings.Contains(msg, want) {
			t.Errorf("%s: %q", args, msg)
		}
	}
}

func TestPolicyList(t *testing.T) {
	cs := scanSession(t, "professional", false, "")
	var out policiesOut
	call(t, cs, "policy_list", nil, &out)
	if len(out.Policies) != 2 || out.Policies[0].Name != "Discovery only" || out.Policies[1].Shared != true ||
		out.Policies[1].Created != "2025-11-01T00:00:00Z" {
		t.Errorf("policies = %+v", out.Policies)
	}
	out = policiesOut{}
	call(t, cs, "policy_list", map[string]any{"name": "nothing"}, &out)
	if len(out.Policies) != 0 || !strings.Contains(out.Note, "No policy") {
		t.Errorf("filtered = %+v", out)
	}
}

// scanner_list shows only safe fields: never the scanner's key, token, challenge,
// registration code, or license.
func TestScannerListLeavesOutSecrets(t *testing.T) {
	cs := scanSession(t, "manager", true, "")
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "scanner_list", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("scanner_list: %v %+v", err, res)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), "FAKE") || strings.Contains(string(raw), "activation") {
		t.Errorf("scanner_list shows a secret: %s", raw)
	}
	var out scannersOut
	call(t, cs, "scanner_list", nil, &out)
	if len(out.Scanners) != 2 || out.Scanners[1].Status != "off" || !out.Scanners[1].NeedsRestart ||
		out.Scanners[1].LastConnect != "2025-11-05T00:00:00Z" || out.Scanners[0].LoadAverage != "" {
		t.Errorf("scanners = %+v", out.Scanners)
	}
}

func TestAgentList(t *testing.T) {
	cs := scanSession(t, "manager", true, "")
	var out agentsOut
	call(t, cs, "agent_list", nil, &out)
	if out.Total != 3 || out.Matched != 3 || len(out.Agents) != 3 ||
		out.ByStatus["online"] != 1 || out.ByStatus["offline"] != 1 || out.ByStatus["initializing"] != 1 {
		t.Fatalf("agents = %+v", out)
	}
	// Least recently seen first: never connected, then 2020, then recent.
	if out.Agents[0].Name != "laptop-07" || out.Agents[1].Name != "db-01" || out.Agents[2].Groups[0] != "Web servers" {
		t.Errorf("order = %+v", out.Agents)
	}
	for args, want := range map[string][]string{
		`{"status":"offline"}`:           {"db-01"},
		`{"status":"on"}`:                {"web-01"},
		`{"group":"web"}`:                {"web-01"},
		`{"name":"192.0.2.47"}`:          {"laptop-07"},
		`{"not_seen_days":30}`:           {"laptop-07", "db-01"},
		`{"not_seen_days":30,"limit":1}`: {"laptop-07"},
	} {
		var a map[string]any
		_ = json.Unmarshal([]byte(args), &a)
		out = agentsOut{}
		call(t, cs, "agent_list", a, &out)
		var names []string
		for _, ag := range out.Agents {
			names = append(names, ag.Name)
		}
		if strings.Join(names, ",") != strings.Join(want, ",") {
			t.Errorf("%s: %v", args, names)
		}
	}
	if msg := call(t, cs, "agent_list", map[string]any{"status": "sleeping"}, nil); !strings.Contains(msg, "online, offline, or initializing") {
		t.Errorf("bad status: %q", msg)
	}
	// A huge not_seen_days would overflow the cutoff into the future and match every
	// agent; it's refused.
	if msg := call(t, cs, "agent_list", map[string]any{"not_seen_days": 200000}, nil); !strings.Contains(msg, "36500") {
		t.Errorf("huge not_seen_days: %q", msg)
	}
	out = agentsOut{}
	call(t, cs, "agent_list", map[string]any{"not_seen_days": 36500}, &out)
	if len(out.Agents) != 1 || out.Agents[0].Name != "laptop-07" {
		t.Errorf("not_seen_days 36500: %+v", out.Agents)
	}
}

func TestAgentGroupList(t *testing.T) {
	cs := scanSession(t, "manager", true, "")
	var out agentGroupsOut
	call(t, cs, "agent_group_list", nil, &out)
	if len(out.Groups) != 2 || out.Groups[0].Name != "Databases" || out.Groups[1].Agents != 1 || !out.Groups[1].Shared {
		t.Errorf("groups = %+v", out.Groups)
	}
}
