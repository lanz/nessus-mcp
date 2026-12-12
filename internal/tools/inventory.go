// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
)

var (
	policyToolNames  = []string{"policy_list"}
	managerToolNames = []string{"scanner_list", "agent_list", "agent_group_list"}
)

// Limits on what the inventory tools return.
const (
	defaultFamilyPlugins = 200
	maxFamilyPlugins     = 2000
	defaultAgents        = 100
	maxNotSeenDays       = 36500 // 100 years
	maxAgentsOut         = 1000
)

// registerInventoryTools adds the plugin-family and policy reads on any connected
// scanner, and the scanner and agent reads on Nessus Manager.
func registerInventoryTools(r *registrar) {
	if r.caps == nil {
		return
	}
	it := &inventoryTools{c: r.sc.Client, now: time.Now}
	add(r, &mcp.Tool{
		Name: "plugin_families",
		Description: "List the scanner's plugin families with how many plugins each holds, or, given a family, the plugins " +
			"in it, optionally filtered by name. Look a plugin up with plugin_details.",
		Annotations: readOnlyTool("Plugin families"),
	}, it.families)
	add(r, &mcp.Tool{
		Name:        "policy_list",
		Description: "List the scanner's scan policies: name, description, template, owner, sharing, and when each was created and last changed.",
		Annotations: readOnlyTool("Scan policies"),
	}, it.policies)
	if !r.caps.IsManager() {
		return
	}
	add(r, &mcp.Tool{
		Name: "scanner_list",
		Description: "List Nessus Manager's scanners, itself and the scanners linked to it: name, type, status, versions, " +
			"loaded plugin set, last connection, and load.",
		Annotations: readOnlyTool("Linked scanners"),
	}, it.scanners)
	add(r, &mcp.Tool{
		Name: "agent_list",
		Description: "List the Nessus Agents linked to Nessus Manager: status, IP, platform, agent version, groups, and " +
			"when each last connected and was last scanned. Filter by status, group, name, or agents that haven't " +
			"connected for a number of days (not_seen_days), to find agents that stopped checking in.",
		Annotations: readOnlyTool("Agents"),
	}, it.agents)
	add(r, &mcp.Tool{
		Name:        "agent_group_list",
		Description: "List Nessus Manager's agent groups, with how many agents each holds, its owner, and sharing.",
		Annotations: readOnlyTool("Agent groups"),
	}, it.agentGroups)
}

type inventoryTools struct {
	c   *nessus.Client
	now func() time.Time
}

// ---- plugin_families

type familiesIn struct {
	Family string `json:"family,omitempty" jsonschema:"a family's name or ID, to list its plugins; leave out to list the families"`
	Name   string `json:"name,omitempty" jsonschema:"with family, only plugins whose name contains this (case-insensitive)"`
	Limit  int    `json:"limit,omitempty" jsonschema:"with family, the most plugins to return (default 200, at most 2000)"`
}

type familyRow struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Plugins int    `json:"plugins"`
}

type familiesOut struct {
	Families []familyRow        `json:"families,omitempty"`
	Family   *familyRow         `json:"family,omitempty"`
	Plugins  []nessus.PluginRef `json:"plugins,omitempty"`
	Matched  int                `json:"matched,omitempty"`
	Note     string             `json:"note,omitempty"`
}

func (it *inventoryTools) families(ctx context.Context, _ *mcp.CallToolRequest, in familiesIn) (*mcp.CallToolResult, familiesOut, error) {
	list, err := it.c.PluginFamilies(ctx)
	if err != nil {
		return nil, familiesOut{}, scannerError(err, "the plugin families")
	}
	rows := make([]familyRow, 0, len(list))
	for _, f := range list {
		rows = append(rows, familyRow{ID: f.ID, Name: f.Name, Plugins: f.Count})
	}
	slices.SortFunc(rows, func(a, b familyRow) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	want := strings.TrimSpace(in.Family)
	if want == "" {
		if in.Name != "" {
			return nil, familiesOut{}, fmt.Errorf("name filters a family's plugins: give family too")
		}
		out := familiesOut{Families: rows}
		if len(rows) == 0 {
			out.Note = "The scanner returned no plugin families. Its plugin feed may still be loading; see server_status."
		}
		return nil, out, nil
	}
	fam, err := findFamily(rows, want)
	if err != nil {
		return nil, familiesOut{}, err
	}
	plugins, err := it.c.FamilyPlugins(ctx, fam.ID)
	if err != nil {
		return nil, familiesOut{}, scannerError(err, "plugin family "+fam.Name)
	}
	limit := clamp(in.Limit, defaultFamilyPlugins, maxFamilyPlugins)
	q := strings.ToLower(strings.TrimSpace(in.Name))
	out := familiesOut{Family: &fam, Plugins: []nessus.PluginRef{}}
	slices.SortFunc(plugins, func(a, b nessus.PluginRef) int { return cmp.Compare(a.ID, b.ID) })
	for _, p := range plugins {
		if q != "" && !strings.Contains(strings.ToLower(p.Name), q) {
			continue
		}
		out.Matched++
		if len(out.Plugins) < limit {
			if len(p.Name) > maxAttribute {
				// Names are short in practice; a cut one says so.
				p.Name = truncate(p.Name, maxAttribute) + "…"
			}
			out.Plugins = append(out.Plugins, p)
		}
	}
	if out.Matched > len(out.Plugins) {
		out.Note = fmt.Sprintf("Showing %d of %d plugins; narrow it with name, or raise limit (at most %d).", len(out.Plugins), out.Matched, maxFamilyPlugins)
	}
	return nil, out, nil
}

// findFamily matches a family by ID, by exact name (ignoring case), or by a name that
// contains want, when only one does.
func findFamily(rows []familyRow, want string) (familyRow, error) {
	if id, err := strconv.Atoi(want); err == nil {
		for _, r := range rows {
			if r.ID == id {
				return r, nil
			}
		}
		return familyRow{}, fmt.Errorf("no plugin family has ID %d; list them with plugin_families", id)
	}
	lw := strings.ToLower(want)
	var partial []familyRow
	for _, r := range rows {
		if strings.ToLower(r.Name) == lw {
			return r, nil
		}
		if strings.Contains(strings.ToLower(r.Name), lw) {
			partial = append(partial, r)
		}
	}
	switch len(partial) {
	case 1:
		return partial[0], nil
	case 0:
		return familyRow{}, fmt.Errorf("no plugin family matches %q; list them with plugin_families", want)
	}
	names := make([]string, 0, len(partial))
	for _, r := range partial[:min(len(partial), 8)] {
		names = append(names, r.Name)
	}
	return familyRow{}, fmt.Errorf("%q matches %d families (%s); give the full name or the ID", want, len(partial), strings.Join(names, "; "))
}

// ---- policy_list

type policiesIn struct {
	Name string `json:"name,omitempty" jsonschema:"only policies whose name contains this (case-insensitive)"`
}

type policyRow struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// DescriptionCut is set when the description is longer than shown.
	DescriptionCut bool   `json:"description_truncated,omitempty" jsonschema:"the description is longer than shown"`
	TemplateUUID   string `json:"template_uuid,omitempty"`
	Owner          string `json:"owner,omitempty"`
	Shared         bool   `json:"shared"`
	Visibility     string `json:"visibility,omitempty"`
	Created        string `json:"created,omitempty"`
	Modified       string `json:"modified,omitempty"`
}

type policiesOut struct {
	Policies []policyRow `json:"policies"`
	Note     string      `json:"note,omitempty"`
}

func (it *inventoryTools) policies(ctx context.Context, _ *mcp.CallToolRequest, in policiesIn) (*mcp.CallToolResult, policiesOut, error) {
	list, err := it.c.Policies(ctx)
	if err != nil {
		return nil, policiesOut{}, scannerError(err, "the scan policies")
	}
	q := strings.ToLower(strings.TrimSpace(in.Name))
	out := policiesOut{Policies: []policyRow{}}
	for _, p := range list {
		if q != "" && !strings.Contains(strings.ToLower(p.Name), q) {
			continue
		}
		out.Policies = append(out.Policies, policyRow{ID: p.ID, Name: p.Name, Description: truncate(p.Description, maxAttribute),
			DescriptionCut: len(p.Description) > maxAttribute,
			TemplateUUID:   p.TemplateUUID, Owner: p.Owner, Shared: p.Shared != 0, Visibility: p.Visibility,
			Created: unix(p.Created), Modified: unix(p.Modified)})
	}
	slices.SortFunc(out.Policies, func(a, b policyRow) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	if len(out.Policies) == 0 {
		if q != "" {
			out.Note = fmt.Sprintf("No policy's name contains %q.", in.Name)
		} else {
			out.Note = "The scanner has no scan policies. Scans can use a template directly; see scan_templates."
		}
	}
	return nil, out, nil
}

// ---- scanner_list

type scannersIn struct{}

type scannerRow struct {
	ID              int    `json:"id"`
	Name            string `json:"name"`
	Type            string `json:"type,omitempty"`
	Status          string `json:"status,omitempty"`
	Linked          bool   `json:"linked"`
	Platform        string `json:"platform,omitempty"`
	EngineVersion   string `json:"engine_version,omitempty"`
	UIVersion       string `json:"ui_version,omitempty"`
	LoadedPluginSet string `json:"loaded_plugin_set,omitempty"`
	LastConnect     string `json:"last_connect,omitempty"`
	Scans           *int   `json:"scans,omitempty"`
	Hosts           *int   `json:"hosts,omitempty"`
	LoadAverage     string `json:"load_average,omitempty"`
	NeedsRestart    bool   `json:"needs_restart,omitempty"`
}

type scannersOut struct {
	Scanners []scannerRow `json:"scanners"`
}

func (it *inventoryTools) scanners(ctx context.Context, _ *mcp.CallToolRequest, _ scannersIn) (*mcp.CallToolResult, scannersOut, error) {
	list, err := it.c.Scanners(ctx)
	if err != nil {
		return nil, scannersOut{}, scannerError(err, "the scanners")
	}
	out := scannersOut{Scanners: []scannerRow{}}
	for _, s := range list {
		row := scannerRow{ID: s.ID, Name: s.Name, Type: s.Type, Status: s.Status, Linked: s.Linked != 0, Platform: s.Platform,
			EngineVersion: s.EngineVersion, UIVersion: s.UIVersion, LoadedPluginSet: s.LoadedPluginSet,
			Scans: s.ScanCount, Hosts: s.NumHosts}
		if s.LastConnect != nil {
			row.LastConnect = unix(*s.LastConnect)
		}
		if s.LoadAvg != nil {
			row.LoadAverage = *s.LoadAvg
		}
		if s.NeedsRestart != nil {
			row.NeedsRestart = *s.NeedsRestart
		}
		out.Scanners = append(out.Scanners, row)
	}
	return nil, out, nil
}

// ---- agent_list

type agentsIn struct {
	Status      string `json:"status,omitempty" jsonschema:"only agents with this status: online, offline, or initializing"`
	Group       string `json:"group,omitempty" jsonschema:"only agents in a group whose name contains this (case-insensitive)"`
	Name        string `json:"name,omitempty" jsonschema:"only agents whose name or IP contains this (case-insensitive)"`
	NotSeenDays int    `json:"not_seen_days,omitempty" jsonschema:"only agents that haven't connected for at least this many days, or never have"`
	Limit       int    `json:"limit,omitempty" jsonschema:"the most agents to return (default 100, at most 1000)"`
}

type agentRow struct {
	ID          int      `json:"id"`
	Name        string   `json:"name"`
	Status      string   `json:"status,omitempty"`
	IP          string   `json:"ip,omitempty"`
	Platform    string   `json:"platform,omitempty"`
	Distro      string   `json:"distro,omitempty"`
	Version     string   `json:"version,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	LastConnect string   `json:"last_connect,omitempty"`
	LastScanned string   `json:"last_scanned,omitempty"`
	Linked      string   `json:"linked,omitempty"`
}

type agentsOut struct {
	Agents   []agentRow     `json:"agents"`
	Matched  int            `json:"matched"`
	Total    int            `json:"total"`
	ByStatus map[string]int `json:"by_status"`
	Note     string         `json:"note,omitempty"`
}

func (it *inventoryTools) agents(ctx context.Context, _ *mcp.CallToolRequest, in agentsIn) (*mcp.CallToolResult, agentsOut, error) {
	status := ""
	if in.Status != "" {
		status = nessus.AgentStatus(in.Status)
		if status != "online" && status != "offline" && status != "initializing" {
			return nil, agentsOut{}, fmt.Errorf("status must be online, offline, or initializing")
		}
	}
	// The cap keeps the cutoff from overflowing time.Duration, which past about 106,000
	// days would put it in the future and match every agent.
	if in.NotSeenDays < 0 || in.NotSeenDays > maxNotSeenDays {
		return nil, agentsOut{}, fmt.Errorf("not_seen_days must be from 0 to %d", maxNotSeenDays)
	}
	list, total, err := it.c.Agents(ctx)
	if err != nil {
		return nil, agentsOut{}, scannerError(err, "the agents (on Nessus 10.12 and later, listing agents needs an administrator)")
	}
	limit := clamp(in.Limit, defaultAgents, maxAgentsOut)
	group := strings.ToLower(strings.TrimSpace(in.Group))
	name := strings.ToLower(strings.TrimSpace(in.Name))
	cutoff := it.now().Add(-time.Duration(in.NotSeenDays) * 24 * time.Hour).Unix()
	out := agentsOut{Agents: []agentRow{}, Total: total, ByStatus: map[string]int{}}
	// The least recently seen first, so the agents that stopped checking in lead.
	slices.SortStableFunc(list, func(a, b nessus.Agent) int { return cmp.Compare(seen(a), seen(b)) })
	for _, a := range list {
		st := nessus.AgentStatus(a.Status)
		out.ByStatus[cmp.Or(st, "unknown")]++
		switch {
		case status != "" && st != status:
			continue
		case group != "" && !slices.ContainsFunc(a.Groups, func(g string) bool { return strings.Contains(strings.ToLower(g), group) }):
			continue
		case name != "" && !strings.Contains(strings.ToLower(a.Name), name) && !strings.Contains(strings.ToLower(a.IP), name):
			continue
		// An agent that never connected (seen 0) always counts, even with a cutoff before
		// 1970.
		case in.NotSeenDays > 0 && seen(a) != 0 && seen(a) > cutoff:
			continue
		}
		out.Matched++
		if len(out.Agents) >= limit {
			continue
		}
		row := agentRow{ID: a.ID, Name: a.Name, Status: st, IP: a.IP, Platform: a.Platform, Distro: a.Distro,
			Version: a.CoreVersion, Groups: a.Groups}
		if a.LastConnect != nil {
			row.LastConnect = unix(*a.LastConnect)
		}
		if a.LastScanned != nil {
			row.LastScanned = unix(*a.LastScanned)
		}
		if a.LinkedOn != nil {
			row.Linked = unix(*a.LinkedOn)
		}
		out.Agents = append(out.Agents, row)
	}
	// Every note that applies, so a list cut short at both ends says so.
	var notes []string
	if total == 0 {
		notes = append(notes, "No agents are linked to this manager.")
	}
	if len(list) < total {
		notes = append(notes, fmt.Sprintf("The manager reports %d agents; only the first %d were read.", total, len(list)))
	}
	if out.Matched > len(out.Agents) {
		notes = append(notes, fmt.Sprintf("Showing %d of %d matching agents, least recently seen first; narrow the filters, or raise limit (at most %d).",
			len(out.Agents), out.Matched, maxAgentsOut))
	}
	out.Note = strings.Join(notes, " ")
	return nil, out, nil
}

// seen is when an agent last connected, as a Unix time; never is 0, which sorts first.
func seen(a nessus.Agent) int64 {
	if a.LastConnect == nil {
		return 0
	}
	return *a.LastConnect
}

// ---- agent_group_list

type agentGroupsIn struct{}

type agentGroupRow struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Agents   int    `json:"agents"`
	Owner    string `json:"owner,omitempty"`
	Shared   bool   `json:"shared"`
	Created  string `json:"created,omitempty"`
	Modified string `json:"modified,omitempty"`
}

type agentGroupsOut struct {
	Groups []agentGroupRow `json:"groups"`
}

func (it *inventoryTools) agentGroups(ctx context.Context, _ *mcp.CallToolRequest, _ agentGroupsIn) (*mcp.CallToolResult, agentGroupsOut, error) {
	list, err := it.c.AgentGroups(ctx)
	if err != nil {
		return nil, agentGroupsOut{}, scannerError(err, "the agent groups (on Nessus 10.12 and later, they need an administrator)")
	}
	out := agentGroupsOut{Groups: []agentGroupRow{}}
	for _, g := range list {
		out.Groups = append(out.Groups, agentGroupRow{ID: g.ID, Name: g.Name, Agents: g.AgentsCount, Owner: g.OwnerName,
			Shared: g.Shared != 0, Created: unix(g.Created), Modified: unix(g.Modified)})
	}
	slices.SortFunc(out.Groups, func(a, b agentGroupRow) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return nil, out, nil
}

// clamp returns v, or def when v isn't positive, and never more than most.
func clamp(v, def, most int) int {
	if v <= 0 {
		return def
	}
	return min(v, most)
}
