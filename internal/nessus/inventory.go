// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package nessus

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// PluginFamily is a plugin family from GET /plugins/families.
type PluginFamily struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// PluginFamilies lists the plugin families, with how many plugins each holds.
func (c *Client) PluginFamilies(ctx context.Context) ([]PluginFamily, error) {
	var out struct {
		Families []PluginFamily `json:"families"`
	}
	if err := c.Get(ctx, "plugins/families", nil, &out); err != nil {
		return nil, err
	}
	return out.Families, nil
}

// PluginRef is a plugin in a family's list.
type PluginRef struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// FamilyPlugins lists a plugin family's plugins.
func (c *Client) FamilyPlugins(ctx context.Context, familyID int) ([]PluginRef, error) {
	var out struct {
		Plugins []PluginRef `json:"plugins"`
	}
	if err := c.Get(ctx, fmt.Sprintf("plugins/families/%d", familyID), nil, &out); err != nil {
		return nil, err
	}
	return out.Plugins, nil
}

// Policy is a scan policy from GET /policies.
type Policy struct {
	ID           int    `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	TemplateUUID string `json:"template_uuid"`
	Owner        string `json:"owner"`
	Shared       int    `json:"shared"`
	Visibility   string `json:"visibility"`
	Created      int64  `json:"creation_date"`
	Modified     int64  `json:"last_modification_date"`
}

// Policies lists the scan policies. A scanner with none returns null, which is an
// empty list.
func (c *Client) Policies(ctx context.Context) ([]Policy, error) {
	var out struct {
		Policies []Policy `json:"policies"`
	}
	if err := c.Get(ctx, "policies", nil, &out); err != nil {
		return nil, err
	}
	return out.Policies, nil
}

// LinkedScanner is a scanner from GET /scanners on Nessus Manager: the manager itself and
// the scanners linked to it. Only fields safe to show are decoded: the response also
// carries the scanner's key, token, challenge, registration code, and license, which
// are deliberately left out.
type LinkedScanner struct {
	ID              int     `json:"id"`
	UUID            string  `json:"uuid"`
	Name            string  `json:"name"`
	Type            string  `json:"type"`
	Status          string  `json:"status"`
	Platform        string  `json:"platform"`
	EngineVersion   string  `json:"engine_version"`
	UIVersion       string  `json:"ui_version"`
	LoadedPluginSet string  `json:"loaded_plugin_set"`
	Linked          int     `json:"linked"`
	LastConnect     *int64  `json:"last_connect"`
	ScanCount       *int    `json:"scan_count"`
	NumHosts        *int    `json:"num_hosts"`
	LoadAvg         *string `json:"loadavg"`
	NeedsRestart    *bool   `json:"needs_restart"`
}

// Scanners lists the manager's scanners.
func (c *Client) Scanners(ctx context.Context) ([]LinkedScanner, error) {
	var out struct {
		Scanners []LinkedScanner `json:"scanners"`
	}
	if err := c.Get(ctx, "scanners", nil, &out); err != nil {
		return nil, err
	}
	return out.Scanners, nil
}

// Agent is a linked agent from GET /scanners/1/agents.
type Agent struct {
	ID          int        `json:"id"`
	UUID        string     `json:"uuid"`
	Name        string     `json:"name"`
	Platform    string     `json:"platform"`
	Distro      string     `json:"distro"`
	IP          string     `json:"ip"`
	CoreVersion string     `json:"core_version"`
	Status      string     `json:"status"`
	LastConnect *int64     `json:"last_connect"`
	LastScanned *int64     `json:"last_scanned"`
	LinkedOn    *int64     `json:"linked_on"`
	Groups      AgentGroup `json:"groups"`
}

// AgentGroup is an agent's groups, which the API gives as a list of names, or of
// objects with a name.
type AgentGroup []string

// UnmarshalJSON accepts a list of names or of {"name": …} objects, or null.
func (g *AgentGroup) UnmarshalJSON(b []byte) error {
	var names []string
	if json.Unmarshal(b, &names) == nil {
		*g = names
		return nil
	}
	var objs []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(b, &objs); err != nil {
		return err
	}
	*g = nil
	for _, o := range objs {
		*g = append(*g, o.Name)
	}
	return nil
}

// agentPage is how many agents one request asks for.
const agentPage = 1000

// MaxAgents caps how many agents Agents reads, so one call stays bounded on a very
// large manager.
const MaxAgents = 20000

// Agents lists the manager's linked agents, page by page, up to MaxAgents. It returns
// the agents and the total the manager reports.
func (c *Client) Agents(ctx context.Context) ([]Agent, int, error) {
	var all []Agent
	total := 0
	for offset := 0; offset < MaxAgents; offset += agentPage {
		var out struct {
			Agents     []Agent `json:"agents"`
			Pagination struct {
				Total int `json:"total"`
			} `json:"pagination"`
		}
		q := url.Values{"limit": {strconv.Itoa(agentPage)}, "offset": {strconv.Itoa(offset)}}
		if err := c.Get(ctx, "scanners/1/agents", q, &out); err != nil {
			return nil, 0, err
		}
		all = append(all, out.Agents...)
		// A manager that reports no total is read until a short page.
		reported := out.Pagination.Total
		total = max(reported, len(all))
		if len(out.Agents) < agentPage || (reported > 0 && len(all) >= reported) {
			break
		}
	}
	return all, total, nil
}

// AgentGroupInfo is an agent group from GET /scanners/1/agent-groups.
type AgentGroupInfo struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	AgentsCount int    `json:"agents_count"`
	OwnerName   string `json:"owner_name"`
	Shared      int    `json:"shared"`
	Created     int64  `json:"creation_date"`
	Modified    int64  `json:"last_modification_date"`
}

// AgentGroups lists the manager's agent groups.
func (c *Client) AgentGroups(ctx context.Context) ([]AgentGroupInfo, error) {
	var out struct {
		Groups []AgentGroupInfo `json:"groups"`
	}
	if err := c.Get(ctx, "scanners/1/agent-groups", nil, &out); err != nil {
		return nil, err
	}
	return out.Groups, nil
}

// AgentStatus normalizes an agent's status to online, offline, or initializing; other
// values come back as they are.
func AgentStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "on", "online":
		return "online"
	case "off", "offline":
		return "offline"
	case "init", "initializing":
		return "initializing"
	}
	return strings.ToLower(strings.TrimSpace(s))
}
