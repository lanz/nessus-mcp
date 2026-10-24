// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
)

// Modes, from the scanner's license.
const (
	ModeOffline     = "offline"     // no scanner configured: report tools only
	ModeManager     = "manager"     // Nessus Manager with the scan API
	ModeScanAPI     = "scan-api"    // Professional or Expert whose license includes the scan API
	ModeRestricted  = "restricted"  // the license doesn't include the scan API
	ModeUnavailable = "unavailable" // a scanner is configured but couldn't be used at startup
)

// Scanner is the configured scanner and what was detected about it at startup.
type Scanner struct {
	Client    *nessus.Client       // nil when no scanner is configured
	ConfigErr error                // why the scanner configuration couldn't be used
	Caps      *nessus.Capabilities // nil when detection failed
	DetectErr error
}

// Mode reports the server's mode.
func (sc *Scanner) Mode() string {
	if sc.Caps == nil && (sc.Client != nil || sc.ConfigErr != nil) {
		return ModeUnavailable
	}
	return Mode(sc.Caps)
}

// Mode returns the mode for detected capabilities; nil means no scanner.
func Mode(caps *nessus.Capabilities) string {
	switch {
	case caps == nil:
		return ModeOffline
	case !caps.ScanAPI:
		return ModeRestricted
	case caps.IsManager():
		return ModeManager
	default:
		return ModeScanAPI
	}
}

// DetectTimeout bounds the startup and status checks.
const DetectTimeout = 15 * time.Second

// RegisterScanner adds the scanner status tool to s.
func RegisterScanner(s *mcp.Server, sc *Scanner) {
	f := false
	mcp.AddTool(s, &mcp.Tool{
		Name: "server_status",
		Description: "Show which Nessus scanner this server is connected to: edition, version, plugin set, the API user's role, " +
			"which license features are enabled (notably the scan API), and which tool groups are available and why. " +
			"Use it first when a scanner tool is missing or failing.",
		Annotations: &mcp.ToolAnnotations{Title: "Scanner status", ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &f},
	}, sc.statusTool)
}

type statusIn struct{}

type toolGroup struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Reason    string `json:"reason"`
}

type statusOut struct {
	Configured bool        `json:"configured"`
	Scanner    string      `json:"scanner,omitempty"`
	Reachable  bool        `json:"reachable"`
	Mode       string      `json:"mode"`
	Product    string      `json:"product,omitempty"`
	Edition    string      `json:"edition,omitempty"`
	Version    string      `json:"version,omitempty"`
	PluginSet  string      `json:"plugin_set,omitempty"`
	Ready      bool        `json:"ready"`
	User       string      `json:"user,omitempty"`
	Role       string      `json:"role,omitempty"`
	ScanAPI    bool        `json:"scan_api"`
	Features   []string    `json:"license_features,omitempty"`
	ToolGroups []toolGroup `json:"tool_groups"`
	Error      string      `json:"error,omitempty"`
	Note       string      `json:"note,omitempty"`
}

func (sc *Scanner) statusTool(ctx context.Context, _ *mcp.CallToolRequest, _ statusIn) (*mcp.CallToolResult, statusOut, error) {
	out := statusOut{Configured: sc.Client != nil, Mode: sc.Mode()}
	reports := toolGroup{Name: "report", Available: true, Reason: "always available: they read .nessus files and need no scanner"}
	switch {
	case sc.ConfigErr != nil:
		out.Error = sc.ConfigErr.Error()
		out.ToolGroups = []toolGroup{reports, {Name: "scanner", Reason: "the scanner configuration is incomplete"}}
		return nil, out, nil
	case sc.Client == nil:
		out.ToolGroups = []toolGroup{reports, {Name: "scanner", Reason: "no scanner is configured (set NESSUS_URL, NESSUS_ACCESS_KEY and NESSUS_SECRET_KEY)"}}
		return nil, out, nil
	}
	out.Scanner = sc.Client.Host()

	// Check live, so the answer reflects the scanner now, not at startup.
	ctx, cancel := context.WithTimeout(ctx, DetectTimeout)
	defer cancel()
	live, err := nessus.Detect(ctx, sc.Client)
	if err != nil {
		out.Error = err.Error()
		if errors.Is(err, nessus.ErrKeysRejected) {
			out.Reachable = true
		}
	} else {
		out.Reachable = true
		out.Product, out.Edition, out.Version, out.PluginSet = live.Product, live.Edition, live.Version, live.PluginSet
		out.Ready, out.User, out.Role, out.ScanAPI, out.Features = live.Ready, live.User, live.Role, live.ScanAPI, live.Features
		if Mode(live) != Mode(sc.Caps) {
			out.Note = "The scanner's license or reachability changed since this server started (mode now " + Mode(live) +
				"). Restart the MCP server to update the available tools."
		}
		if !live.Ready {
			out.Note += " The scanner is still loading plugins, so some results may be incomplete."
		}
	}
	out.ToolGroups = []toolGroup{reports, scannerGroup(sc)}
	return nil, out, nil
}

// scannerGroup explains whether the scanner tools were registered at startup.
func scannerGroup(sc *Scanner) toolGroup {
	g := toolGroup{Name: "scanner"}
	switch {
	case sc.Caps == nil && errors.Is(sc.DetectErr, nessus.ErrKeysRejected):
		g.Reason = "the scanner rejected the API keys at startup; fix them and restart the server"
	case sc.Caps == nil:
		g.Reason = "the scanner couldn't be reached at startup; restart the server once it's reachable"
	case !sc.Caps.ScanAPI:
		g.Reason = "this scanner's license doesn't include the scan API (common on Nessus Professional and Expert), " +
			"so scan tools aren't offered. Export scans as .nessus files from the web UI and use the report tools"
	default:
		g.Available = true
		g.Reason = "the license includes the scan API"
	}
	return g
}
