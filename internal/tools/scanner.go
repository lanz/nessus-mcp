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
	// ExportDir is where scan_export writes files. Empty means scan_export isn't offered.
	ExportDir string
	// ExportErr is why the configured export directory can't be used.
	ExportErr error
	// Writes configures the tools that change the scanner. Nil means they're off.
	Writes *Writes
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

// RegisterScanner adds server_status, and the scanner tools the license allows, to s.
func RegisterScanner(s *mcp.Server, sc *Scanner) {
	registerScanTools(s, sc)
	registerInventoryTools(s, sc)
	registerWriteTools(s, sc)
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
	Name      string   `json:"name"`
	Tools     []string `json:"tools"`
	Available bool     `json:"available"`
	Reason    string   `json:"reason"`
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
	if sc.ConfigErr != nil {
		out.Error = sc.ConfigErr.Error()
	}
	if sc.Client != nil {
		out.Scanner = sc.Client.Host()
		// Check live, so the answer reflects the scanner now, not at startup.
		ctx, cancel := context.WithTimeout(ctx, DetectTimeout)
		defer cancel()
		live, err := nessus.Detect(ctx, sc.Client)
		if err != nil {
			out.Error = err.Error()
			out.Reachable = errors.Is(err, nessus.ErrKeysRejected)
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
	}
	out.ToolGroups = sc.groups()
	return nil, out, nil
}

// groups explains which tool groups were registered at startup, and why.
// ToolGroup is a group of tools, whether it's offered, and why.
type ToolGroup = toolGroup

// ToolGroups explains which tool groups the server offers with these settings, and
// why, as server_status does; the doctor command shows them.
func (sc *Scanner) ToolGroups() []ToolGroup { return sc.groups() }

func (sc *Scanner) groups() []toolGroup {
	reports := toolGroup{Name: "report", Tools: reportToolNames, Available: true, Reason: "always available: they read .nessus files and need no scanner"}
	plugin := toolGroup{Name: "plugin", Tools: pluginToolNames}
	policy := toolGroup{Name: "policy", Tools: policyToolNames}
	manager := toolGroup{Name: "manager", Tools: managerToolNames}
	scan := toolGroup{Name: "scan", Tools: scanToolNames}
	export := toolGroup{Name: "export", Tools: exportToolNames}
	write := toolGroup{Name: "write", Tools: writeToolNames, Reason: sc.writeReason()}

	var why string
	switch {
	case sc.ConfigErr != nil:
		why = "the scanner configuration is incomplete: " + sc.ConfigErr.Error()
	case sc.Client == nil:
		why = "no scanner is configured (set NESSUS_URL, NESSUS_ACCESS_KEY and NESSUS_SECRET_KEY)"
	case sc.Caps == nil && errors.Is(sc.DetectErr, nessus.ErrKeysRejected):
		why = "the scanner rejected the API keys at startup; fix them and restart the server"
	case sc.Caps == nil:
		why = "the scanner couldn't be used at startup; restart the server once it's reachable"
	}
	if why != "" {
		plugin.Reason, policy.Reason, manager.Reason, scan.Reason, export.Reason = why, why, why, why, why
		if sc.Writes != nil && sc.Writes.Enabled {
			write.Reason = why
		}
		return []toolGroup{reports, plugin, policy, manager, scan, export, write}
	}
	plugin.Available, plugin.Reason = true, "the scanner is connected"
	policy.Available, policy.Reason = true, "the scanner is connected"
	if sc.Caps.IsManager() {
		manager.Available, manager.Reason = true, "the scanner is Nessus Manager (listing agents and agent groups needs an administrator on Nessus 10.12 and later)"
	} else {
		manager.Reason = "only offered on Nessus Manager, which has linked scanners and agents"
	}
	if !sc.Caps.ScanAPI {
		scan.Reason = "this scanner's license doesn't include the scan API (common on Nessus Professional and Expert), " +
			"so scan tools aren't offered. Export scans as .nessus files from the web UI and use the report tools"
		export.Reason = scan.Reason
		return []toolGroup{reports, plugin, policy, manager, scan, export, write}
	}
	scan.Available, scan.Reason = true, "the license includes the scan API"
	switch {
	case sc.ExportErr != nil:
		export.Reason = sc.ExportErr.Error()
	case sc.ExportDir == "":
		export.Reason = "no export directory is configured (`nessus-mcp setup` saves one in a profile, or set NESSUS_MCP_EXPORT_DIR or NESSUS_MCP_REPORT_DIRS)"
	default:
		export.Available, export.Reason = true, "exports are written to "+sc.ExportDir
	}
	write.Available = write.Reason == ""
	if write.Available {
		write.Reason = "enabled; targets are limited to the allowlist and every action is confirmed and written to " + sc.Writes.Audit.Path()
	}
	return []toolGroup{reports, plugin, policy, manager, scan, export, write}
}

// writeReason says why the write tools aren't offered, or "" when they are.
func (sc *Scanner) writeReason() string {
	w := sc.Writes
	switch {
	case w == nil || !w.Enabled:
		return "off (`nessus-mcp setup -allow-writes TARGETS` turns them on for a profile, or NESSUS_MCP_ENABLE_WRITES=true with NESSUS_MCP_ALLOWED_TARGETS; Nessus Manager only)"
	case w.Err != nil:
		return w.Err.Error()
	case sc.Caps != nil && !sc.Caps.IsManager():
		return "only offered on Nessus Manager"
	case sc.Caps != nil && !sc.Caps.ScanAPI:
		return "the license doesn't include the scan API"
	case w.Allow.Empty():
		return "NESSUS_MCP_ALLOWED_TARGETS is empty"
	case w.Audit == nil:
		return "the audit log isn't available"
	case sc.Caps == nil:
		return "the scanner couldn't be used at startup"
	}
	return ""
}
