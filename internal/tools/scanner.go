// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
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
	ModeUnavailable = "unavailable" // a scanner is configured but hasn't answered, or rejected the keys
)

// Scanner is the configured scanner and what was detected about it: at startup, or, for
// a scanner that didn't answer then, when it first does.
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
	// RetryEvery is how often Watch checks again for a scanner that didn't answer at
	// startup; zero means every 30 seconds.
	RetryEvery time.Duration
	// Log, if set, gets a line when a scanner answers after startup.
	Log io.Writer

	// mu guards Caps and DetectErr once the server is running, and the fields below.
	mu      sync.Mutex
	srv     *mcp.Server
	lastTry time.Time
	// checking allows one check of a waiting scanner at a time.
	checking sync.Mutex
	// approvals holds the write tools' confirmations. It's kept when the tools are
	// registered again, as when the scanner first answers, so a dry run's token, or a
	// prompt's answer, still counts after that.
	approvals *approvals
}

// writeApprovals returns the write tools' confirmations, the same each time.
func (sc *Scanner) writeApprovals() *approvals {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.approvals == nil {
		sc.approvals = newApprovals()
	}
	return sc.approvals
}

// defaultRetryEvery is how often a scanner that didn't answer at startup is checked
// again, and reuseFailure how long a failed check stands, so a burst of tool calls
// doesn't send a burst of requests to a scanner that isn't there.
const (
	defaultRetryEvery = 30 * time.Second
	reuseFailure      = 5 * time.Second
)

// assumed is what a scanner is taken to be while it hasn't answered: Nessus Manager with
// the scan API, which is offered every tool. Its real license replaces it when it
// answers, and the tools that license doesn't allow are removed then.
var assumed = &nessus.Capabilities{Edition: "manager", Product: "Nessus Manager", ScanAPI: true, Agents: true, Ready: true}

// state returns what's known about the scanner.
func (sc *Scanner) state() (*nessus.Capabilities, error) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.Caps, sc.DetectErr
}

// Waiting reports whether a scanner is configured but hasn't answered, for a reason that
// may pass, such as the network, DNS, or a VPN, or the scanner starting up. A
// configuration problem, keys the scanner rejected, a certificate it isn't trusted for,
// or an answer that isn't from Nessus won't pass without a change and a restart.
func (sc *Scanner) Waiting() bool {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.waitingLocked()
}

func (sc *Scanner) waitingLocked() bool {
	return sc.Client != nil && sc.ConfigErr == nil && sc.Caps == nil && (sc.DetectErr == nil || nessus.IsTransient(sc.DetectErr))
}

// effective returns the capabilities to offer tools for: the detected ones, or, while
// the scanner hasn't answered, the assumed ones, with waiting set. Nil means none.
func (sc *Scanner) effective() (caps *nessus.Capabilities, waiting bool) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	switch {
	case sc.ConfigErr != nil:
		// The scanner the settings name can't be used: offer none, even if a client and
		// capabilities were set from somewhere else.
		return nil, false
	case sc.waitingLocked():
		return assumed, true
	}
	return sc.Caps, false
}

// Mode reports the server's mode.
func (sc *Scanner) Mode() string {
	caps, _ := sc.state()
	if caps == nil && (sc.Client != nil || sc.ConfigErr != nil) {
		return ModeUnavailable
	}
	return Mode(caps)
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
// For a scanner that hasn't answered, it adds every tool its settings could allow, each
// marked as not available yet; a call checks the scanner again, and once it answers, the
// tools become what its license allows. Watch checks it in the background too.
func RegisterScanner(s *mcp.Server, sc *Scanner) {
	sc.mu.Lock()
	sc.srv = s
	sc.mu.Unlock()
	sc.registerTools(s)
	f := false
	mcp.AddTool(s, &mcp.Tool{
		Name: "server_status",
		Description: "Show which Nessus scanner this server is connected to: edition, version, plugin set, the API user's role, " +
			"which license features are enabled (notably the scan API), and which tool groups are available and why. " +
			"Use it first when a scanner tool is missing or failing.",
		Annotations: &mcp.ToolAnnotations{Title: "Scanner status", ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &f},
	}, sc.statusTool)
}

// scannerToolNames are every tool that needs the scanner, but server_status.
func scannerToolNames() []string {
	return slices.Concat(pluginToolNames, policyToolNames, managerToolNames, scanToolNames, exportToolNames, writeToolNames)
}

// registrar adds the scanner tools for one view of the scanner, and records their names.
type registrar struct {
	s       *mcp.Server
	sc      *Scanner
	caps    *nessus.Capabilities // nil: no scanner tools
	waiting bool                 // the scanner hasn't answered: mark the tools
	names   []string
}

// registerTools adds the scanner tools for what's known about the scanner now, and
// returns their names.
func (sc *Scanner) registerTools(s *mcp.Server) []string {
	caps, waiting := sc.effective()
	r := &registrar{s: s, sc: sc, caps: caps, waiting: waiting}
	registerScanTools(r)
	registerInventoryTools(r)
	registerWriteTools(r)
	return r.names
}

// add registers a scanner tool. While the scanner hasn't answered, its description says
// so, and every call checks the scanner first.
func add[In, Out any](r *registrar, t *mcp.Tool, h mcp.ToolHandlerFor[In, Out]) {
	if r.waiting {
		marked := *t
		marked.Description = "Not available yet: the scanner at " + r.sc.Client.Host() + " didn't answer when the server " +
			"started (check the network or VPN). Each call checks it again, so this works once it's reachable. " + t.Description
		t = &marked
	}
	sc, name := r.sc, t.Name
	mcp.AddTool(r.s, t, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		if err := sc.ready(ctx, name); err != nil {
			var zero Out
			return nil, zero, err
		}
		return h(ctx, req, in)
	})
	r.names = append(r.names, t.Name)
}

// ready checks, before a scanner tool runs, that the scanner has answered. While it
// hasn't, it checks again; once it has, the tool runs if its license allows it.
func (sc *Scanner) ready(ctx context.Context, tool string) error {
	if !sc.Waiting() {
		return nil
	}
	if err := sc.check(ctx, false); err != nil {
		if errors.Is(err, nessus.ErrKeysRejected) {
			return fmt.Errorf("%w. Fix the keys and restart the server; see server_status", err)
		}
		if !nessus.IsTransient(err) {
			return fmt.Errorf("the scanner at %s can't be used: %w. Fix the settings (`nessus-mcp doctor` checks them) "+
				"and restart the server", sc.Client.Host(), err)
		}
		return fmt.Errorf("the scanner at %s isn't reachable: %w. Check the network or VPN, and try again; "+
			"server_status checks it too", sc.Client.Host(), err)
	}
	for _, g := range sc.groups() {
		if slices.Contains(g.Tools, tool) && !g.Available {
			return fmt.Errorf("the scanner answered, but %s isn't offered: %s", tool, g.Reason)
		}
	}
	return nil
}

// check asks a scanner that hasn't answered for its capabilities again, unless a check
// failed in the last few seconds and force isn't set. When it answers, or rejects the
// keys, the tools are updated. It returns why the scanner still can't be used, or nil.
func (sc *Scanner) check(ctx context.Context, force bool) error {
	sc.checking.Lock()
	defer sc.checking.Unlock()
	sc.mu.Lock()
	switch {
	case !sc.waitingLocked():
		// Answered, or rejected the keys, while this call waited for another check.
		err := sc.DetectErr
		sc.mu.Unlock()
		return err
	case !force && time.Since(sc.lastTry) < reuseFailure:
		err := sc.DetectErr
		sc.mu.Unlock()
		return err
	}
	sc.mu.Unlock()

	// One attempt: this is itself a retry, and a call is waiting on it.
	dctx, cancel := context.WithTimeout(nessus.WithoutRetries(ctx), DetectTimeout)
	defer cancel()
	caps, err := nessus.Detect(dctx, sc.Client)
	if err != nil && ctx.Err() != nil {
		return err // the call was canceled, which says nothing about the scanner
	}
	sc.mu.Lock()
	sc.lastTry = time.Now()
	sc.Caps, sc.DetectErr = caps, err
	sc.mu.Unlock()
	switch {
	case err == nil:
		if sc.Log != nil {
			fmt.Fprintf(sc.Log, "nessus-mcp: the scanner answered: %s %s at %s; mode %s\n",
				caps.Product, caps.Version, sc.Client.Host(), sc.Mode())
		}
		sc.refresh()
	case !nessus.IsTransient(err):
		// Rejected keys, or a certificate or answer that won't change by itself: the tools
		// can't work until the settings are fixed, which takes a restart.
		sc.refresh()
	}
	return err
}

// Watch checks a scanner that didn't answer at startup again every RetryEvery, until it
// answers, rejects the keys, or ctx is done. With a scanner that answered, it returns
// at once.
func (sc *Scanner) Watch(ctx context.Context) {
	every := sc.RetryEvery
	if every <= 0 {
		every = defaultRetryEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for sc.Waiting() {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		_ = sc.check(ctx, true)
	}
}

// refresh replaces the scanner tools and prompts with the ones for what's known now:
// each tool that's still offered is replaced, and the rest are removed. The client is
// told the lists changed.
func (sc *Scanner) refresh() {
	sc.mu.Lock()
	s := sc.srv
	sc.mu.Unlock()
	if s == nil {
		return
	}
	kept := sc.registerTools(s)
	var gone []string
	for _, name := range scannerToolNames() {
		if !slices.Contains(kept, name) {
			gone = append(gone, name)
		}
	}
	if len(gone) > 0 {
		s.RemoveTools(gone...)
	}
	registerAgentPrompt(s, sc)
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
		var live *nessus.Capabilities
		var err error
		if sc.Waiting() {
			// A scanner that hasn't answered: if it does now, its tools are updated.
			if err = sc.check(ctx, true); err == nil {
				live, _ = sc.state()
				out.Mode = sc.Mode()
				out.Note = "The scanner answered, so its tools are now available."
			}
		} else {
			live, err = nessus.Detect(ctx, sc.Client)
		}
		if err != nil {
			out.Error = err.Error()
			out.Reachable = errors.Is(err, nessus.ErrKeysRejected)
		} else {
			out.Reachable = true
			out.Product, out.Edition, out.Version, out.PluginSet = live.Product, live.Edition, live.Version, live.PluginSet
			out.Ready, out.User, out.Role, out.ScanAPI, out.Features = live.Ready, live.User, live.Role, live.ScanAPI, live.Features
			if caps, _ := sc.state(); Mode(live) != Mode(caps) {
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
	caps, detectErr := sc.state()
	write := toolGroup{Name: "write", Tools: writeToolNames, Reason: sc.writeReason(caps)}

	var why string
	switch {
	case sc.ConfigErr != nil:
		why = "the scanner configuration is incomplete: " + sc.ConfigErr.Error()
	case sc.Client == nil:
		why = "no scanner is configured (set NESSUS_URL, NESSUS_ACCESS_KEY and NESSUS_SECRET_KEY)"
	case caps == nil && errors.Is(detectErr, nessus.ErrKeysRejected):
		why = "the scanner rejected the API keys; fix them and restart the server"
	case caps == nil && sc.Waiting():
		why = "the scanner hasn't answered (check the network or VPN). Its tools are listed as not available yet, and " +
			"work once it answers: the server checks every 30 seconds, and on each call"
		if detectErr != nil {
			why += ". The last check: " + detectErr.Error()
		}
	case caps == nil:
		why = "the scanner can't be used"
		if detectErr != nil {
			why += ": " + detectErr.Error()
		}
		why += ". Fix the settings (`nessus-mcp doctor` checks them) and restart the server"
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
	if caps.IsManager() {
		manager.Available, manager.Reason = true, "the scanner is Nessus Manager (listing agents and agent groups needs an administrator on Nessus 10.12 and later)"
	} else {
		manager.Reason = "only offered on Nessus Manager, which has linked scanners and agents"
	}
	if !caps.ScanAPI {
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
func (sc *Scanner) writeReason(caps *nessus.Capabilities) string {
	w := sc.Writes
	switch {
	case w == nil || !w.Enabled:
		return "off (`nessus-mcp setup -allow-writes TARGETS` turns them on for a profile, or NESSUS_MCP_ENABLE_WRITES=true with NESSUS_MCP_ALLOWED_TARGETS; Nessus Manager only)"
	case w.Err != nil:
		return w.Err.Error()
	case caps != nil && !caps.IsManager():
		return "only offered on Nessus Manager"
	case caps != nil && !caps.ScanAPI:
		return "the license doesn't include the scan API"
	case w.Allow.Empty():
		return "NESSUS_MCP_ALLOWED_TARGETS is empty"
	case w.Audit == nil:
		return "the audit log isn't available"
	case caps == nil:
		return "the scanner hasn't answered"
	}
	return ""
}
