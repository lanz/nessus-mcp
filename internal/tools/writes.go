// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
	"github.com/lanz/nessus-mcp/internal/safety"
)

var writeToolNames = []string{"scan_create", "scan_launch", "scan_pause", "scan_resume", "scan_stop"}

// Writes configures the tools that change the scanner. They're registered only on Nessus
// Manager with the scan API, when writes are enabled and both guards are in place.
type Writes struct {
	Enabled bool
	Allow   *safety.Allowlist
	Audit   *safety.AuditLog
	Err     error // why writes were requested but can't be offered
}

type writeTools struct {
	c     *nessus.Client
	allow *safety.Allowlist
	audit *safety.AuditLog
}

func registerWriteTools(s *mcp.Server, sc *Scanner) {
	if sc.Caps == nil || !sc.Caps.ScanAPI || !sc.Caps.IsManager() || sc.Writes == nil || !sc.Writes.Enabled ||
		sc.Writes.Err != nil || sc.Writes.Allow.Empty() || sc.Writes.Audit == nil {
		return
	}
	wt := &writeTools{c: sc.Client, allow: sc.Writes.Allow, audit: sc.Writes.Audit}
	f, tr := false, true
	write := func(title string, destructive bool) *mcp.ToolAnnotations {
		d := f
		if destructive {
			d = tr
		}
		return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: false, DestructiveHint: &d, IdempotentHint: false, OpenWorldHint: &tr}
	}
	confirmNote := " The user confirms each call; without a confirmation prompt in the client, the first call returns a " +
		"dry run, and the call only proceeds when repeated with confirm: true after the user agrees."
	mcp.AddTool(s, &mcp.Tool{
		Name: "scan_create",
		Description: "Create a scan on Nessus Manager from a network scan template (see scan_templates), against targets that " +
			"must all be inside the server's target allowlist. The scan is created disabled and isn't launched." + confirmNote,
		Annotations: write("Create a scan", false),
	}, wt.create)
	mcp.AddTool(s, &mcp.Tool{
		Name: "scan_launch",
		Description: "Launch a scan now. This sends scan traffic to its targets. The scan's targets (or alt_targets) must all " +
			"be inside the server's target allowlist; scans whose targets can't be read are refused." + confirmNote,
		Annotations: write("Launch a scan", false),
	}, wt.launch)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "scan_pause",
		Description: "Pause a running scan." + confirmNote,
		Annotations: write("Pause a scan", false),
	}, wt.control("pause"))
	mcp.AddTool(s, &mcp.Tool{
		Name:        "scan_resume",
		Description: "Resume a paused scan. Scan traffic to its targets restarts." + confirmNote,
		Annotations: write("Resume a scan", false),
	}, wt.control("resume"))
	mcp.AddTool(s, &mcp.Tool{
		Name:        "scan_stop",
		Description: "Stop a running or paused scan. The run ends early with partial results." + confirmNote,
		Annotations: write("Stop a scan", true),
	}, wt.control("stop"))
}

// ---- confirmation

type writeOut struct {
	Done     bool   `json:"done"`
	DryRun   bool   `json:"dry_run"`
	Plan     string `json:"plan"`
	ScanID   int    `json:"scan_id,omitempty"`
	RunUUID  string `json:"run_uuid,omitempty"`
	Message  string `json:"message"`
	AuditLog string `json:"audit_log,omitempty"`
}

// confirmInput is the ID of the confirmation question in a tool call's input requests.
const confirmInput = "confirm"

// confirmation is the outcome of asking the user to approve a plan.
type confirmation struct {
	proceed bool
	why     string              // "declined" or "dry-run" when not proceeding
	ask     *mcp.CallToolResult // non-nil: return this to ask the user first
}

// confirmed asks the user to approve plan. A client that can show prompts gets a
// confirmation question (as an MCP input request, which works on every protocol version:
// the SDK sends older clients an elicitation and re-runs the tool with the answer).
// Without prompts, confirm: true is required, so the first call is always a dry run. The
// handler re-runs from scratch on the answer, so targets are checked again.
func confirmed(req *mcp.CallToolRequest, plan string, confirm bool) confirmation {
	if req != nil && req.Params != nil {
		if resp, ok := req.Params.InputResponses[confirmInput]; ok {
			if r, ok := resp.(*mcp.ElicitResult); ok && r.Action == "accept" && r.Content["confirm"] == true {
				return confirmation{proceed: true}
			}
			return confirmation{why: "declined"}
		}
		if canPrompt(req) {
			return confirmation{ask: &mcp.CallToolResult{InputRequests: mcp.InputRequestMap{
				confirmInput: &mcp.ElicitParams{
					Mode:    "form",
					Message: plan + "\n\nProceed?",
					RequestedSchema: map[string]any{
						"type": "object",
						"properties": map[string]any{
							"confirm": map[string]any{"type": "boolean", "title": "Proceed", "description": "Check to carry this out on the scanner."},
						},
						"required": []string{"confirm"},
					},
				},
			}}}
		}
	}
	if confirm {
		return confirmation{proceed: true}
	}
	return confirmation{why: "dry-run"}
}

func canPrompt(req *mcp.CallToolRequest) bool {
	if req.Session == nil {
		return false
	}
	p := req.Session.InitializeParams()
	return p != nil && p.Capabilities != nil && p.Capabilities.Elicitation != nil
}

func (wt *writeTools) record(tool string, scanID int, targets, outcome, detail string) error {
	err := wt.audit.Record(safety.Entry{Scanner: wt.c.Host(), Tool: tool, ScanID: scanID, Targets: targets, Outcome: outcome, Detail: detail})
	if err != nil {
		return fmt.Errorf("the audit log couldn't be written, so nothing was changed: %w", err)
	}
	return nil
}

// gate checks targets and asks for confirmation. It returns proceed=true when the action
// should go ahead; otherwise res and out are what the tool returns.
func (wt *writeTools) gate(req *mcp.CallToolRequest, tool string, scanID int, targets, plan string, confirm bool) (proceed bool, res *mcp.CallToolResult, out writeOut, err error) {
	if targets != "" {
		if err := wt.allow.Check(targets); err != nil {
			if rerr := wt.record(tool, scanID, targets, "refused", err.Error()); rerr != nil {
				return false, nil, writeOut{}, rerr
			}
			return false, nil, writeOut{}, err
		}
	}
	c := confirmed(req, plan, confirm)
	switch {
	case c.proceed:
		return true, nil, writeOut{}, nil
	case c.ask != nil:
		return false, c.ask, writeOut{}, nil
	}
	if err := wt.record(tool, scanID, targets, c.why, ""); err != nil {
		return false, nil, writeOut{}, err
	}
	out = writeOut{Plan: plan, ScanID: scanID, AuditLog: wt.audit.Path()}
	if c.why == "declined" {
		out.Message = "The user declined. Nothing was changed."
	} else {
		out.DryRun = true
		out.Message = "Nothing was changed. Show the plan to the user; if they agree, call again with the same arguments and confirm: true."
	}
	return false, nil, out, nil
}

// done records a completed or failed action.
func (wt *writeTools) done(tool string, scanID int, targets string, err error) error {
	outcome, detail := "done", ""
	if err != nil {
		outcome, detail = "failed", err.Error()
	}
	if rerr := wt.record(tool, scanID, targets, outcome, detail); rerr != nil && err == nil {
		return rerr
	}
	return err
}

// ---- scan_create

type createIn struct {
	Name        string `json:"name" jsonschema:"the new scan's name"`
	Template    string `json:"template" jsonschema:"a network scan template's name, title or UUID from scan_templates, e.g. basic"`
	Targets     string `json:"targets" jsonschema:"comma-separated IPs, CIDR blocks, ranges or host names; all must be in the allowlist"`
	Description string `json:"description,omitempty" jsonschema:"the scan's description"`
	FolderID    int    `json:"folder_id,omitempty" jsonschema:"folder to create it in; default My Scans"`
	Confirm     bool   `json:"confirm,omitempty" jsonschema:"set only after the user approves the plan from a dry run"`
}

func (wt *writeTools) create(ctx context.Context, req *mcp.CallToolRequest, in createIn) (*mcp.CallToolResult, writeOut, error) {
	in.Name, in.Targets = strings.TrimSpace(in.Name), strings.TrimSpace(in.Targets)
	if in.Name == "" || strings.TrimSpace(in.Template) == "" || in.Targets == "" {
		return nil, writeOut{}, errors.New("name, template and targets are required")
	}
	if in.FolderID < 0 {
		return nil, writeOut{}, errors.New("folder_id can't be negative")
	}
	templates, err := wt.c.Templates(ctx)
	if err != nil {
		return nil, writeOut{}, scannerError(err, "the scan templates")
	}
	tpl, err := findTemplate(templates, in.Template)
	if err != nil {
		return nil, writeOut{}, err
	}
	plan := fmt.Sprintf("Create a %q scan named %q against %s. It's created disabled and isn't launched.", tpl.Title, in.Name, in.Targets)
	if ok, res, out, err := wt.gate(req, "scan_create", 0, in.Targets, plan, in.Confirm); !ok {
		return res, out, err
	}
	id, err := wt.c.CreateScan(ctx, nessus.NewScan{TemplateUUID: tpl.UUID, Name: in.Name, Targets: in.Targets, Description: in.Description, FolderID: in.FolderID})
	if err := wt.done("scan_create", id, in.Targets, err); err != nil {
		return nil, writeOut{}, scannerError(err, "the new scan")
	}
	return nil, writeOut{Done: true, Plan: plan, ScanID: id, AuditLog: wt.audit.Path(),
		Message: fmt.Sprintf("Created scan %d. It isn't scheduled; launch it with scan_launch.", id)}, nil
}

func findTemplate(templates []nessus.Template, want string) (nessus.Template, error) {
	want = strings.TrimSpace(want)
	for _, t := range templates {
		if strings.EqualFold(t.Name, want) || strings.EqualFold(t.Title, want) || t.UUID == want {
			if !t.NetworkScan() {
				return nessus.Template{}, fmt.Errorf("%q isn't a network scan template this server can check against the allowlist (agent, web app, unsupported or unlicensed templates aren't offered)", t.Title)
			}
			return t, nil
		}
	}
	return nessus.Template{}, fmt.Errorf("no scan template matches %q; see scan_templates", want)
}

// ---- scan_launch

type launchIn struct {
	ScanID     int      `json:"scan_id" jsonschema:"the scan to launch"`
	AltTargets []string `json:"alt_targets,omitempty" jsonschema:"scan these targets this time instead of the scan's own; all must be in the allowlist"`
	Confirm    bool     `json:"confirm,omitempty" jsonschema:"set only after the user approves the plan from a dry run"`
}

func (wt *writeTools) launch(ctx context.Context, req *mcp.CallToolRequest, in launchIn) (*mcp.CallToolResult, writeOut, error) {
	if err := positive("scan_id", in.ScanID); err != nil {
		return nil, writeOut{}, err
	}
	d, err := wt.c.Scan(ctx, in.ScanID, 0)
	if err != nil {
		return nil, writeOut{}, scannerError(err, fmt.Sprintf("scan %d", in.ScanID))
	}
	var targets string
	if len(in.AltTargets) > 0 {
		targets = strings.Join(in.AltTargets, ", ")
	} else {
		var err error
		if targets, err = wt.configuredTargets(ctx, "scan_launch", in.ScanID); err != nil {
			return nil, writeOut{}, err
		}
	}
	switch d.Info.Status {
	case "running", "pending", "paused", "resuming", "pausing", "stopping", "processing":
		return nil, writeOut{}, fmt.Errorf("scan %d is %s; it can't be launched again until it finishes", in.ScanID, d.Info.Status)
	}
	plan := fmt.Sprintf("Launch scan %d (%q) now against %s. This sends scan traffic to those targets.", in.ScanID, d.Info.Name, targets)
	if ok, res, out, err := wt.gate(req, "scan_launch", in.ScanID, targets, plan, in.Confirm); !ok {
		return res, out, err
	}
	run, err := wt.c.LaunchScan(ctx, in.ScanID, in.AltTargets)
	if err := wt.done("scan_launch", in.ScanID, targets, err); err != nil {
		return nil, writeOut{}, scannerError(err, fmt.Sprintf("scan %d", in.ScanID))
	}
	return nil, writeOut{Done: true, Plan: plan, ScanID: in.ScanID, RunUUID: run, AuditLog: wt.audit.Path(),
		Message: "Launched. Follow its progress with scan_details."}, nil
}

// configuredTargets returns the scan's configured text targets, or a refusal when some of
// its targets can't be checked against the allowlist.
func (wt *writeTools) configuredTargets(ctx context.Context, tool string, scanID int) (string, error) {
	t, err := wt.c.Targets(ctx, scanID)
	if err != nil {
		return "", scannerError(err, fmt.Sprintf("scan %d's configuration", scanID))
	}
	text := strings.TrimSpace(t.Text)
	reason := t.Unverifiable
	if reason == "" && text == "" {
		reason = "it has no text targets"
	}
	if reason != "" {
		err := fmt.Errorf("scan %d's targets can't be checked against the allowlist (%s). Pass alt_targets, or use the web UI", scanID, reason)
		if rerr := wt.record(tool, scanID, text, "refused", err.Error()); rerr != nil {
			return "", rerr
		}
		return "", err
	}
	return text, nil
}

// ---- scan_pause, scan_resume, scan_stop

type controlIn struct {
	ScanID  int  `json:"scan_id" jsonschema:"the scan"`
	Confirm bool `json:"confirm,omitempty" jsonschema:"set only after the user approves the plan from a dry run"`
}

func (wt *writeTools) control(action string) mcp.ToolHandlerFor[controlIn, writeOut] {
	tool := "scan_" + action
	return func(ctx context.Context, req *mcp.CallToolRequest, in controlIn) (*mcp.CallToolResult, writeOut, error) {
		if err := positive("scan_id", in.ScanID); err != nil {
			return nil, writeOut{}, err
		}
		d, err := wt.c.Scan(ctx, in.ScanID, 0)
		if err != nil {
			return nil, writeOut{}, scannerError(err, fmt.Sprintf("scan %d", in.ScanID))
		}
		var allowed []string
		switch action {
		case "pause":
			allowed = []string{"running"}
		case "resume":
			allowed = []string{"paused"}
		case "stop":
			allowed = []string{"running", "paused", "pending"}
		}
		if !contains(allowed, d.Info.Status) {
			return nil, writeOut{}, fmt.Errorf("scan %d is %s, so it can't be %s", in.ScanID, cmp.Or(d.Info.Status, "not running"), pastTense(action))
		}
		plan := fmt.Sprintf("%s scan %d (%q), which is %s.", strings.ToUpper(action[:1])+action[1:], in.ScanID, d.Info.Name, d.Info.Status)
		if action == "stop" {
			plan += " The run ends with partial results."
		}
		// Resuming restarts traffic, so its targets are re-checked against the allowlist.
		targets := ""
		if action == "resume" {
			if targets, err = wt.configuredTargets(ctx, tool, in.ScanID); err != nil {
				return nil, writeOut{}, err
			}
		}
		if ok, res, out, err := wt.gate(req, tool, in.ScanID, targets, plan, in.Confirm); !ok {
			return res, out, err
		}
		err = wt.c.ControlScan(ctx, in.ScanID, action)
		if err := wt.done(tool, in.ScanID, targets, err); err != nil {
			return nil, writeOut{}, scannerError(err, fmt.Sprintf("scan %d", in.ScanID))
		}
		return nil, writeOut{Done: true, Plan: plan, ScanID: in.ScanID, AuditLog: wt.audit.Path(),
			Message: fmt.Sprintf("Scan %d %s.", in.ScanID, pastTense(action))}, nil
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func pastTense(action string) string {
	switch action {
	case "stop":
		return "stopped"
	case "pause":
		return "paused"
	case "resume":
		return "resumed"
	}
	return action + "ed"
}
