// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package nessus

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Template is a scan template from GET /editor/scan/templates.
type Template struct {
	UUID         string `json:"uuid"`
	Name         string `json:"name"`  // short name, e.g. "basic"
	Title        string `json:"title"` // e.g. "Basic Network Scan"
	Description  string `json:"desc"`
	IsAgent      bool   `json:"is_agent"`
	IsWAS        bool   `json:"is_was"`
	ManagerOnly  bool   `json:"manager_only"`
	Subscription bool   `json:"subscription_only"`
	Unsupported  bool   `json:"unsupported"`
	Licensed     *bool  `json:"license_fulfilled"` // nil when the scanner doesn't say
}

// NetworkScan reports whether the template scans network targets this server can check
// against the allowlist. Agent and web application templates target other things.
func (t Template) NetworkScan() bool {
	return !t.IsAgent && !t.IsWAS && !t.Unsupported && (t.Licensed == nil || *t.Licensed)
}

// Templates lists the scan templates.
func (c *Client) Templates(ctx context.Context) ([]Template, error) {
	var out struct {
		Templates []Template `json:"templates"`
	}
	if err := c.Get(ctx, "editor/scan/templates", nil, &out); err != nil {
		return nil, err
	}
	return out.Templates, nil
}

// NewScan is what CreateScan needs.
type NewScan struct {
	TemplateUUID string
	Name         string
	Targets      string
	Description  string
	FolderID     int
}

// CreateScan creates a scan, disabled and unscheduled, and returns its ID. It doesn't
// launch it.
func (c *Client) CreateScan(ctx context.Context, s NewScan) (int, error) {
	settings := map[string]any{
		"name":         s.Name,
		"text_targets": s.Targets,
		"enabled":      false,
		"description":  s.Description,
	}
	if s.FolderID > 0 {
		settings["folder_id"] = s.FolderID
	}
	var out struct {
		Scan struct {
			ID int `json:"id"`
		} `json:"scan"`
	}
	if err := c.Post(ctx, "scans", nil, map[string]any{"uuid": s.TemplateUUID, "settings": settings}, &out); err != nil {
		return 0, err
	}
	if out.Scan.ID == 0 {
		return 0, errors.New("the scanner didn't return the new scan's ID")
	}
	return out.Scan.ID, nil
}

// LaunchScan starts a scan, optionally against altTargets instead of its configured
// targets, and returns the run's UUID.
func (c *Client) LaunchScan(ctx context.Context, scanID int, altTargets []string) (string, error) {
	body := map[string]any{}
	if len(altTargets) > 0 {
		body["alt_targets"] = altTargets
	}
	var out struct {
		ScanUUID string `json:"scan_uuid"`
	}
	if err := c.Post(ctx, fmt.Sprintf("scans/%d/launch", scanID), nil, body, &out); err != nil {
		return "", err
	}
	return out.ScanUUID, nil
}

// ControlScan pauses, resumes or stops a running scan.
func (c *Client) ControlScan(ctx context.Context, scanID int, action string) error {
	switch action {
	case "pause", "resume", "stop":
	default:
		return fmt.Errorf("unknown scan action %q", action)
	}
	return c.Post(ctx, fmt.Sprintf("scans/%d/%s", scanID, action), nil, map[string]any{}, nil)
}

// ScanTargets is what a scan is configured to scan, from GET /editor/scan/{id}.
type ScanTargets struct {
	Text string // the text target list, as configured
	// Unverifiable is set when some targets aren't in Text: an uploaded target file, an
	// asset list or target group, or an agent scan.
	Unverifiable string
	// TextInput is false when the editor has no text target field at all, as for imported
	// scan results, which have no configured targets.
	TextInput bool
	// IsAgent is set for an agent scan, whose agents scan their own hosts whatever its
	// targets say, so alternative targets can't limit it either.
	IsAgent bool
	// Fingerprint identifies the scan's settings as the editor returned them, so a
	// confirmation can be tied to them: any edit changes it.
	Fingerprint string
}

// Targets reads a scan's configured targets. GET /scans/{id} doesn't show them for a scan
// that has never run, so the scan editor is the source.
func (c *Client) Targets(ctx context.Context, scanID int) (*ScanTargets, error) {
	var ed struct {
		IsAgent  bool `json:"is_agent"`
		Settings any  `json:"settings"`
	}
	if err := c.Get(ctx, fmt.Sprintf("editor/scan/%d", scanID), nil, &ed); err != nil {
		return nil, err
	}
	t := &ScanTargets{IsAgent: ed.IsAgent}
	if settings, err := json.Marshal(ed.Settings); err == nil {
		sum := sha256.Sum256(settings)
		t.Fingerprint = hex.EncodeToString(sum[:])
	}
	if ed.IsAgent {
		t.Unverifiable = "it's an agent scan"
	}
	// The editor lists inputs in each settings section, and in the groups and sections
	// nested inside them, so every level is read: a source of targets in a nested group
	// is refused like one at the top.
	var inputs []editorInput
	collectInputs(ed.Settings, &inputs)
	// Report the first source of targets that can't be checked in a stable order.
	slices.SortStableFunc(inputs, func(a, b editorInput) int { return strings.Compare(a.ID, b.ID) })
	for _, in := range inputs {
		switch in.ID {
		case "text_targets":
			t.TextInput = true
			if s, ok := in.Default.(string); ok && strings.TrimSpace(s) != "" {
				if t.Text != "" {
					t.Text += ", "
				}
				t.Text += s
			}
		default:
			// Any other source of targets, including ones Nessus adds later, can't be
			// checked, so it's refused rather than ignored.
			if !targetInput(in.ID) || empty(in.Default) || t.Unverifiable != "" {
				continue
			}
			what, known := map[string]string{
				"file_targets": "an uploaded target file", "asset_lists": "asset lists",
				"target_groups": "target groups", "tag_targets": "tag targets",
			}[in.ID]
			if !known {
				what = "targets from " + in.ID
			}
			t.Unverifiable = "it uses " + what
		}
	}
	return t, nil
}

// editorInput is one input of the scan editor's settings.
type editorInput struct {
	ID      string
	Default any
}

// maxEditorDepth bounds how deep collectInputs looks, against a malformed response.
const maxEditorDepth = 32

// collectInputs appends every input in a scan editor's settings, at any depth: each
// element of every "inputs" list, wherever one appears.
func collectInputs(v any, out *[]editorInput) { collectInputsAt(v, out, 0) }

func collectInputsAt(v any, out *[]editorInput, depth int) {
	if depth > maxEditorDepth {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for key, value := range x {
			if list, ok := value.([]any); ok && key == "inputs" {
				for _, item := range list {
					if m, ok := item.(map[string]any); ok {
						id, _ := m["id"].(string)
						*out = append(*out, editorInput{ID: id, Default: m["default"]})
					}
				}
			}
			collectInputsAt(value, out, depth+1)
		}
	case []any:
		for _, item := range x {
			collectInputsAt(item, out, depth+1)
		}
	}
}

// targetInput reports whether a scan editor input names targets.
func targetInput(id string) bool {
	id = strings.ToLower(id)
	return strings.Contains(id, "target") || strings.Contains(id, "asset")
}

func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}
