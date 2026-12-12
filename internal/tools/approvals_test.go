// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
	"github.com/lanz/nessus-mcp/internal/safety"
)

func TestApprovals(t *testing.T) {
	a := newApprovals()
	now := time.Unix(1_800_000_000, 0)
	a.now = func() time.Time { return now }
	d := a.digest("scan_launch", 12, "192.0.2.5", "plan", "")
	for _, other := range []string{
		a.digest("scan_stop", 12, "192.0.2.5", "plan", ""),
		a.digest("scan_launch", 13, "192.0.2.5", "plan", ""),
		a.digest("scan_launch", 12, "192.0.2.6", "plan", ""),
		a.digest("scan_launch", 12, "192.0.2.5", "another plan", ""),
		a.digest("scan_launch", 12, "192.0.2.5", "plan", "edited settings"),
		newApprovals().digest("scan_launch", 12, "192.0.2.5", "plan", ""), // another server's key
	} {
		if other == d {
			t.Error("two plans share a digest")
		}
	}

	tok := a.issue(d)
	if a.redeem("nope", d) {
		t.Error("an unknown token was accepted")
	}
	if !a.redeem(tok, d) || a.redeem(tok, d) {
		t.Error("a token should work exactly once")
	}
	tok = a.issue(d)
	if a.redeem(tok, a.digest("scan_launch", 12, "192.0.2.5", "another plan", "")) || a.redeem(tok, d) {
		t.Error("a wrong attempt should use the token up")
	}
	tok = a.issue(d)
	now = now.Add(approvalTTL)
	if a.redeem(tok, d) {
		t.Error("an expired token was accepted")
	}

	// At most maxApprovals are outstanding; the oldest go first.
	first := a.issue(d)
	for range maxApprovals {
		now = now.Add(time.Second)
		a.issue(d)
	}
	if len(a.issued) > maxApprovals || a.redeem(first, d) {
		t.Errorf("%d outstanding; the oldest kept", len(a.issued))
	}
}

// A prompt's answer counts once, and only for the plan it was asked about.
func TestConfirmationIsForThePlanAsked(t *testing.T) {
	wt := &writeTools{approvals: newApprovals()}
	d := wt.approvals.digest("scan_launch", 12, "192.0.2.5", "plan", "")
	answer := func(state string) *mcp.CallToolRequest {
		return &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{
			RequestState:   state,
			InputResponses: mcp.InputResponseMap{confirmInput: &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": true}}},
		}}
	}
	// The question carries a token for the plan, as its request state.
	ask := wt.confirmed(&mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{}}, d, "plan", false, "")
	if ask.proceed {
		t.Fatalf("asked = %+v", ask)
	}
	state := wt.approvals.issue(d)
	if c := wt.confirmed(answer(state), d, "plan", false, ""); !c.proceed {
		t.Errorf("the plan's own answer = %+v", c)
	}
	if c := wt.confirmed(answer(state), d, "plan", false, ""); c.proceed || c.why != "changed" {
		t.Errorf("a replayed answer = %+v", c)
	}
	oldPlan := wt.approvals.issue(wt.approvals.digest("scan_launch", 12, "192.0.2.5", "old plan", ""))
	for _, state := range []string{"", "other", d, oldPlan} {
		if c := wt.confirmed(answer(state), d, "plan", false, ""); c.proceed || c.why != "changed" {
			t.Errorf("state %q = %+v", state, c)
		}
	}
}

// When the record after an action can't be written, the action is reported as done,
// with a warning, rather than as a failure the model might retry.
func TestDoneWarnsWhenTheLogFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	log, err := safety.OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := nessus.New(nessus.Config{URL: "https://scanner.invalid:8834", AccessKey: "a", SecretKey: "b"})
	if err != nil {
		t.Fatal(err)
	}
	wt := &writeTools{c: c, audit: log, approvals: newApprovals()}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	warning, err := wt.done("scan_launch", 12, "192.0.2.5", nil)
	if err != nil || !strings.Contains(warning, "It was done") {
		t.Errorf("done = %q, %v", warning, err)
	}
	// A failed action reports its failure, and that the failure couldn't be recorded.
	failed := context.DeadlineExceeded
	if warning, err := wt.done("scan_launch", 12, "192.0.2.5", failed); !errors.Is(err, failed) || warning != "" ||
		!strings.Contains(err.Error(), "couldn't be recorded") {
		t.Errorf("a failed action = %q, %v", warning, err)
	}
}
