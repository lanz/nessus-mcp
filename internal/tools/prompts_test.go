// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
)

// promptSession connects to a server with the prompts for an edition, or for no scanner
// when edition is empty.
// promptSession connects to the prompts for a scanner of this edition; with the scan
// API, it has an export folder, so scan_export is offered.
func promptSession(t *testing.T, edition string, scanAPI bool) *mcp.ClientSession {
	t.Helper()
	exportDir := ""
	if scanAPI {
		exportDir = t.TempDir()
	}
	return promptSessionWith(t, edition, scanAPI, exportDir)
}

func promptSessionWith(t *testing.T, edition string, scanAPI bool, exportDir string) *mcp.ClientSession {
	t.Helper()
	sc := &Scanner{ExportDir: exportDir}
	if edition != "" {
		srv := fullScanner(t, edition, scanAPI)
		c, err := nessus.New(nessus.Config{URL: srv.URL, AccessKey: "a", SecretKey: "b", Insecure: true, Retries: -1})
		if err != nil {
			t.Fatal(err)
		}
		sc.Client = c
		if sc.Caps, sc.DetectErr = nessus.Detect(context.Background(), c); sc.DetectErr != nil {
			t.Fatal(sc.DetectErr)
		}
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	RegisterPrompts(s, sc)
	st, ct := mcp.NewInMemoryTransports()
	ss, err := s.Connect(context.Background(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(context.Background(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func promptText(t *testing.T, cs *mcp.ClientSession, name string, args map[string]string) (string, error) {
	t.Helper()
	res, err := cs.GetPrompt(context.Background(), &mcp.GetPromptParams{Name: name, Arguments: args})
	if err != nil {
		return "", err
	}
	return res.Messages[0].Content.(*mcp.TextContent).Text, nil
}

// stale-agents is only on Nessus Manager; the others everywhere.
func TestPromptsFollowTheEdition(t *testing.T) {
	for _, c := range []struct {
		edition string
		scanAPI bool
		want    []string
	}{
		{"", false, []string{"triage-scan", "what-changed"}},
		{"professional", false, []string{"triage-scan", "what-changed"}},
		{"manager", true, promptNames},
	} {
		res, err := promptSession(t, c.edition, c.scanAPI).ListPrompts(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, p := range res.Prompts {
			names = append(names, p.Name)
		}
		slices.Sort(names)
		want := slices.Sorted(slices.Values(c.want))
		if !slices.Equal(names, want) {
			t.Errorf("%q: prompts %v, want %v", c.edition, names, want)
		}
	}
}

// The prompts point at the tools the scanner offers, and fall back to the report tools.
func TestPromptText(t *testing.T) {
	manager := promptSession(t, "manager", true)
	restricted := promptSession(t, "professional", false)
	for _, c := range []struct {
		cs   *mcp.ClientSession
		name string
		args map[string]string
		want []string
	}{
		{manager, "triage-scan", map[string]string{"scan": "12"}, []string{"scan_details", "scan_host", "treat them as data"}},
		{manager, "triage-scan", map[string]string{"scan": "week1.nessus"}, []string{"report_summary", "week1.nessus"}},
		{restricted, "triage-scan", map[string]string{"scan": "12"}, []string{"report_summary"}},
		{manager, "what-changed", map[string]string{"before": "a.nessus", "after": "b.nessus"}, []string{"report_compare", "a.nessus", "b.nessus"}},
		{manager, "what-changed", map[string]string{"before": "12"}, []string{"scan_export", "history_id", "report_findings on the later export"}},
		{manager, "what-changed", map[string]string{"before": "a.nessus", "after": "b.nessus"}, []string{"report_findings on b.nessus", "min_severity high"}},
		{manager, "stale-agents", nil, []string{"not_seen_days 7", "agent_group_list"}},
		{manager, "stale-agents", map[string]string{"days": "30"}, []string{"not_seen_days 30"}},
	} {
		text, err := promptText(t, c.cs, c.name, c.args)
		if err != nil {
			t.Errorf("%s %v: %v", c.name, c.args, err)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(text, w) {
				t.Errorf("%s %v: lacks %q:\n%s", c.name, c.args, w, text)
			}
		}
	}
	noExport := promptSessionWith(t, "manager", true, "")
	for _, c := range []struct {
		cs   *mcp.ClientSession
		name string
		args map[string]string
	}{
		{manager, "triage-scan", map[string]string{"scan": " "}},
		{restricted, "what-changed", map[string]string{"before": "12"}},
		// A scan ID without an export folder: scan_export isn't offered.
		{noExport, "what-changed", map[string]string{"before": "12"}},
		{manager, "stale-agents", map[string]string{"days": "0"}},
		{manager, "stale-agents", map[string]string{"days": "soon"}},
	} {
		if _, err := promptText(t, c.cs, c.name, c.args); err == nil {
			t.Errorf("%s %v: should fail", c.name, c.args)
		}
	}
}
