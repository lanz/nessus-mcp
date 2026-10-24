// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// connect starts the server on an in-memory transport and returns a connected client.
func connect(t *testing.T) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	serverT, clientT := mcp.NewInMemoryTransports()
	srv, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	ss, err := srv.Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func TestInitialize(t *testing.T) {
	init := connect(t).InitializeResult()
	if init.ServerInfo.Name != Name {
		t.Errorf("server name = %q, want %q", init.ServerInfo.Name, Name)
	}
	if init.ServerInfo.Version == "" {
		t.Error("server version is empty")
	}
	if init.ServerInfo.WebsiteURL != ProjectURL {
		t.Errorf("website = %q, want %q", init.ServerInfo.WebsiteURL, ProjectURL)
	}
	if init.Instructions == "" {
		t.Error("instructions are empty")
	}
}

func TestListTools(t *testing.T) {
	res, err := connect(t).ListTools(context.Background(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("%s: read tools must be marked read-only", tool.Name)
		}
	}
	want := "report_compare report_findings report_hosts report_list report_plugin report_plugin_output report_summary server_status"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("tools = %s\nwant    %s", got, want)
	}
}

func TestBadReportDir(t *testing.T) {
	if _, err := New(Options{ReportDirs: []string{filepath.Join(t.TempDir(), "missing")}}); err == nil {
		t.Error("a missing report directory should be a startup error")
	}
}
