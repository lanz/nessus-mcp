// Copyright (C) 2026 Tenable, Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

package server

import (
	"context"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// connect starts the server on an in-memory transport and returns a connected client.
func connect(t *testing.T) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	serverT, clientT := mcp.NewInMemoryTransports()
	ss, err := New().Connect(ctx, serverT, nil)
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
	if init.Instructions == "" {
		t.Error("instructions are empty")
	}
}

func TestListTools(t *testing.T) {
	res, err := connect(t).ListTools(context.Background(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	// No tools yet: the skeleton only proves the server starts and speaks MCP.
	if len(res.Tools) != 0 {
		t.Errorf("got %d tools, want 0", len(res.Tools))
	}
}
