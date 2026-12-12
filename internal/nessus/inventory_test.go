// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package nessus

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
)

// Agents reads every page, and stops at the total the manager reports.
func TestAgentsPages(t *testing.T) {
	const total = agentPage + 7
	var offsets []int
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /scanners/1/agents": authed(func(w http.ResponseWriter, r *http.Request) {
			offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			offsets = append(offsets, offset)
			var agents []map[string]any
			for i := offset; i < min(offset+limit, total); i++ {
				agents = append(agents, map[string]any{"id": i + 1, "name": fmt.Sprintf("agent-%d", i+1), "status": "on"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"agents": agents, "pagination": map[string]any{"total": total}})
		}),
	})
	list, n, err := newClient(t, srv, nil).Agents(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != total || n != total || fmt.Sprint(offsets) != fmt.Sprintf("[0 %d]", agentPage) {
		t.Errorf("read %d of %d agents, offsets %v", len(list), n, offsets)
	}
}

// A manager that reports no total is read until a short page, not just the first page.
func TestAgentsPagesWithoutTotal(t *testing.T) {
	const total = agentPage + 7
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /scanners/1/agents": authed(func(w http.ResponseWriter, r *http.Request) {
			offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			var agents []map[string]any
			for i := offset; i < min(offset+limit, total); i++ {
				agents = append(agents, map[string]any{"id": i + 1, "name": fmt.Sprintf("agent-%d", i+1)})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"agents": agents})
		}),
	})
	list, n, err := newClient(t, srv, nil).Agents(context.Background())
	if err != nil || len(list) != total || n != total {
		t.Errorf("read %d agents, total %d, %v", len(list), n, err)
	}
}

// A manager with no agents returns null for them.
func TestAgentsNone(t *testing.T) {
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /scanners/1/agents": authed(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"safe_mode_agent_count": null, "parent_key": null, "agents": null}`))
		}),
	})
	list, n, err := newClient(t, srv, nil).Agents(context.Background())
	if err != nil || len(list) != 0 || n != 0 {
		t.Errorf("agents = %v, %d, %v", list, n, err)
	}
}

// An agent's groups come as names or as objects with a name.
func TestAgentGroupsDecode(t *testing.T) {
	for in, want := range map[string]string{
		`{"groups": ["a", "b"]}`:               "[a b]",
		`{"groups": [{"name": "a", "id": 1}]}`: "[a]",
		`{"groups": null}`:                     "[]",
		`{}`:                                   "[]",
	} {
		var a Agent
		if err := json.Unmarshal([]byte(in), &a); err != nil || fmt.Sprint([]string(a.Groups)) != want {
			t.Errorf("%s: %v %v", in, a.Groups, err)
		}
	}
	if AgentStatus(" On ") != "online" || AgentStatus("init") != "initializing" || AgentStatus("offline") != "offline" {
		t.Error("AgentStatus")
	}
}
