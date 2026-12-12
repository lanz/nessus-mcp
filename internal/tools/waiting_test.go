// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
)

// downScanner is a scanner that answers 503 until up is set, then as the edition.
func downScanner(t *testing.T, edition string, up *atomic.Bool) *httptest.Server {
	t.Helper()
	props, err := os.ReadFile(filepath.Join("..", "nessus", "testdata", "properties_"+edition+".json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/session":
			_, _ = w.Write([]byte(`{"username":"reader","permissions":128}`))
		case "/server/properties":
			_, _ = w.Write(props)
		case "/server/status":
			_, _ = w.Write([]byte(`{"status":"ready","code":200}`))
		case "/scans":
			_, _ = w.Write([]byte(`{"folders":[],"scans":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// waitingSession connects a client to a server whose scanner didn't answer at startup,
// and counts the tool-list changes it's told about.
func waitingSession(t *testing.T, srv *httptest.Server, writes *Writes) (*Scanner, *mcp.ClientSession, *atomic.Int32) {
	t.Helper()
	c, err := nessus.New(nessus.Config{URL: srv.URL, AccessKey: "a", SecretKey: "b", Insecure: true, Retries: -1})
	if err != nil {
		t.Fatal(err)
	}
	sc := &Scanner{Client: c, Writes: writes}
	if sc.Caps, sc.DetectErr = nessus.Detect(context.Background(), c); sc.DetectErr == nil {
		t.Fatal("the scanner answered at startup")
	}
	ctx := context.Background()
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	RegisterScanner(s, sc)
	RegisterPrompts(s, sc)
	serverT, clientT := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	changes := &atomic.Int32{}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { changes.Add(1) },
	}).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return sc, cs, changes
}

func toolList(t *testing.T, cs *mcp.ClientSession) map[string]string {
	t.Helper()
	res, err := cs.ListTools(context.Background(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, tl := range res.Tools {
		out[tl.Name] = tl.Description
	}
	return out
}

func callText(t *testing.T, cs *mcp.ClientSession, name string) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
	if err != nil {
		return err.Error(), true
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String(), res.IsError
}

// eventually waits for cond, failing after two seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// A scanner that didn't answer at startup gets every tool its settings could allow,
// marked as not available yet; a call checks again, and once the scanner answers, the
// tools become what its license allows and the client is told.
func TestScannerNotReachableYet(t *testing.T) {
	up := &atomic.Bool{}
	srv := downScanner(t, "professional", up)
	sc, cs, changes := waitingSession(t, srv, enabledWrites(t, "192.0.2.0/24"))

	tools := toolList(t, cs)
	for _, name := range scannerToolNames() {
		if name == "scan_export" {
			continue // no export folder
		}
		if !strings.HasPrefix(tools[name], "Not available yet: the scanner at ") {
			t.Errorf("%s: %q", name, tools[name])
		}
	}
	if strings.HasPrefix(tools["server_status"], "Not available") {
		t.Error("server_status is marked")
	}
	if prompts, err := cs.ListPrompts(context.Background(), &mcp.ListPromptsParams{}); err != nil ||
		!slices.ContainsFunc(prompts.Prompts, func(p *mcp.Prompt) bool { return p.Name == "stale-agents" }) {
		t.Errorf("no stale-agents prompt while waiting: %v", err)
	}
	if g := groupNamed(sc.groups(), "scan"); g.Available || !strings.Contains(g.Reason, "hasn't answered") {
		t.Errorf("scan group: %+v", g)
	}

	// Still down: a call says so, and the tools stay.
	if text, isErr := callText(t, cs, "scan_list"); !isErr || !strings.Contains(text, "isn't reachable") || !strings.Contains(text, "VPN") {
		t.Errorf("down: %v %q", isErr, text)
	}
	if !sc.Waiting() || changes.Load() != 0 {
		t.Errorf("waiting %v, changes %d", sc.Waiting(), changes.Load())
	}

	// Up, as Nessus Professional with the scan API: the call works, and the tools
	// Professional doesn't get are removed.
	up.Store(true)
	sc.mu.Lock()
	sc.lastTry = time.Time{} // past the few seconds a failed check stands
	sc.mu.Unlock()
	if text, isErr := callText(t, cs, "scan_list"); isErr {
		t.Fatalf("up: %q", text)
	}
	if sc.Waiting() || sc.Mode() != ModeScanAPI {
		t.Errorf("after answering: waiting %v, mode %s", sc.Waiting(), sc.Mode())
	}
	eventually(t, "the tool-list change", func() bool { return changes.Load() > 0 })
	tools = toolList(t, cs)
	if !strings.HasPrefix(tools["scan_list"], "List the scans") {
		t.Errorf("scan_list after answering: %q", tools["scan_list"])
	}
	for _, name := range slices.Concat(managerToolNames, writeToolNames) {
		if _, ok := tools[name]; ok {
			t.Errorf("%s is still offered on Professional", name)
		}
	}
	if prompts, _ := cs.ListPrompts(context.Background(), &mcp.ListPromptsParams{}); slices.ContainsFunc(prompts.Prompts,
		func(p *mcp.Prompt) bool { return p.Name == "stale-agents" }) {
		t.Error("stale-agents is still offered on Professional")
	}
}

// A failed check stands for a few seconds, so a burst of calls doesn't send a burst of
// requests.
func TestScannerCheckReusesFailure(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	_, cs, _ := waitingSession(t, srv, nil)
	callText(t, cs, "scan_list")
	first := hits.Load()
	for range 3 {
		if text, isErr := callText(t, cs, "scan_list"); !isErr || !strings.Contains(text, "isn't reachable") {
			t.Errorf("%v %q", isErr, text)
		}
	}
	if n := hits.Load() - first; n != 0 {
		t.Errorf("three more calls within a few seconds sent %d requests", n)
	}
}

// Watch checks in the background until the scanner answers; server_status checks too.
func TestScannerWatch(t *testing.T) {
	up := &atomic.Bool{}
	srv := downScanner(t, "manager", up)
	sc, cs, changes := waitingSession(t, srv, enabledWrites(t, "192.0.2.0/24"))
	sc.RetryEvery = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sc.Watch(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	time.Sleep(50 * time.Millisecond)
	if !sc.Waiting() {
		t.Fatal("answered while down")
	}
	up.Store(true)
	eventually(t, "Watch to see the scanner", func() bool { return !sc.Waiting() })
	eventually(t, "the tool-list change", func() bool { return changes.Load() > 0 })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Watch didn't return once the scanner answered")
	}
	tools := toolList(t, cs)
	for _, name := range []string{"agent_list", "scan_create", "scan_list"} {
		if d, ok := tools[name]; !ok || strings.HasPrefix(d, "Not available") {
			t.Errorf("%s on Nessus Manager: %q", name, d)
		}
	}
	if sc.Mode() != ModeManager {
		t.Errorf("mode %s", sc.Mode())
	}
}

func TestStatusAdoptsScanner(t *testing.T) {
	up := &atomic.Bool{}
	srv := downScanner(t, "manager", up)
	sc, cs, _ := waitingSession(t, srv, nil)
	up.Store(true)
	text, isErr := callText(t, cs, "server_status")
	if isErr || !strings.Contains(text, "now available") || !strings.Contains(text, `"mode":"manager"`) {
		t.Errorf("%v %s", isErr, text)
	}
	if sc.Waiting() {
		t.Error("still waiting after server_status saw the scanner")
	}
}

// Keys the scanner rejects aren't something to wait for: no scanner tools are offered.
func TestScannerKeysRejectedNotWaiting(t *testing.T) {
	scanAPI, keysOK := &atomic.Bool{}, &atomic.Bool{}
	scanAPI.Store(true)
	srv := fakeScanner(t, "manager", scanAPI, keysOK)
	c, err := nessus.New(nessus.Config{URL: srv.URL, AccessKey: "a", SecretKey: "b", Insecure: true, Retries: -1})
	if err != nil {
		t.Fatal(err)
	}
	sc := &Scanner{Client: c}
	sc.Caps, sc.DetectErr = nessus.Detect(context.Background(), c)
	if sc.Waiting() {
		t.Fatalf("waiting after %v", sc.DetectErr)
	}
	cs := scannerSession(t, sc)
	if tools := toolList(t, cs); len(tools) != 1 {
		t.Errorf("tools: %v", tools)
	}
}

// A write's confirmation still counts when the scanner answers between the dry run and
// the confirm call, which registers the tools again.
func TestConfirmAcrossScannerAnswering(t *testing.T) {
	ws := newWriteScanner(t, "manager")
	up := &atomic.Bool{}
	target, err := url.Parse(ws.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = ws.srv.Client().Transport
	gate := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(gate.Close)
	sc, cs, _ := waitingSession(t, gate, enabledWrites(t, lab))

	up.Store(true)
	var out writeOut
	if msg := confirmCall(t, cs, "scan_pause", map[string]any{"scan_id": 14}, &out); msg != "" || !out.Done {
		t.Fatalf("pause after the scanner answered: %q %+v", msg, out)
	}
	if sc.Waiting() || len(ws.postsTo("/scans/14/pause")) != 1 {
		t.Errorf("waiting %v, pause requests %d", sc.Waiting(), len(ws.postsTo("/scans/14/pause")))
	}
}

// A problem that time won't fix, such as a certificate that isn't trusted, isn't waited
// for: no tools are marked as not available yet, and the reason says what to fix.
func TestScannerNotWaitingForPermanentErrors(t *testing.T) {
	up := &atomic.Bool{}
	up.Store(true)
	srv := downScanner(t, "manager", up)
	c, err := nessus.New(nessus.Config{URL: srv.URL, AccessKey: "a", SecretKey: "b", Retries: -1}) // verifying TLS
	if err != nil {
		t.Fatal(err)
	}
	sc := &Scanner{Client: c}
	if sc.Caps, sc.DetectErr = nessus.Detect(context.Background(), c); sc.DetectErr == nil || nessus.IsTransient(sc.DetectErr) {
		t.Fatalf("detect: %v", sc.DetectErr)
	}
	if sc.Waiting() {
		t.Error("waiting for a certificate that isn't trusted")
	}
	cs := scannerSession(t, sc)
	if tools := toolList(t, cs); len(tools) != 1 {
		t.Errorf("tools: %v", tools)
	}
	if g := groupNamed(sc.groups(), "scan"); g.Available || !strings.Contains(g.Reason, "can't be used") ||
		!strings.Contains(g.Reason, "isn't trusted") || strings.Contains(g.Reason, "VPN") {
		t.Errorf("scan group: %+v", g)
	}
}

func groupNamed(groups []toolGroup, name string) toolGroup {
	for _, g := range groups {
		if g.Name == name {
			return g
		}
	}
	return toolGroup{}
}
