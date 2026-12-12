// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
	"github.com/lanz/nessus-mcp/internal/safety"
)

type post struct {
	Path string
	Body map[string]any
}

// writeScanner fakes a Nessus Manager with a few scans in different states and records
// every POST it receives.
type writeScanner struct {
	srv   *httptest.Server
	mu    sync.Mutex
	posts []post
}

func newWriteScanner(t *testing.T, edition string) *writeScanner {
	t.Helper()
	props, err := os.ReadFile(filepath.Join("..", "nessus", "testdata", "properties_"+edition+".json"))
	if err != nil {
		t.Fatal(err)
	}
	scans := map[string]string{
		"/scans/12": `{"info": {"name": "Lab sweep", "status": "completed", "targets": "192.0.2.0/28, lab01.example.com"}}`,
		"/scans/13": `{"info": {"name": "Uses a target group", "status": "completed", "targets": ""}}`,
		"/scans/14": `{"info": {"name": "Running", "status": "running", "targets": "192.0.2.5"}}`,
		"/scans/15": `{"info": {"name": "Paused", "status": "paused", "targets": "192.0.2.5"}}`,
		"/scans/16": `{"info": {"name": "Too wide", "status": "completed", "targets": "192.0.2.0/24"}}`,
		"/scans/17": `{"info": {"name": "Paused, uses a file", "status": "paused", "targets": ""}}`,
		"/scans/18": `{"info": {"name": "Agent scan", "status": "empty"}}`,
		"/scans/19": `{"info": {"name": "Never run", "status": "empty"}}`,
		"/scans/20": `{"info": {"name": "Processing results", "status": "processing"}}`,
		// Paused while scanning other targets than it's configured for, as when launched
		// with alt_targets.
		"/scans/21": `{"info": {"name": "Paused, other targets", "status": "paused", "targets": "198.51.100.7"}}`,
	}
	// The scan editor holds the configured targets; /scans/{id} doesn't for a scan that
	// has never run.
	editor := func(targets string, file any, agent bool) string {
		f, _ := json.Marshal(file)
		return `{"is_agent": ` + jsonNumberBool(agent) + `, "settings": {"basic": {"inputs": [
			{"id": "name", "default": "x"}, {"id": "text_targets", "type": "textarea", "default": "` + targets + `"},
			{"id": "file_targets", "type": "file", "default": ` + string(f) + `}]}}}`
	}
	editors := map[string]string{
		"/editor/scan/12": editor("192.0.2.0/28, lab01.example.com", nil, false),
		"/editor/scan/13": editor("", "targets.txt", false),
		"/editor/scan/14": editor("192.0.2.5", nil, false),
		"/editor/scan/15": editor("192.0.2.5", nil, false),
		"/editor/scan/16": editor("192.0.2.0/24", nil, false),
		"/editor/scan/17": editor("192.0.2.5", "more.txt", false),
		"/editor/scan/18": editor("192.0.2.5", nil, true),
		"/editor/scan/19": editor("192.0.2.9", nil, false),
		"/editor/scan/20": editor("192.0.2.9", nil, false),
		"/editor/scan/21": editor("192.0.2.5", nil, false),
	}
	ws := &writeScanner{}
	ws.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var body map[string]any
			data, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(data, &body)
			ws.mu.Lock()
			ws.posts = append(ws.posts, post{Path: r.URL.Path, Body: body})
			ws.mu.Unlock()
			switch {
			case r.URL.Path == "/scans":
				_, _ = w.Write([]byte(`{"scan": {"id": 42, "name": "x"}}`))
			case strings.HasSuffix(r.URL.Path, "/launch"):
				_, _ = w.Write([]byte(`{"scan_uuid": "run-uuid-1"}`))
			default:
				_, _ = w.Write([]byte(`{}`))
			}
			return
		}
		switch r.URL.Path {
		case "/session":
			_, _ = w.Write([]byte(`{"username":"operator","permissions":64}`))
		case "/server/properties":
			_, _ = w.Write(props)
		case "/server/status":
			_, _ = w.Write([]byte(`{"status":"ready"}`))
		case "/editor/scan/templates":
			_, _ = w.Write([]byte(`{"templates": [
				{"uuid": "uuid-basic", "name": "basic", "title": "Basic Network Scan", "is_agent": false, "is_was": false, "unsupported": false, "license_fulfilled": true},
				{"uuid": "uuid-agent", "name": "agent_basic", "title": "Basic Agent Scan", "is_agent": true, "is_was": false, "unsupported": false, "license_fulfilled": true}]}`))
		default:
			if body, ok := editors[r.URL.Path]; ok {
				_, _ = w.Write([]byte(body))
				return
			}
			if body, ok := scans[r.URL.Path]; ok {
				_, _ = w.Write([]byte(body))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ws.srv.Close)
	return ws
}

func (ws *writeScanner) postsTo(path string) []post {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	var out []post
	for _, p := range ws.posts {
		if p.Path == path {
			out = append(out, p)
		}
	}
	return out
}

type writeEnv struct {
	ws    *writeScanner
	cs    *mcp.ClientSession
	audit string
	sc    *Scanner
}

// writeSession connects a client (with an elicitation handler when elicit isn't nil) to a
// server whose write tools are enabled for the given allowlist.
func writeSession(t *testing.T, edition string, writes *Writes, elicit func(*mcp.ElicitRequest) *mcp.ElicitResult, protocol ...string) *writeEnv {
	t.Helper()
	ws := newWriteScanner(t, edition)
	c, err := nessus.New(nessus.Config{URL: ws.srv.URL, AccessKey: "a", SecretKey: "b", Insecure: true, Retries: -1})
	if err != nil {
		t.Fatal(err)
	}
	sc := &Scanner{Client: c, Writes: writes}
	if sc.Caps, sc.DetectErr = nessus.Detect(context.Background(), c); sc.DetectErr != nil {
		t.Fatal(sc.DetectErr)
	}
	ctx := context.Background()
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	RegisterScanner(s, sc)
	serverT, clientT := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	opts := &mcp.ClientOptions{}
	sessionOpts := &mcp.ClientSessionOptions{}
	if len(protocol) > 0 {
		sessionOpts.ProtocolVersion = protocol[0]
	}
	if elicit != nil {
		opts.ElicitationHandler = func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			return elicit(req), nil
		}
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, opts).Connect(ctx, clientT, sessionOpts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	if len(protocol) > 0 && protocol[0] != "" && cs.InitializeResult().ProtocolVersion != protocol[0] {
		t.Fatalf("negotiated %s, want %s", cs.InitializeResult().ProtocolVersion, protocol[0])
	}
	env := &writeEnv{ws: ws, cs: cs, sc: sc}
	if writes != nil && writes.Audit != nil {
		env.audit = writes.Audit.Path()
	}
	return env
}

func enabledWrites(t *testing.T, allow string) *Writes {
	t.Helper()
	a, err := safety.ParseAllowlist(allow)
	if err != nil {
		t.Fatal(err)
	}
	log, err := safety.OpenAuditLog(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	return &Writes{Enabled: true, Allow: a, Audit: log}
}

func auditOutcomes(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var e safety.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e.Tool+":"+e.Outcome)
	}
	return out
}

const lab = "192.0.2.0/28, lab01.example.com"

// confirmCall makes a write call as a client without prompts does: a dry run, then the
// same call with confirm and the dry run's token. It returns the error, if any.
func confirmCall(t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any, out *writeOut) string {
	t.Helper()
	dry := map[string]any{}
	for k, v := range args {
		dry[k] = v
	}
	var plan writeOut
	if msg := call(t, cs, tool, dry, &plan); msg != "" {
		return msg
	}
	if !plan.DryRun || plan.ConfirmToken == "" {
		t.Fatalf("%s %v: no dry run: %+v", tool, args, plan)
	}
	dry["confirm"], dry["confirm_token"] = true, plan.ConfirmToken
	return call(t, cs, tool, dry, out)
}

func TestWriteToolsNeedManagerAndConfig(t *testing.T) {
	cases := []struct {
		name    string
		edition string
		writes  func(*testing.T) *Writes
		offered bool
		reason  string
	}{
		{"manager, enabled", "manager", func(t *testing.T) *Writes { return enabledWrites(t, lab) }, true, "enabled"},
		{"not enabled", "manager", func(*testing.T) *Writes { return nil }, false, "NESSUS_MCP_ENABLE_WRITES"},
		{"config error", "manager", func(*testing.T) *Writes { return &Writes{Enabled: true, Err: errFake} }, false, "fake"},
		{"professional", "professional", func(t *testing.T) *Writes { return enabledWrites(t, lab) }, false, "Nessus Manager"},
	}
	for _, c := range cases {
		env := writeSession(t, c.edition, c.writes(t), nil)
		tools := toolNames(t, env.cs)
		for _, name := range writeToolNames {
			if (tools[name] != nil) != c.offered {
				t.Errorf("%s: %s offered = %v", c.name, name, tools[name] != nil)
			}
		}
		var st statusOut
		call(t, env.cs, "server_status", map[string]any{}, &st)
		if g := group(st, "write"); g.Available != c.offered || !strings.Contains(g.Reason, c.reason) {
			t.Errorf("%s: write group = %+v", c.name, g)
		}
		if c.offered {
			for _, name := range writeToolNames {
				a := tools[name].Annotations
				if a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint != (name == "scan_stop") {
					t.Errorf("%s annotations = %+v", name, a)
				}
			}
		}
	}
}

type fakeErr string

func (e fakeErr) Error() string { return string(e) }

const errFake = fakeErr("fake config problem")

func TestDryRunThenConfirm(t *testing.T) {
	env := writeSession(t, "manager", enabledWrites(t, lab), nil)
	args := map[string]any{"name": "Lab sweep 2", "template": "basic", "targets": "192.0.2.5, lab01.example.com"}
	var out writeOut
	if msg := call(t, env.cs, "scan_create", args, &out); msg != "" {
		t.Fatal(msg)
	}
	if !out.DryRun || out.Done || !strings.Contains(out.Plan, "Basic Network Scan") || len(env.ws.postsTo("/scans")) != 0 {
		t.Fatalf("dry run = %+v, posts %d", out, len(env.ws.postsTo("/scans")))
	}
	token := out.ConfirmToken
	if token == "" {
		t.Fatal("the dry run issued no confirm_token")
	}
	// confirm alone, as on a first call, is only another dry run.
	args["confirm"] = true
	call(t, env.cs, "scan_create", args, &out)
	if out.Done || !out.DryRun || !strings.Contains(out.Message, "confirm_token") || len(env.ws.postsTo("/scans")) != 0 {
		t.Fatalf("confirm without a token = %+v", out)
	}
	// A token for this plan doesn't approve another one.
	other := map[string]any{"name": "Lab sweep 2", "template": "basic", "targets": "192.0.2.6", "confirm": true, "confirm_token": token}
	call(t, env.cs, "scan_create", other, &out)
	if out.Done || len(env.ws.postsTo("/scans")) != 0 {
		t.Fatalf("a token for another plan = %+v", out)
	}
	// It was used up by that attempt, so get a new one and confirm with it.
	delete(args, "confirm")
	call(t, env.cs, "scan_create", args, &out)
	args["confirm"], args["confirm_token"] = true, out.ConfirmToken
	call(t, env.cs, "scan_create", args, &out)
	posts := env.ws.postsTo("/scans")
	if !out.Done || out.ScanID != 42 || len(posts) != 1 {
		t.Fatalf("confirmed = %+v, posts %d", out, len(posts))
	}
	// And it works only once.
	call(t, env.cs, "scan_create", args, &out)
	if out.Done || len(env.ws.postsTo("/scans")) != 1 {
		t.Fatalf("a reused token = %+v", out)
	}
	settings, _ := posts[0].Body["settings"].(map[string]any)
	if posts[0].Body["uuid"] != "uuid-basic" || settings["text_targets"] != "192.0.2.5, lab01.example.com" || settings["enabled"] != false {
		t.Errorf("create body = %+v", posts[0].Body)
	}
	want := "scan_create:dry-run scan_create:dry-run scan_create:dry-run scan_create:dry-run scan_create:attempt scan_create:done scan_create:dry-run"
	if got := strings.Join(auditOutcomes(t, env.audit), " "); got != want {
		t.Errorf("audit = %s", got)
	}
}

func TestElicitation(t *testing.T) {
	// The newest protocol carries the question as an input request; older ones get a
	// direct elicitation from the SDK. Both must behave the same.
	for _, protocol := range []string{"", "2025-11-25", "2025-06-18"} {
		var asked []string
		answer := func(confirm bool, action string) func(*mcp.ElicitRequest) *mcp.ElicitResult {
			return func(req *mcp.ElicitRequest) *mcp.ElicitResult {
				asked = append(asked, req.Params.Message)
				return &mcp.ElicitResult{Action: action, Content: map[string]any{"confirm": confirm}}
			}
		}
		env := writeSession(t, "manager", enabledWrites(t, lab), answer(true, "accept"), protocol)
		var out writeOut
		if msg := call(t, env.cs, "scan_launch", map[string]any{"scan_id": 12}, &out); msg != "" {
			t.Fatalf("protocol %q: accepted launch failed: %s", protocol, msg)
		}
		if !out.Done || out.RunUUID != "run-uuid-1" || len(env.ws.postsTo("/scans/12/launch")) != 1 || len(asked) != 1 || !strings.Contains(asked[0], "192.0.2.0/28") {
			t.Fatalf("protocol %q: accepted launch = %+v, asked %q", protocol, out, asked)
		}
		for _, decline := range []func(*mcp.ElicitRequest) *mcp.ElicitResult{answer(false, "accept"), answer(true, "decline"), answer(true, "cancel")} {
			env := writeSession(t, "manager", enabledWrites(t, lab), decline, protocol)
			// confirm: true doesn't bypass the prompt when the client can show one.
			if msg := call(t, env.cs, "scan_launch", map[string]any{"scan_id": 12, "confirm": true}, &out); msg != "" {
				t.Fatalf("protocol %q: %s", protocol, msg)
			}
			if out.Done || len(env.ws.postsTo("/scans/12/launch")) != 0 || !strings.Contains(out.Message, "declined") {
				t.Errorf("protocol %q: declined launch = %+v", protocol, out)
			}
			if got := auditOutcomes(t, env.audit); len(got) != 1 || got[0] != "scan_launch:declined" {
				t.Errorf("protocol %q: audit = %v", protocol, got)
			}
		}
	}
}

func TestAllowlistRefusals(t *testing.T) {
	env := writeSession(t, "manager", enabledWrites(t, lab), nil)
	cases := []struct {
		tool string
		args map[string]any
		want string
	}{
		{"scan_create", map[string]any{"name": "x", "template": "basic", "targets": "192.0.2.5, 198.51.100.1", "confirm": true}, "198.51.100.1"},
		{"scan_create", map[string]any{"name": "x", "template": "basic", "targets": "0.0.0.0/0", "confirm": true}, "outside the allowlist"},
		{"scan_launch", map[string]any{"scan_id": 16, "confirm": true}, "192.0.2.0/24"},
		{"scan_launch", map[string]any{"scan_id": 12, "alt_targets": []string{"203.0.113.9"}, "confirm": true}, "203.0.113.9"},
		{"scan_launch", map[string]any{"scan_id": 13, "confirm": true}, "uploaded target file"},
		{"scan_launch", map[string]any{"scan_id": 18, "confirm": true}, "agent scan"},
		// alt_targets doesn't limit an agent scan, whose agents scan their own hosts.
		{"scan_launch", map[string]any{"scan_id": 18, "alt_targets": []string{"192.0.2.5"}}, "agent scan"},
		{"scan_launch", map[string]any{"scan_id": 18, "alt_targets": []string{"192.0.2.5"}, "confirm": true}, "agent scan"},
		{"scan_resume", map[string]any{"scan_id": 17, "confirm": true}, "uploaded target file"},
		{"scan_launch", map[string]any{"scan_id": 16, "alt_targets": []string{""}, "confirm": true}, "empty entry"},
		{"scan_launch", map[string]any{"scan_id": 16, "alt_targets": []string{"192.0.2.9", " "}}, "empty entry"},
		{"scan_create", map[string]any{"name": "x", "template": "basic", "targets": " , ", "confirm": true}, "no targets"},
		// Resume checks the paused run's targets too, not only the configured ones.
		{"scan_resume", map[string]any{"scan_id": 21, "confirm": true}, "198.51.100.7"},
		{"scan_resume", map[string]any{"scan_id": 21}, "198.51.100.7"},
	}
	for _, c := range cases {
		if msg := call(t, env.cs, c.tool, c.args, nil); !strings.Contains(msg, c.want) {
			t.Errorf("%s %v: %q, want %q", c.tool, c.args, msg, c.want)
		}
	}
	env.ws.mu.Lock()
	defer env.ws.mu.Unlock()
	if len(env.ws.posts) != 0 {
		t.Errorf("refused calls reached the scanner: %+v", env.ws.posts)
	}
}

func TestAltTargetsInsideAllowlist(t *testing.T) {
	env := writeSession(t, "manager", enabledWrites(t, lab), nil)
	var out writeOut
	confirmCall(t, env.cs, "scan_launch", map[string]any{"scan_id": 16, "alt_targets": []string{"192.0.2.9"}}, &out)
	posts := env.ws.postsTo("/scans/16/launch")
	if !out.Done || len(posts) != 1 {
		t.Fatalf("launch = %+v", out)
	}
	if alt, _ := posts[0].Body["alt_targets"].([]any); len(alt) != 1 || alt[0] != "192.0.2.9" {
		t.Errorf("alt_targets body = %+v", posts[0].Body)
	}
}

func TestScanStateChecks(t *testing.T) {
	env := writeSession(t, "manager", enabledWrites(t, lab), nil)
	for tool, args := range map[string]map[string]any{
		"scan_launch": {"scan_id": 14, "confirm": true}, // already running
		"scan_create": {"name": "", "template": "basic", "targets": "192.0.2.5", "confirm": true},
		"scan_pause":  {"scan_id": 12, "confirm": true}, // completed
		"scan_resume": {"scan_id": 14, "confirm": true}, // running, not paused
		"scan_stop":   {"scan_id": 12, "confirm": true}, // completed
	} {
		if msg := call(t, env.cs, tool, args, nil); msg == "" {
			t.Errorf("%s %v: no error", tool, args)
		}
	}
	var out writeOut
	for tool, scan := range map[string]int{"scan_pause": 14, "scan_resume": 15, "scan_stop": 14} {
		confirmCall(t, env.cs, tool, map[string]any{"scan_id": scan}, &out)
		action := strings.TrimPrefix(tool, "scan_")
		if !out.Done || len(env.ws.postsTo("/scans/"+itoa(scan)+"/"+action)) != 1 {
			t.Errorf("%s = %+v", tool, out)
		}
	}
}

func itoa(n int) string { return strings.TrimSpace(strings.Repeat(" ", 0) + jsonNumber(n)) }

func jsonNumber(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestTemplates(t *testing.T) {
	env := writeSession(t, "manager", enabledWrites(t, lab), nil)
	var list templatesOut
	call(t, env.cs, "scan_templates", map[string]any{}, &list)
	if len(list.Templates) != 2 || !list.Templates[0].NetworkScan || list.Templates[1].NetworkScan {
		t.Errorf("templates = %+v", list)
	}
	for tpl, want := range map[string]string{"agent_basic": "isn't a network scan template", "nope": "no scan template matches"} {
		msg := call(t, env.cs, "scan_create", map[string]any{"name": "x", "template": tpl, "targets": "192.0.2.5", "confirm": true}, nil)
		if !strings.Contains(msg, want) {
			t.Errorf("%s: %q", tpl, msg)
		}
	}
	// Titles and UUIDs work as well as short names.
	var out writeOut
	for _, tpl := range []string{"Basic Network Scan", "uuid-basic"} {
		call(t, env.cs, "scan_create", map[string]any{"name": "x", "template": tpl, "targets": "192.0.2.5"}, &out)
		if !out.DryRun {
			t.Errorf("%s: %+v", tpl, out)
		}
	}
}

func TestAuditFailureBlocksTheAction(t *testing.T) {
	w := enabledWrites(t, lab)
	env := writeSession(t, "manager", w, nil)
	var plan writeOut
	call(t, env.cs, "scan_launch", map[string]any{"scan_id": 12}, &plan)
	// Replace the log file with a directory, so appending fails.
	if err := os.Remove(env.audit); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(env.audit, 0o700); err != nil {
		t.Fatal(err)
	}
	msg := call(t, env.cs, "scan_pause", map[string]any{"scan_id": 14}, nil)
	if !strings.Contains(msg, "audit log") {
		t.Errorf("dry run without an audit log: %q", msg)
	}
	if len(env.ws.postsTo("/scans/14/pause")) != 0 {
		t.Error("a pause was sent although it couldn't be audited")
	}
	// An approved launch isn't sent when its attempt can't be logged.
	msg = call(t, env.cs, "scan_launch", map[string]any{"scan_id": 12, "confirm": true, "confirm_token": plan.ConfirmToken}, nil)
	if !strings.Contains(msg, "nothing was changed") || len(env.ws.postsTo("/scans/12/launch")) != 0 {
		t.Errorf("approved launch without an audit log: %q, posts %d", msg, len(env.ws.postsTo("/scans/12/launch")))
	}
}

func jsonNumberBool(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func TestLaunchNeverRunScanUsesEditorTargets(t *testing.T) {
	// A scan that has never run shows no targets in /scans/{id}; the editor has them.
	env := writeSession(t, "manager", enabledWrites(t, lab), nil)
	var out writeOut
	call(t, env.cs, "scan_launch", map[string]any{"scan_id": 19}, &out)
	if !out.DryRun || !strings.Contains(out.Plan, "192.0.2.9") {
		t.Fatalf("dry run = %+v", out)
	}
	confirmCall(t, env.cs, "scan_launch", map[string]any{"scan_id": 19}, &out)
	if !out.Done || len(env.ws.postsTo("/scans/19/launch")) != 1 {
		t.Errorf("launch = %+v", out)
	}
}

func TestNoRelaunchWhileProcessing(t *testing.T) {
	// Seen live: a run goes through "processing" after it stops or finishes.
	env := writeSession(t, "manager", enabledWrites(t, lab), nil)
	if msg := call(t, env.cs, "scan_launch", map[string]any{"scan_id": 20, "confirm": true}, nil); !strings.Contains(msg, "processing") {
		t.Errorf("launch while processing: %q", msg)
	}
}

// A confirmation covers every argument: changing scan_create's description or folder
// after the dry run needs a new one.
func TestConfirmationCoversEveryArgument(t *testing.T) {
	env := writeSession(t, "manager", enabledWrites(t, lab), nil)
	args := map[string]any{"name": "Lab sweep", "template": "basic", "targets": "192.0.2.5", "description": "weekly"}
	var plan writeOut
	if msg := call(t, env.cs, "scan_create", args, &plan); msg != "" || !plan.DryRun {
		t.Fatalf("dry run: %q %+v", msg, plan)
	}
	if !strings.Contains(plan.Plan, `"weekly"`) {
		t.Errorf("the plan doesn't show the description: %q", plan.Plan)
	}
	for name, change := range map[string]map[string]any{"description": {"description": "daily"}, "folder": {"folder_id": 7}} {
		again := map[string]any{"confirm": true, "confirm_token": plan.ConfirmToken}
		for k, v := range args {
			again[k] = v
		}
		for k, v := range change {
			again[k] = v
		}
		var out writeOut
		if msg := call(t, env.cs, "scan_create", again, &out); msg != "" || out.Done {
			t.Errorf("another %s was created with the old confirmation: %q %+v", name, msg, out)
		}
		// Each attempt used the token up; get a fresh one for the next change.
		if msg := call(t, env.cs, "scan_create", args, &plan); msg != "" {
			t.Fatal(msg)
		}
	}
	if posts := env.ws.postsTo("/scans"); len(posts) != 0 {
		t.Errorf("created: %+v", posts)
	}
}

// Refusals before the confirmation step are recorded in the audit log too.
func TestEarlyRefusalsAreAudited(t *testing.T) {
	env := writeSession(t, "manager", enabledWrites(t, lab), nil)
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"scan_launch", map[string]any{"scan_id": 14}},                              // running
		{"scan_pause", map[string]any{"scan_id": 15}},                               // paused, not running
		{"scan_launch", map[string]any{"scan_id": 12, "alt_targets": []string{""}}}, // an empty entry
		{"scan_create", map[string]any{"name": "x", "template": "agent_basic", "targets": "192.0.2.5"}},
	} {
		if msg := call(t, env.cs, c.tool, c.args, nil); msg == "" {
			t.Errorf("%s %v wasn't refused", c.tool, c.args)
		}
	}
	got := auditOutcomes(t, env.audit)
	want := []string{"scan_launch:refused", "scan_pause:refused", "scan_launch:refused", "scan_create:refused"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("audit log %v, want %v", got, want)
	}
}
