// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
)

// fakeScanner serves the captured properties fixture for an edition. Flip scanAPI off to
// imitate a restricted customer license.
func fakeScanner(t *testing.T, edition string, scanAPI *atomic.Bool, keysOK *atomic.Bool) *httptest.Server {
	t.Helper()
	props, err := os.ReadFile(filepath.Join("..", "nessus", "testdata", "properties_"+edition+".json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !keysOK.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Invalid Credentials"}`))
			return
		}
		switch r.URL.Path {
		case "/session":
			_, _ = w.Write([]byte(`{"username":"reader","permissions":32}`))
		case "/server/properties":
			body := string(props)
			if !scanAPI.Load() {
				body = strings.ReplaceAll(body, `"scan_api": true`, `"scan_api": false`)
			}
			_, _ = w.Write([]byte(body))
		case "/server/status":
			_, _ = w.Write([]byte(`{"status":"ready","code":200}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func scannerSession(t *testing.T, sc *Scanner) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	RegisterScanner(s, sc)
	serverT, clientT := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func connectFake(t *testing.T, srv *httptest.Server) *Scanner {
	t.Helper()
	c, err := nessus.New(nessus.Config{URL: srv.URL, AccessKey: "a", SecretKey: "b", Insecure: true, Retries: -1})
	if err != nil {
		t.Fatal(err)
	}
	sc := &Scanner{Client: c}
	sc.Caps, sc.DetectErr = nessus.Detect(context.Background(), c)
	return sc
}

func status(t *testing.T, sc *Scanner) statusOut {
	t.Helper()
	var out statusOut
	if msg := call(t, scannerSession(t, sc), "server_status", map[string]any{}, &out); msg != "" {
		t.Fatal(msg)
	}
	return out
}

func group(out statusOut, name string) toolGroup {
	for _, g := range out.ToolGroups {
		if g.Name == name {
			return g
		}
	}
	return toolGroup{}
}

func on() *atomic.Bool {
	b := &atomic.Bool{}
	b.Store(true)
	return b
}

func TestStatusOffline(t *testing.T) {
	out := status(t, &Scanner{})
	if out.Configured || out.Mode != ModeOffline || !group(out, "report").Available || group(out, "scanner").Available {
		t.Errorf("offline status = %+v", out)
	}
	if !strings.Contains(group(out, "scanner").Reason, "NESSUS_URL") {
		t.Errorf("reason = %q", group(out, "scanner").Reason)
	}
}

func TestStatusConfigError(t *testing.T) {
	out := status(t, &Scanner{ConfigErr: errors.New("scanner configuration (NESSUS_*): the Nessus URL must use https")})
	if !strings.Contains(out.Error, "https") || group(out, "scanner").Available || out.Mode != ModeUnavailable {
		t.Errorf("status = %+v", out)
	}
}

func TestStatusManager(t *testing.T) {
	out := status(t, connectFake(t, fakeScanner(t, "manager", on(), on())))
	if out.Mode != ModeManager || out.Edition != "manager" || !out.ScanAPI || !out.Ready || out.Role != "standard" {
		t.Errorf("status = %+v", out)
	}
	if !group(out, "scanner").Available || out.Note != "" || out.Error != "" {
		t.Errorf("status = %+v", out)
	}
	for _, f := range []string{"agents", "scan_api"} {
		if !strings.Contains(strings.Join(out.Features, " "), f) {
			t.Errorf("features %v lack %s", out.Features, f)
		}
	}
}

func TestStatusRestrictedLicense(t *testing.T) {
	scanAPI := &atomic.Bool{} // off: a customer Professional license
	out := status(t, connectFake(t, fakeScanner(t, "professional", scanAPI, on())))
	if out.Mode != ModeRestricted || out.ScanAPI {
		t.Errorf("status = %+v", out)
	}
	if g := group(out, "scanner"); g.Available || !strings.Contains(g.Reason, ".nessus") {
		t.Errorf("scanner group = %+v", g)
	}
}

func TestStatusScanAPIOnProfessional(t *testing.T) {
	if out := status(t, connectFake(t, fakeScanner(t, "professional", on(), on()))); out.Mode != ModeScanAPI {
		t.Errorf("mode = %s", out.Mode)
	}
}

func TestStatusKeysRejectedAtStartup(t *testing.T) {
	keys := &atomic.Bool{}
	sc := connectFake(t, fakeScanner(t, "manager", on(), keys))
	if !errors.Is(sc.DetectErr, nessus.ErrKeysRejected) {
		t.Fatalf("detect err = %v", sc.DetectErr)
	}
	out := status(t, sc)
	if !out.Reachable || !strings.Contains(out.Error, "401") || !strings.Contains(group(out, "scanner").Reason, "rejected the API keys") || out.Mode != ModeUnavailable {
		t.Errorf("status = %+v", out)
	}
}

func TestStatusNotesChangesSinceStartup(t *testing.T) {
	scanAPI := on()
	sc := connectFake(t, fakeScanner(t, "manager", scanAPI, on()))
	scanAPI.Store(false) // the license changed after startup
	out := status(t, sc)
	if !strings.Contains(out.Note, "Restart") || out.Mode != ModeManager || out.ScanAPI {
		t.Errorf("status = %+v", out)
	}
}

func TestStatusUnreachable(t *testing.T) {
	srv := fakeScanner(t, "manager", on(), on())
	sc := connectFake(t, srv)
	srv.Close()
	out := status(t, sc)
	if out.Reachable || !strings.Contains(out.Error, "can't reach Nessus") || out.Mode != ModeManager {
		t.Errorf("status = %+v", out)
	}
}
