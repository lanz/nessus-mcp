// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package nessus

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestScanEndpoints(t *testing.T) {
	var historyQuery string
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /scans": fixture("scans.json"),
		"GET /scans/12": func(w http.ResponseWriter, r *http.Request) {
			historyQuery = r.URL.Query().Get("history_id")
			fixture("scan_12.json")(w, r)
		},
		"GET /scans/12/hosts/2":                fixture("host_12_2.json"),
		"GET /scans/12/hosts/2/plugins/200001": fixture("plugin_output_12_2_200001.json"),
		"GET /plugins/plugin/200001":           fixture("plugin_200001.json"),
	})
	c := newClient(t, srv, nil)
	ctx := context.Background()

	l, err := c.Scans(ctx)
	if err != nil || len(l.Scans) != 3 || len(l.Folders) != 3 || l.Scans[1].RRules != nil {
		t.Fatalf("scans = %+v, %v", l, err)
	}
	d, err := c.Scan(ctx, 12, 101)
	if err != nil {
		t.Fatal(err)
	}
	if historyQuery != "101" || d.Info.Name != "Weekly DMZ" || len(d.Hosts) != 2 || len(d.Vulnerabilities) != 3 || len(d.History) != 2 {
		t.Errorf("history %q, details %+v", historyQuery, d.Info)
	}
	// Live scanners send scores as numeric strings, and an imported scan's end time as text.
	if v := d.Vulnerabilities[1].VPR.Ptr(); v == nil || *v != 8.4 || d.Vulnerabilities[0].VPR.Ptr() != nil {
		t.Errorf("vpr = %v %v", v, d.Vulnerabilities[0].VPR.Ptr())
	}
	if d.Info.ScanStart.String() != "2026-01-02T00:00:00Z" || d.Info.ScanEnd.String() != "Fri Jan  2 00:20:00 2026" {
		t.Errorf("times %q, %q", d.Info.ScanStart.String(), d.Info.ScanEnd.String())
	}
	// Policy preferences and license details in info are never decoded.
	if raw, _ := json.Marshal(d); strings.Contains(string(raw), "SHOULD-NEVER-APPEAR") || strings.Contains(string(raw), "********") {
		t.Errorf("scan details kept policy or license values: %s", raw)
	}
	if _, err := c.Scan(ctx, 12, 0); err != nil || historyQuery != "" {
		t.Errorf("latest run: history_id %q, err %v", historyQuery, err)
	}

	h, err := c.HostResults(ctx, 12, 2, 0)
	if err != nil || h.Info.IP != "192.0.2.10" || h.Info.Credentialed != "true" || len(h.Vulnerabilities) != 3 {
		t.Errorf("host = %+v, %v", h, err)
	}
	po, err := c.PluginOutput(ctx, 12, 2, 200001, 0)
	if err != nil || len(po.Outputs) != 2 || po.Info.Description.Attributes.Risk.RiskFactor != "Critical" {
		t.Errorf("plugin output = %+v, %v", po, err)
	}
	if _, ok := po.Outputs[0].Ports["443 / tcp / www"]; !ok {
		t.Errorf("ports = %v", po.Outputs[0].Ports)
	}
	p, err := c.Plugin(ctx, 200001)
	if err != nil || p.Family != "Web Servers" || len(p.Attributes) != 7 {
		t.Errorf("plugin = %+v, %v", p, err)
	}
	if _, err := c.Scan(ctx, 99, 0); err == nil {
		t.Error("unknown scan should be an error")
	}
}

// exportScanner fakes the export flow: POST starts it, status reports the given states in
// order (the last repeats), and the download works once.
func exportScanner(t *testing.T, states []string, statusCode int) (*Client, *atomic.Int32) {
	t.Helper()
	var polls, downloads atomic.Int32
	srv := scanner(t, map[string]http.HandlerFunc{
		"POST /scans/12/export": func(w http.ResponseWriter, r *http.Request) {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["format"] == "" || r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"file": 777, "token": "tok"}`))
		},
		"GET /scans/12/export/777/status": func(w http.ResponseWriter, r *http.Request) {
			n := int(polls.Add(1)) - 1
			if statusCode != 0 {
				w.WriteHeader(statusCode)
				_, _ = w.Write([]byte(`{"error":"The download failed to be prepared.","status":"error"}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"` + states[min(n, len(states)-1)] + `"}`))
		},
		"GET /scans/12/export/777/download": func(w http.ResponseWriter, r *http.Request) {
			if downloads.Add(1) > 1 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = io.WriteString(w, `<?xml version="1.0" ?><NessusClientData_v2></NessusClientData_v2>`)
		},
	})
	return newClient(t, srv, nil), &downloads
}

func TestExportScan(t *testing.T) {
	c, downloads := exportScanner(t, []string{"loading", "loading", "ready"}, 0)
	dir := t.TempDir()
	path, n, err := c.ExportScan(context.Background(), 12, ExportOptions{Dir: dir, HistoryID: 102})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if n != int64(len(data)) || !strings.HasPrefix(string(data), "<?xml") || downloads.Load() != 1 {
		t.Errorf("n %d, data %q, downloads %d", n, data, downloads.Load())
	}
	if filepath.Dir(path) != dir || !strings.HasPrefix(filepath.Base(path), "scan-12-run-102-") || filepath.Ext(path) != ".nessus" {
		t.Errorf("path = %s", path)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v", info.Mode().Perm())
		}
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".export-*"))
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

func TestExportScanFailures(t *testing.T) {
	cases := map[string]struct {
		states []string
		code   int
	}{
		"status error": {states: []string{"loading", "error"}},
		"HTTP 500":     {code: http.StatusInternalServerError},
		"HTTP 404":     {code: http.StatusNotFound},
	}
	for name, tc := range cases {
		c, downloads := exportScanner(t, tc.states, tc.code)
		dir := t.TempDir()
		_, _, err := c.ExportScan(context.Background(), 12, ExportOptions{Dir: dir})
		if !errors.Is(err, ErrExportFailed) {
			t.Errorf("%s: err = %v", name, err)
		}
		if files, _ := os.ReadDir(dir); len(files) != 0 || downloads.Load() != 0 {
			t.Errorf("%s: files %v, downloads %d", name, files, downloads.Load())
		}
	}
}

func TestExportScanTimeout(t *testing.T) {
	c, _ := exportScanner(t, []string{"loading"}, 0)
	c.sleep = sleepCtx
	_, _, err := c.ExportScan(context.Background(), 12, ExportOptions{Dir: t.TempDir(), Timeout: 50 * time.Millisecond, Poll: 5 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "wasn't ready") {
		t.Errorf("err = %v", err)
	}
}

func TestExportScanRejectsFormat(t *testing.T) {
	c, _ := exportScanner(t, []string{"ready"}, 0)
	if _, _, err := c.ExportScan(context.Background(), 12, ExportOptions{Dir: t.TempDir(), Format: "pdf"}); err == nil {
		t.Error("pdf should be rejected")
	}
}

func TestPostIsNeverRetried(t *testing.T) {
	var calls atomic.Int32
	srv := scanner(t, map[string]http.HandlerFunc{
		"POST /scans/12/export": func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		},
	})
	err := newClient(t, srv, nil).Post(context.Background(), "scans/12/export", nil, map[string]string{"format": "nessus"}, nil)
	if err == nil || calls.Load() != 1 {
		t.Errorf("err %v after %d calls", err, calls.Load())
	}
}

func TestDownloadLimit(t *testing.T) {
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /big": func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(make([]byte, 2048)) },
	})
	var sink strings.Builder
	if _, err := newClient(t, srv, nil).Download(context.Background(), "big", &sink, 1024); err == nil {
		t.Error("expected the size limit to apply")
	}
}

func TestFlexibleTypes(t *testing.T) {
	var v struct {
		A, B, C, D, E Score
		T1, T2, T3    Time
	}
	in := `{"A": 8.4, "B": "0.9123", "C": null, "D": "", "E": "n/a", "T1": 1767312000, "T2": "1767312000", "T3": "Fri Jan  2 00:20:00 2026"}`
	if err := json.Unmarshal([]byte(in), &v); err != nil {
		t.Fatal(err)
	}
	if *v.A.Ptr() != 8.4 || *v.B.Ptr() != 0.9123 || v.C.Ptr() != nil || v.D.Ptr() != nil || v.E.Ptr() != nil {
		t.Errorf("scores %v %v %v %v %v", v.A.Ptr(), v.B.Ptr(), v.C.Ptr(), v.D.Ptr(), v.E.Ptr())
	}
	if v.T1.String() != "2026-01-02T00:00:00Z" || v.T2.String() != v.T1.String() || v.T3.String() != "Fri Jan  2 00:20:00 2026" {
		t.Errorf("times %q %q %q", v.T1.String(), v.T2.String(), v.T3.String())
	}
}
