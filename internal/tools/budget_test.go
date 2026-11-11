// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// One call returns at most maxTotalOutput bytes of plugin output, however many blocks
// there are.
func TestPluginOutputBudget(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><NessusClientData_v2><Report name="r"><ReportHost name="192.0.2.5">`)
	for port := 1; port <= 6; port++ {
		fmt.Fprintf(&b, `<ReportItem port="%d" svc_name="x" protocol="tcp" severity="1" pluginID="10" pluginName="P" pluginFamily="F">`+
			`<plugin_output>%s</plugin_output></ReportItem>`, port, strings.Repeat("y", 300<<10))
	}
	b.WriteString(`</ReportHost></Report></NessusClientData_v2>`)
	path := filepath.Join(t.TempDir(), "big.nessus")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	rf, err := newReportFiles(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, out, err := rf.outputTool(context.Background(), nil, outputIn{Path: path, Host: "192.0.2.5", PluginID: 10, MaxBytes: maxOutput})
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, o := range out.Outputs {
		total += len(o.Text)
		if !o.Truncated {
			t.Errorf("port %d wasn't truncated", o.Port)
		}
	}
	if total > maxTotalOutput || len(out.Outputs) != 4 || out.Omitted != 2 {
		t.Errorf("%d blocks, %d bytes, %d omitted", len(out.Outputs), total, out.Omitted)
	}
}
