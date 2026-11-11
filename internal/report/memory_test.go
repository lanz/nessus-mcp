// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
)

// bigReport is a report with one finding whose plugin output is n bytes.
func bigReport(n int) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0"?><NessusClientData_v2><Report name="big"><ReportHost name="192.0.2.5">`)
	b.WriteString(`<ReportItem port="443" svc_name="www" protocol="tcp" severity="2" pluginID="10" pluginName="Big" pluginFamily="General">`)
	b.WriteString(`<plugin_output>`)
	b.WriteString(strings.Repeat("x", n))
	b.WriteString(`</plugin_output></ReportItem></ReportHost></Report></NessusClientData_v2>`)
	return b.Bytes()
}

// Parse notes that there's plugin output without keeping it, so a large output costs
// little more than reading it once.
func TestParseDoesNotKeepPluginOutput(t *testing.T) {
	const n = 32 << 20
	data := bigReport(n)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	rep, err := Parse(bytes.NewReader(data))
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || !rep.Findings[0].HasOutput {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	// Decoding the text as one token is about 2n; keeping it as a string too was
	// several times that.
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 3*n {
		t.Errorf("Parse allocated %d MiB for %d MiB of plugin output", alloc>>20, n>>20)
	}
	// White space alone isn't output.
	rep, err = Parse(strings.NewReader(strings.Replace(string(bigReport(0)), "<plugin_output>", "<plugin_output>\n  ", 1)))
	if err != nil || rep.Findings[0].HasOutput {
		t.Errorf("blank output: %v, %+v", err, rep.Findings)
	}
}
