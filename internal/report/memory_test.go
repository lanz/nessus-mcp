// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"bytes"
	"io"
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

// allocated is how many bytes f allocates.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// Parse notes that there's plugin output without keeping it, so a large output costs
// about what reading the file token by token does. Keeping it as a string too, as
// Parse once did, costs about twice its size more.
//
// The baseline is measured the same way in the same run, so the comparison holds
// under the race detector, which makes every allocation larger.
func TestParseDoesNotKeepPluginOutput(t *testing.T) {
	const n = 32 << 20
	data := bigReport(n)
	baseline := allocated(func() {
		d := newDecoder(bytes.NewReader(data))
		for {
			if _, err := d.Token(); err == io.EOF {
				return
			} else if err != nil {
				t.Error(err)
				return
			}
		}
	})
	var rep *Report
	var err error
	parsed := allocated(func() { rep, err = Parse(bytes.NewReader(data)) })
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || !rep.Findings[0].HasOutput {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	if parsed > baseline+n/2 {
		t.Errorf("Parse allocated %d MiB for %d MiB of plugin output; reading the tokens takes %d MiB",
			parsed>>20, n>>20, baseline>>20)
	}
	// White space alone isn't output.
	rep, err = Parse(strings.NewReader(strings.Replace(string(bigReport(0)), "<plugin_output>", "<plugin_output>\n  ", 1)))
	if err != nil || rep.Findings[0].HasOutput {
		t.Errorf("blank output: %v, %+v", err, rep.Findings)
	}
}
