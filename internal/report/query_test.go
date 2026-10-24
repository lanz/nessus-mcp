// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"testing"
	"time"
)

func TestSummarize(t *testing.T) {
	s := parseFile(t, "week1.nessus").Summarize()
	if s.Hosts != 3 || s.Findings != 6 || s.Plugins != 5 || s.CredentialedHost != 1 {
		t.Errorf("summary %+v", s)
	}
	if s.BySeverity != [5]int{1, 1, 2, 1, 1} {
		t.Errorf("by severity %v", s.BySeverity)
	}
	if !s.Start.Equal(time.Unix(1767229100, 0)) || !s.End.Equal(time.Unix(1767230000, 0)) {
		t.Errorf("window %v – %v", s.Start, s.End)
	}
}

func TestTopPluginsAndHosts(t *testing.T) {
	rep := parseFile(t, "week1.nessus")
	top := rep.TopPlugins(Low, 10)
	if len(top) != 4 || top[0].Plugin.ID != 200001 || top[0].Max != Critical {
		t.Fatalf("top = %+v", top)
	}
	if ssh := top[2]; ssh.Plugin.ID != 200002 || ssh.Hosts != 2 {
		t.Errorf("ssh plugin = %+v", ssh)
	}
	if got := rep.TopPlugins(Low, 2); len(got) != 2 {
		t.Errorf("limit: got %d", len(got))
	}
	if ranked := rep.RankedHosts(); ranked[0] != 0 || ranked[1] != 1 || ranked[2] != 2 {
		t.Errorf("ranked %v", ranked)
	}
}

func TestFind(t *testing.T) {
	rep := parseFile(t, "week1.nessus")
	cases := []struct {
		name string
		f    Filter
		want int
	}{
		{"all", Filter{}, 6},
		{"low and up", Filter{MinSeverity: Low}, 5},
		{"high and up", Filter{MinSeverity: High}, 2},
		{"host by FQDN", Filter{Host: "WEB01"}, 3},
		{"host by NetBIOS", Filter{Host: "filesrv"}, 2},
		{"plugin", Filter{PluginID: 200002}, 2},
		{"CVE", Filter{CVE: "cve-2026-0002"}, 1},
		{"port", Filter{Port: 22}, 2},
		{"port 0 only", Filter{Port: -1}, 1},
		{"family", Filter{Family: "web"}, 2},
		{"text", Filter{Text: "smb"}, 1},
		{"no match", Filter{CVE: "CVE-1999-0001"}, 0},
	}
	for _, c := range cases {
		if got := rep.Find(c.f); len(got) != c.want {
			t.Errorf("%s: %d findings, want %d", c.name, len(got), c.want)
		}
	}
	if got := rep.Find(Filter{MinSeverity: Low}); got[0].Severity != Critical || got[len(got)-1].Severity != Low {
		t.Errorf("not sorted by severity: %+v", got)
	}
}

func TestCompare(t *testing.T) {
	c := Compare(parseFile(t, "week1.nessus"), parseFile(t, "week2.nessus"), Low)
	if len(c.New) != 1 || c.New[0].PluginID != 200005 {
		t.Errorf("new = %+v", c.New)
	}
	if len(c.Fixed) != 1 || c.Fixed[0].PluginID != 200001 {
		t.Errorf("fixed = %+v", c.Fixed)
	}
	if c.Unchanged != 1 {
		t.Errorf("unchanged = %d", c.Unchanged)
	}
	// 192.0.2.20 and 198.51.100.5 weren't rescanned, so their findings aren't "fixed".
	if c.NotRescanned != 3 || len(c.OnlyInOld) != 2 {
		t.Errorf("not rescanned %d, only in old %v", c.NotRescanned, c.OnlyInOld)
	}
	if c.OnNewHostsOnly != 1 || len(c.OnlyInNew) != 1 || c.OnlyInNew[0] != "203.0.113.7" {
		t.Errorf("new hosts %v (%d findings)", c.OnlyInNew, c.OnNewHostsOnly)
	}
}
