// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// Summary is a report's overall shape.
type Summary struct {
	Name             string
	Policy           string
	Hosts            int
	CredentialedHost int
	Findings         int
	Plugins          int
	BySeverity       [5]int
	Start, End       time.Time
}

// Summarize counts hosts, findings and severities, and finds the scan window.
func (rep *Report) Summarize() Summary {
	s := Summary{Name: rep.Name, Policy: rep.Policy, Hosts: len(rep.Hosts), Findings: len(rep.Findings), Plugins: len(rep.Plugins)}
	for _, h := range rep.Hosts {
		if h.Credentialed {
			s.CredentialedHost++
		}
		for sev, n := range h.Counts {
			s.BySeverity[sev] += n
		}
		if !h.Start.IsZero() && (s.Start.IsZero() || h.Start.Before(s.Start)) {
			s.Start = h.Start
		}
		if h.End.After(s.End) {
			s.End = h.End
		}
	}
	return s
}

// PluginCount is a plugin and how many findings it produced.
type PluginCount struct {
	Plugin *Plugin
	Hosts  int
	Count  int
	Max    int // highest severity among its findings
}

// TopPlugins ranks plugins at or above minSeverity by severity, then by how many hosts
// they affect.
func (rep *Report) TopPlugins(minSeverity, limit int) []PluginCount {
	type acc struct {
		hosts map[int]bool
		count int
		max   int
	}
	byID := map[int]*acc{}
	for _, f := range rep.Findings {
		if f.Severity < minSeverity {
			continue
		}
		a := byID[f.PluginID]
		if a == nil {
			a = &acc{hosts: map[int]bool{}}
			byID[f.PluginID] = a
		}
		a.hosts[f.Host] = true
		a.count++
		a.max = max(a.max, f.Severity)
	}
	out := make([]PluginCount, 0, len(byID))
	for id, a := range byID {
		out = append(out, PluginCount{Plugin: rep.Plugins[id], Hosts: len(a.hosts), Count: a.count, Max: a.max})
	}
	slices.SortFunc(out, func(a, b PluginCount) int {
		return cmp.Or(cmp.Compare(b.Max, a.Max), cmp.Compare(b.Hosts, a.Hosts), cmp.Compare(a.Plugin.ID, b.Plugin.ID))
	})
	return out[:min(limit, len(out))]
}

// RankedHosts returns host indexes ordered by critical, then high, medium and low counts.
func (rep *Report) RankedHosts() []int {
	idx := make([]int, len(rep.Hosts))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int {
		ca, cb := rep.Hosts[a].Counts, rep.Hosts[b].Counts
		for sev := Critical; sev >= Low; sev-- {
			if c := cmp.Compare(cb[sev], ca[sev]); c != 0 {
				return c
			}
		}
		return 0
	})
	return idx
}

// Filter selects findings. Zero values match everything, except MinSeverity, which is a
// floor.
type Filter struct {
	MinSeverity int
	Host        string // case-insensitive substring of the host name, IP, FQDN or NetBIOS name
	PluginID    int
	CVE         string // exact, case-insensitive
	Port        int    // 0 matches any port; use -1 to match port 0 only
	Family      string // case-insensitive substring
	Text        string // case-insensitive substring of the plugin name or synopsis
}

// Find returns the findings matching f, most severe first.
func (rep *Report) Find(f Filter) []Finding {
	host := strings.ToLower(f.Host)
	family := strings.ToLower(f.Family)
	text := strings.ToLower(f.Text)
	var out []Finding
	for _, fd := range rep.Findings {
		p := rep.Plugins[fd.PluginID]
		h := rep.Hosts[fd.Host]
		switch {
		case fd.Severity < f.MinSeverity,
			f.PluginID != 0 && fd.PluginID != f.PluginID,
			f.Port > 0 && fd.Port != f.Port,
			f.Port < 0 && fd.Port != 0,
			host != "" && !containsAny(host, h.Name, h.IP, h.FQDN, h.NetBIOS),
			family != "" && !strings.Contains(strings.ToLower(p.Family), family),
			text != "" && !containsAny(text, p.Name, p.Synopsis),
			f.CVE != "" && !slices.ContainsFunc(p.CVEs, func(c string) bool { return strings.EqualFold(c, f.CVE) }):
			continue
		}
		out = append(out, fd)
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), cmp.Compare(a.Host, b.Host), cmp.Compare(a.PluginID, b.PluginID))
	})
	return out
}

func containsAny(needle string, haystacks ...string) bool {
	for _, h := range haystacks {
		if strings.Contains(strings.ToLower(h), needle) {
			return true
		}
	}
	return false
}

// Key identifies a finding across reports: host name, plugin, port and protocol.
type Key struct {
	Host     string
	PluginID int
	Port     int
	Protocol string
}

// Comparison is the difference between an older and a newer report.
type Comparison struct {
	New       []Key // in the newer report only, on a host both reports scanned
	Fixed     []Key // in the older report only, on a host both reports scanned
	Unchanged int
	// Findings on hosts only one report scanned can't be called new or fixed.
	OnlyInOld      []string // hosts
	OnlyInNew      []string
	NotRescanned   int // findings on hosts the newer report didn't scan
	OnNewHostsOnly int // findings on hosts the older report didn't scan
}

// Compare diffs two reports' findings at or above minSeverity, matching hosts by name.
func Compare(older, newer *Report, minSeverity int) Comparison {
	oldKeys, oldHosts := keys(older, minSeverity)
	newKeys, newHosts := keys(newer, minSeverity)
	var c Comparison
	for k := range newKeys {
		switch {
		case !oldHosts[k.Host]:
			c.OnNewHostsOnly++
		case oldKeys[k]:
			c.Unchanged++
		default:
			c.New = append(c.New, k)
		}
	}
	for k := range oldKeys {
		switch {
		case !newHosts[k.Host]:
			c.NotRescanned++
		case !newKeys[k]:
			c.Fixed = append(c.Fixed, k)
		}
	}
	for h := range oldHosts {
		if !newHosts[h] {
			c.OnlyInOld = append(c.OnlyInOld, h)
		}
	}
	for h := range newHosts {
		if !oldHosts[h] {
			c.OnlyInNew = append(c.OnlyInNew, h)
		}
	}
	byKey := func(a, b Key) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.PluginID, b.PluginID), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol))
	}
	slices.SortFunc(c.New, byKey)
	slices.SortFunc(c.Fixed, byKey)
	slices.Sort(c.OnlyInOld)
	slices.Sort(c.OnlyInNew)
	return c
}

func keys(rep *Report, minSeverity int) (map[Key]bool, map[string]bool) {
	ks := map[Key]bool{}
	hosts := map[string]bool{}
	for _, h := range rep.Hosts {
		hosts[strings.ToLower(h.Name)] = true
	}
	for _, f := range rep.Findings {
		if f.Severity >= minSeverity {
			ks[Key{Host: strings.ToLower(rep.Hosts[f.Host].Name), PluginID: f.PluginID, Port: f.Port, Protocol: f.Protocol}] = true
		}
	}
	return ks, hosts
}
