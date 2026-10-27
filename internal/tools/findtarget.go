// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package tools

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
	"github.com/lanz/nessus-mcp/internal/safety"
)

const (
	defaultFindScans = 200
	maxFindScans     = 2000
	findWorkers      = 4
)

type findTargetIn struct {
	Target       string `json:"target" jsonschema:"one IP address, CIDR block, address range or host name"`
	IncludeTrash bool   `json:"include_trash,omitempty" jsonschema:"also check scans in the trash"`
	MaxScans     int    `json:"max_scans,omitempty" jsonschema:"check at most this many scans, most recently changed first (default 200, at most 2000)"`
}

type matchedTarget struct {
	Target   string `json:"target"`
	Relation string `json:"relation" jsonschema:"exact, contains (the scan target includes the query), within (it's part of the query), overlaps, possible (same short host name) or possible-mask (a host name with a mask)"`
}

type findMatch struct {
	ScanID   int             `json:"scan_id"`
	Name     string          `json:"name"`
	Status   string          `json:"status"`
	Folder   string          `json:"folder,omitempty"`
	Schedule string          `json:"schedule"`
	Targets  []matchedTarget `json:"targets"`
	Note     string          `json:"note,omitempty"`
}

type findUnchecked struct {
	ScanID int    `json:"scan_id"`
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

type findTargetOut struct {
	Query        string          `json:"query"`
	Kind         string          `json:"kind"`
	ScansTotal   int             `json:"scans_total"`
	ScansChecked int             `json:"scans_checked"`
	Matches      []findMatch     `json:"matches"`
	NotChecked   []findUnchecked `json:"not_checked" jsonschema:"scans that may target it but couldn't be checked, and why"`
	Note         string          `json:"note,omitempty"`
}

// findTarget answers "which scans target X?" from each scan's configured targets.
func (st *scanTools) findTarget(ctx context.Context, _ *mcp.CallToolRequest, in findTargetIn) (*mcp.CallToolResult, findTargetOut, error) {
	raw := strings.TrimSpace(in.Target)
	if len(safety.SplitTargets(raw)) != 1 {
		return nil, findTargetOut{}, errors.New("target must be one IP address, CIDR block, range or host name")
	}
	query := safety.ParseTarget(raw)
	if query.Kind != safety.KindAddress && query.Kind != safety.KindHostname {
		return nil, findTargetOut{}, fmt.Errorf("%q isn't an IP address, CIDR block, range or host name", raw)
	}
	limit := in.MaxScans
	switch {
	case limit == 0:
		limit = defaultFindScans
	case limit < 0 || limit > maxFindScans:
		return nil, findTargetOut{}, fmt.Errorf("max_scans must be between 1 and %d", maxFindScans)
	}
	l, err := st.c.Scans(ctx)
	if err != nil {
		return nil, findTargetOut{}, scannerError(err, "the scan list")
	}
	folders := map[int]nessus.Folder{}
	for _, f := range l.Folders {
		folders[f.ID] = f
	}
	var scans []nessus.ScanSummary
	for _, s := range l.Scans {
		if folders[s.FolderID].Type != "trash" || in.IncludeTrash {
			scans = append(scans, s)
		}
	}
	slices.SortFunc(scans, func(a, b nessus.ScanSummary) int {
		return cmp.Or(cmp.Compare(b.LastModification, a.LastModification), cmp.Compare(a.ID, b.ID))
	})
	out := findTargetOut{Query: raw, Kind: query.Kind, ScansTotal: len(scans), Matches: []findMatch{}, NotChecked: []findUnchecked{}}
	if len(scans) > limit {
		out.Note = fmt.Sprintf("Checked the %d most recently changed of %d scans; raise max_scans to check more. ", limit, len(scans))
		scans = scans[:limit]
	}
	out.ScansChecked = len(scans)

	// Each scan's targets are in its editor settings, one request per scan. Imported scan
	// results have no configured targets there, so their results' target list is used.
	targets := make([]*nessus.ScanTargets, len(scans))
	errs := make([]error, len(scans))
	imported := make([]bool, len(scans))
	var wg sync.WaitGroup
	sem := make(chan struct{}, findWorkers)
	for i, s := range scans {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				errs[i] = ctx.Err()
				return
			}
			targets[i], errs[i] = st.c.Targets(ctx, s.ID)
			if errs[i] == nil && !targets[i].TextInput && targets[i].Unverifiable == "" {
				var d *nessus.ScanDetails
				if d, errs[i] = st.c.Scan(ctx, s.ID, 0); errs[i] == nil {
					targets[i].Text, imported[i] = d.Info.Targets, true
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, findTargetOut{}, err
	}

	hostnameScans := 0
	for i, s := range scans {
		if errs[i] != nil {
			out.NotChecked = append(out.NotChecked, findUnchecked{s.ID, s.Name, "its settings couldn't be read: " + scannerError(errs[i], "its settings").Error()})
			continue
		}
		var hits []matchedTarget
		var hostnames, masks, link6, unparsed []string
		for _, entry := range safety.SplitTargets(targets[i].Text) {
			t := safety.ParseTarget(entry)
			if rel := safety.Match(query, t); rel != "" {
				if t.Approximate {
					rel += " (approximate: a very large octet range, matched by its bounds)"
				}
				hits = append(hits, matchedTarget{Target: entry, Relation: rel})
				continue
			}
			switch t.Kind {
			case safety.KindHostname:
				hostnames = append(hostnames, entry)
			case safety.KindHostnameMask:
				masks = append(masks, entry)
			case safety.KindLink6:
				link6 = append(link6, entry)
			case safety.KindUnknown:
				unparsed = append(unparsed, entry)
			}
		}
		if len(hits) > 0 {
			m := findMatch{ScanID: s.ID, Name: s.Name, Status: s.Status, Folder: folders[s.FolderID].Name, Schedule: schedule(s), Targets: hits}
			switch {
			case imported[i]:
				m.Note = "Imported scan results: these are the targets of the scan that produced them, which this scanner doesn't run."
			case targets[i].Unverifiable != "":
				m.Note = "Also has targets that weren't checked: " + targets[i].Unverifiable + "."
			}
			out.Matches = append(out.Matches, m)
			continue
		}
		var why []string
		if targets[i].Unverifiable != "" {
			why = append(why, targets[i].Unverifiable)
		}
		if query.Kind == safety.KindAddress && len(hostnames) > 0 {
			why = append(why, "it targets host names, which aren't resolved: "+listSome(hostnames))
			hostnameScans++
		}
		if query.Kind == safety.KindAddress && len(masks) > 0 {
			why = append(why, "it targets host names with a mask, whose networks depend on DNS: "+listSome(masks))
		}
		if len(link6) > 0 {
			why = append(why, "it discovers IPv6 link-local hosts (link6)")
		}
		if len(unparsed) > 0 {
			why = append(why, "it has targets that couldn't be parsed: "+listSome(unparsed))
		}
		if len(why) > 0 {
			out.NotChecked = append(out.NotChecked, findUnchecked{s.ID, s.Name, strings.Join(why, "; ")})
		}
	}
	if query.Kind == safety.KindHostname {
		out.Note += "Host names match only targets written as host names; nothing is resolved. Search for the host's IP address too."
	} else if hostnameScans > 0 {
		out.Note += "Addresses match only targets written as addresses; nothing is resolved. Search for the host's name too."
	}
	out.Note = strings.TrimSpace(out.Note)
	return nil, out, nil
}

func listSome(items []string) string {
	if len(items) > 5 {
		return strings.Join(items[:5], ", ") + fmt.Sprintf(" and %d more", len(items)-5)
	}
	return strings.Join(items, ", ")
}
