// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package report parses Nessus v2 (.nessus) report files.
//
// Parse streams the file and keeps a compact index: hosts, one entry per finding, and
// each plugin's metadata once. Plugin output, which can be megabytes per finding, isn't
// kept; PluginOutput reads it back from the file on demand. The scan policy's
// preferences, which can include credentials, are skipped entirely.
package report

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ErrNotNessus means the input isn't a Nessus v2 report.
var ErrNotNessus = errors.New("not a Nessus v2 (.nessus) report")

// Severity levels, as in the ReportItem severity attribute.
const (
	Info = iota
	Low
	Medium
	High
	Critical
)

// SeverityNames maps a severity level to its name.
var SeverityNames = [...]string{"info", "low", "medium", "high", "critical"}

// Report is the parsed index of one .nessus file.
type Report struct {
	Name     string
	Policy   string
	Hosts    []Host
	Findings []Finding
	Plugins  map[int]*Plugin
}

// Host is one ReportHost with the host properties worth reporting.
type Host struct {
	Name         string // the ReportHost name: usually the target as scanned
	IP           string
	FQDN         string
	NetBIOS      string
	OS           string
	Credentialed bool
	Start, End   time.Time
	Counts       [5]int // findings per severity level
}

// Finding is one ReportItem: a plugin result on one host and port.
type Finding struct {
	Host      int // index into Report.Hosts
	PluginID  int
	Port      int
	Protocol  string
	Service   string
	Severity  int
	HasOutput bool
}

// Plugin is a plugin's metadata, taken from its first ReportItem in the file.
type Plugin struct {
	ID               int
	Name             string
	Family           string
	Type             string
	RiskFactor       string
	Synopsis         string
	Description      string
	Solution         string
	SeeAlso          []string
	CVEs             []string
	CVSS3            *float64
	CVSS2            *float64
	VPR              *float64
	EPSS             *float64
	ExploitAvailable bool
	CISAKnownExploit string
	Published        string
	PatchPublished   string
}

// itemFields are a ReportItem's attributes and details, without its plugin output.
type itemFields struct {
	Port         int      `xml:"port,attr"`
	Service      string   `xml:"svc_name,attr"`
	Protocol     string   `xml:"protocol,attr"`
	Severity     int      `xml:"severity,attr"`
	PluginID     int      `xml:"pluginID,attr"`
	PluginName   string   `xml:"pluginName,attr"`
	PluginFamily string   `xml:"pluginFamily,attr"`
	Synopsis     string   `xml:"synopsis"`
	Description  string   `xml:"description"`
	Solution     string   `xml:"solution"`
	RiskFactor   string   `xml:"risk_factor"`
	PluginType   string   `xml:"plugin_type"`
	SeeAlso      string   `xml:"see_also"`
	CVEs         []string `xml:"cve"`
	CVSS3        string   `xml:"cvss3_base_score"`
	CVSS2        string   `xml:"cvss_base_score"`
	VPR          string   `xml:"vpr_score"`
	EPSS         string   `xml:"epss_score"`
	Exploit      string   `xml:"exploit_available"`
	CISAKEV      string   `xml:"cisa-known-exploited"`
	Published    string   `xml:"plugin_publication_date"`
	PatchPub     string   `xml:"patch_publication_date"`
}

// reportItem is a ReportItem with its plugin output, for PluginOutput.
type reportItem struct {
	itemFields
	Output *string `xml:"plugin_output"`
}

// itemSummary is a ReportItem for Parse, which only notes whether there's plugin output:
// the output can be very large, and is read back on demand.
type itemSummary struct {
	itemFields
	HasOutput outputFlag `xml:"plugin_output"`
}

// outputFlag records whether an element has any text other than white space, without
// keeping the text.
type outputFlag bool

func (o *outputFlag) UnmarshalXML(d *xml.Decoder, _ xml.StartElement) error {
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				*o = true
			}
		case xml.StartElement:
			if err := d.Skip(); err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		}
	}
}

type hostProperties struct {
	Tags []struct {
		Name  string `xml:"name,attr"`
		Value string `xml:",chardata"`
	} `xml:"tag"`
}

// Parse reads a .nessus file.
func Parse(r io.Reader) (*Report, error) {
	d := newDecoder(r)
	rep := &Report{Plugins: map[int]*Plugin{}}
	host := -1
	if err := expectRoot(d); err != nil {
		return nil, err
	}
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return rep, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading report: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "Preferences", "FamilySelection", "IndividualPluginSelection":
			// Scan policy settings, which can include credentials. Never parsed.
			err = d.Skip()
		case "policyName":
			var name string
			err = d.DecodeElement(&name, &se)
			rep.Policy = strings.TrimSpace(name)
		case "Report":
			rep.Name = attr(se, "name")
		case "ReportHost":
			rep.Hosts = append(rep.Hosts, Host{Name: attr(se, "name")})
			host = len(rep.Hosts) - 1
		case "HostProperties":
			var hp hostProperties
			if err = d.DecodeElement(&hp, &se); err == nil && host >= 0 {
				applyHostProperties(&rep.Hosts[host], hp)
			}
		case "ReportItem":
			var it itemSummary
			if err = d.DecodeElement(&it, &se); err == nil && host >= 0 {
				rep.add(host, &it)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("reading report: %w", err)
		}
	}
}

func (rep *Report) add(host int, it *itemSummary) {
	sev := min(max(it.Severity, Info), Critical)
	rep.Findings = append(rep.Findings, Finding{
		Host:      host,
		PluginID:  it.PluginID,
		Port:      it.Port,
		Protocol:  it.Protocol,
		Service:   it.Service,
		Severity:  sev,
		HasOutput: bool(it.HasOutput),
	})
	rep.Hosts[host].Counts[sev]++
	if _, seen := rep.Plugins[it.PluginID]; seen {
		return
	}
	rep.Plugins[it.PluginID] = &Plugin{
		ID:               it.PluginID,
		Name:             it.PluginName,
		Family:           it.PluginFamily,
		Type:             strings.TrimSpace(it.PluginType),
		RiskFactor:       strings.TrimSpace(it.RiskFactor),
		Synopsis:         strings.TrimSpace(it.Synopsis),
		Description:      strings.TrimSpace(it.Description),
		Solution:         strings.TrimSpace(it.Solution),
		SeeAlso:          strings.Fields(it.SeeAlso),
		CVEs:             trimAll(it.CVEs),
		CVSS3:            number(it.CVSS3),
		CVSS2:            number(it.CVSS2),
		VPR:              number(it.VPR),
		EPSS:             number(it.EPSS),
		ExploitAvailable: strings.EqualFold(strings.TrimSpace(it.Exploit), "true"),
		CISAKnownExploit: strings.TrimSpace(it.CISAKEV),
		Published:        strings.TrimSpace(it.Published),
		PatchPublished:   strings.TrimSpace(it.PatchPub),
	}
}

func applyHostProperties(h *Host, hp hostProperties) {
	for _, t := range hp.Tags {
		v := strings.TrimSpace(t.Value)
		switch t.Name {
		case "host-ip":
			h.IP = v
		case "host-fqdn":
			h.FQDN = v
		case "netbios-name":
			h.NetBIOS = v
		case "operating-system":
			h.OS = strings.SplitN(v, "\n", 2)[0] // several guesses are newline-separated
		case "Credentialed_Scan":
			h.Credentialed = strings.EqualFold(v, "true")
		case "HOST_START_TIMESTAMP":
			h.Start = epoch(v)
		case "HOST_END_TIMESTAMP":
			h.End = epoch(v)
		}
	}
}

// Output is one plugin output block.
type Output struct {
	Port     int
	Protocol string
	Service  string
	Text     string
}

// MaxOutputBlock and MaxOutputKept bound what PluginOutput keeps: each block's text, and
// all of them together. The tools show far less, so nothing they could show is lost.
const (
	MaxOutputBlock = 1 << 20
	MaxOutputKept  = 8 << 20
)

// PluginOutput streams the file again and returns the output of pluginID on the host
// named host, on every port (or only on port, when port >= 0). Each block's text is cut
// to MaxOutputBlock, and blocks past MaxOutputKept in all are left out.
func PluginOutput(r io.Reader, host string, pluginID, port int) ([]Output, error) {
	d := newDecoder(r)
	if err := expectRoot(d); err != nil {
		return nil, err
	}
	var out []Output
	current, kept := "", 0
	want := strconv.Itoa(pluginID)
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading report: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "Policy":
			err = d.Skip()
		case "ReportHost":
			current = attr(se, "name")
		case "ReportItem":
			if current != host || attr(se, "pluginID") != want || (port >= 0 && attr(se, "port") != strconv.Itoa(port)) {
				err = d.Skip()
				break
			}
			if kept >= MaxOutputKept {
				err = d.Skip()
				break
			}
			var it reportItem
			if err = d.DecodeElement(&it, &se); err == nil && it.Output != nil {
				text := *it.Output
				if len(text) > MaxOutputBlock {
					text = text[:MaxOutputBlock]
				}
				kept += len(text)
				out = append(out, Output{Port: it.Port, Protocol: it.Protocol, Service: it.Service, Text: text})
			}
		}
		if err != nil {
			return nil, fmt.Errorf("reading report: %w", err)
		}
	}
}

// MaxTextRun bounds the text between two pieces of markup in a report. encoding/xml
// holds each element's text in memory whole, so one huge element could otherwise run the
// server out of memory; real plugin output is far smaller.
const MaxTextRun = 64 << 20

// ErrTextTooLarge means a report has an element whose text is larger than MaxTextRun.
var ErrTextTooLarge = fmt.Errorf("the report has an element over %d MiB, which is too large to read", MaxTextRun>>20)

// textRunLimiter fails a read once the text since the last < or > passes MaxTextRun.
type textRunLimiter struct {
	r   io.Reader
	run int
}

func (l *textRunLimiter) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	chunk := p[:n]
	if first := bytes.IndexAny(chunk, "<>"); first < 0 {
		l.run += n
	} else {
		l.run += first
		if l.run <= MaxTextRun {
			l.run = n - bytes.LastIndexAny(chunk, "<>") - 1
		}
	}
	if l.run > MaxTextRun {
		return 0, ErrTextTooLarge
	}
	return n, err
}

func newDecoder(r io.Reader) *xml.Decoder {
	d := xml.NewDecoder(&textRunLimiter{r: r})
	d.Strict = true // undefined entities are errors; nothing external is ever fetched
	return d
}

func expectRoot(d *xml.Decoder) error {
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return ErrNotNessus
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrNotNessus, err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Local != "NessusClientData_v2" {
				return ErrNotNessus
			}
			return nil
		}
	}
}

func attr(se xml.StartElement, name string) string {
	for _, a := range se.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func number(s string) *float64 {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return nil
	}
	return &f
}

func epoch(s string) time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}

func trimAll(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
