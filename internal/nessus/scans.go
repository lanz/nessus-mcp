// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package nessus

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Folder is a scan folder.
type Folder struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"` // main, trash or custom
}

// ScanSummary is one entry in GET /scans.
type ScanSummary struct {
	ID               int     `json:"id"`
	Name             string  `json:"name"`
	Status           string  `json:"status"`
	Type             string  `json:"type"`
	FolderID         int     `json:"folder_id"`
	Owner            string  `json:"owner"`
	Enabled          bool    `json:"enabled"`
	RRules           *string `json:"rrules"`
	StartTime        *string `json:"starttime"`
	Timezone         *string `json:"timezone"`
	CreationDate     int64   `json:"creation_date"`
	LastModification int64   `json:"last_modification_date"`
}

// ScanList is GET /scans. Scans is nil, not empty, when there are none.
type ScanList struct {
	Folders []Folder      `json:"folders"`
	Scans   []ScanSummary `json:"scans"`
}

// Scans lists every scan the API user can see.
func (c *Client) Scans(ctx context.Context) (*ScanList, error) {
	var l ScanList
	if err := c.Get(ctx, "scans", nil, &l); err != nil {
		return nil, err
	}
	return &l, nil
}

// ScanInfo is the subset of a scan's info object this server reads.
//
// The full object also holds the scan policy's preferences, including credential
// settings (SNMP community strings come back in plain text), and license details.
// They aren't decoded, so they can't be returned.
type ScanInfo struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Targets     string `json:"targets"`
	Policy      string `json:"policy"`
	ScannerName string `json:"scanner_name"`
	ScanType    string `json:"scan_type"`
	FolderID    int    `json:"folder_id"`
	HostCount   int    `json:"hostcount"`
	ScanStart   Time   `json:"scan_start"`
	ScanEnd     Time   `json:"scan_end"` // text, not Unix seconds, on imported scans
}

// ScanHost is one host in a scan's results, with severity counts.
type ScanHost struct {
	HostID   int    `json:"host_id"`
	Hostname string `json:"hostname"`
	Critical int    `json:"critical"`
	High     int    `json:"high"`
	Medium   int    `json:"medium"`
	Low      int    `json:"low"`
	Info     int    `json:"info"`
	Progress string `json:"progress"`
}

// Vulnerability is a plugin's result rolled up across a scan, or on one host.
type Vulnerability struct {
	PluginID     int    `json:"plugin_id"`
	PluginName   string `json:"plugin_name"`
	PluginFamily string `json:"plugin_family"`
	Severity     int    `json:"severity"`
	Count        int    `json:"count"`
	VPR          Score  `json:"vpr_score"` // sent as a numeric string
	EPSS         Score  `json:"epss_score"`
}

// History is one run of a scan.
type History struct {
	HistoryID        int    `json:"history_id"`
	Status           string `json:"status"`
	Type             string `json:"type"`
	CreationDate     int64  `json:"creation_date"`
	LastModification int64  `json:"last_modification_date"`
	AltTargetsUsed   bool   `json:"alt_targets_used"`
}

// ScanDetails is GET /scans/{id}.
type ScanDetails struct {
	Info            ScanInfo        `json:"info"`
	Hosts           []ScanHost      `json:"hosts"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	History         []History       `json:"history"`
}

func historyQuery(historyID int) url.Values {
	if historyID <= 0 {
		return nil
	}
	return url.Values{"history_id": {strconv.Itoa(historyID)}}
}

// Scan returns a scan's results: the latest run, or historyID when it's positive.
func (c *Client) Scan(ctx context.Context, scanID, historyID int) (*ScanDetails, error) {
	var d ScanDetails
	if err := c.Get(ctx, fmt.Sprintf("scans/%d", scanID), historyQuery(historyID), &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// HostInfo is the subset of a host's info object this server reads.
type HostInfo struct {
	IP           string `json:"host-ip"`
	FQDN         string `json:"host-fqdn"`
	NetBIOS      string `json:"netbios-name"`
	OS           string `json:"operating-system"`
	Start        string `json:"host_start"`
	End          string `json:"host_end"`
	Credentialed string `json:"credentialed_scan"`
}

// HostDetails is GET /scans/{id}/hosts/{host_id}.
type HostDetails struct {
	Info            HostInfo        `json:"info"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

// HostResults returns one host's findings in a scan.
func (c *Client) HostResults(ctx context.Context, scanID, hostID, historyID int) (*HostDetails, error) {
	var d HostDetails
	if err := c.Get(ctx, fmt.Sprintf("scans/%d/hosts/%d", scanID, hostID), historyQuery(historyID), &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// PluginOutputs is GET /scans/{id}/hosts/{host_id}/plugins/{plugin_id}.
type PluginOutputs struct {
	Outputs []struct {
		Output   string                `json:"plugin_output"`
		Ports    map[string][]portHost `json:"ports"` // "443 / tcp / www" → hosts
		Severity int                   `json:"severity"`
	} `json:"outputs"`
	Info struct {
		Description struct {
			Name       string `json:"pluginname"`
			Family     string `json:"pluginfamily"`
			Severity   int    `json:"severity"`
			Attributes struct {
				Synopsis    string  `json:"synopsis"`
				Description string  `json:"description"`
				Solution    *string `json:"solution"`
				Risk        struct {
					RiskFactor string `json:"risk_factor"`
				} `json:"risk_information"`
			} `json:"pluginattributes"`
		} `json:"plugindescription"`
	} `json:"info"`
}

type portHost struct {
	Hostname string `json:"hostname"`
}

// PluginOutput returns one plugin's output on one host.
func (c *Client) PluginOutput(ctx context.Context, scanID, hostID, pluginID, historyID int) (*PluginOutputs, error) {
	var p PluginOutputs
	if err := c.Get(ctx, fmt.Sprintf("scans/%d/hosts/%d/plugins/%d", scanID, hostID, pluginID), historyQuery(historyID), &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// PluginAttribute is one name/value pair from GET /plugins/plugin/{id}.
type PluginAttribute struct {
	Name  string `json:"attribute_name"`
	Value string `json:"attribute_value"`
}

// PluginInfo is GET /plugins/plugin/{id}.
type PluginInfo struct {
	ID         int               `json:"id"`
	Name       string            `json:"name"`
	Family     string            `json:"family_name"`
	Attributes []PluginAttribute `json:"attributes"`
}

// Plugin returns a plugin's metadata from the scanner's plugin feed.
func (c *Client) Plugin(ctx context.Context, pluginID int) (*PluginInfo, error) {
	var p PluginInfo
	if err := c.Get(ctx, fmt.Sprintf("plugins/plugin/%d", pluginID), nil, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// ExportOptions controls ExportScan.
type ExportOptions struct {
	Format    string // nessus (default) or csv
	HistoryID int
	Dir       string        // where to write the file
	Timeout   time.Duration // overall deadline for preparing and downloading; default 10m
	MaxBytes  int64         // largest file to accept; default 4 GB
	Poll      time.Duration // status poll interval; default 2s
}

// ErrExportFailed means the scanner couldn't prepare the export.
var ErrExportFailed = errors.New("the scanner couldn't prepare the export")

// ExportScan asks the scanner to export a scan, waits for it, and streams it to a new
// file in opts.Dir. It returns the file's path and size.
//
// The scanner prepares exports asynchronously. A failed export reports "error" (with
// HTTP 500) and then disappears (404), so both end the wait. The download works once.
func (c *Client) ExportScan(ctx context.Context, scanID int, opts ExportOptions) (string, int64, error) {
	format := opts.Format
	if format == "" {
		format = "nessus"
	}
	if format != "nessus" && format != "csv" {
		return "", 0, errors.New("format must be nessus or csv")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Minute
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 4 << 30
	}
	if opts.Poll <= 0 {
		opts.Poll = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var started struct {
		File  int    `json:"file"`
		Token string `json:"token"`
	}
	if err := c.Post(ctx, fmt.Sprintf("scans/%d/export", scanID), historyQuery(opts.HistoryID), map[string]string{"format": format}, &started); err != nil {
		return "", 0, err
	}
	if started.File == 0 {
		return "", 0, errors.New("the scanner didn't return an export file ID")
	}
	statusPath := fmt.Sprintf("scans/%d/export/%d/status", scanID, started.File)
	for {
		var st struct {
			Status string `json:"status"`
		}
		err := c.Get(ctx, statusPath, nil, &st)
		var apiErr *Error
		switch {
		case errors.As(err, &apiErr) && (apiErr.Status == http.StatusInternalServerError || apiErr.Status == http.StatusNotFound):
			return "", 0, ErrExportFailed
		case err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
			return "", 0, fmt.Errorf("the export wasn't ready within %s", opts.Timeout)
		case err != nil:
			return "", 0, err
		case st.Status == "ready":
		case st.Status == "error":
			return "", 0, ErrExportFailed
		default:
			if err := c.sleep(ctx, opts.Poll); err != nil {
				return "", 0, fmt.Errorf("the export wasn't ready within %s", opts.Timeout)
			}
			continue
		}
		break
	}

	name := fmt.Sprintf("scan-%d", scanID)
	if opts.HistoryID > 0 {
		name += fmt.Sprintf("-run-%d", opts.HistoryID)
	}
	name += "-" + time.Now().UTC().Format("20060102T150405Z")
	tmp, err := os.CreateTemp(opts.Dir, ".export-*.part")
	if err != nil {
		return "", 0, fmt.Errorf("can't write to the export directory: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op once renamed
	_ = tmp.Chmod(0o600)
	n, err := c.Download(ctx, fmt.Sprintf("scans/%d/export/%d/download", scanID, started.File), tmp, opts.MaxBytes)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	final, err := reserve(opts.Dir, name, "."+format)
	if err != nil {
		return "", 0, err
	}
	// The rename replaces only the empty file reserve made.
	if err := os.Rename(tmp.Name(), final); err != nil {
		_ = os.Remove(final)
		return "", 0, fmt.Errorf("can't save the export: %w", err)
	}
	return final, n, nil
}

// reserve creates an empty file named name+ext in dir, or name-2+ext and so on when
// that's taken, so an export never replaces another file.
func reserve(dir, name, ext string) (string, error) {
	for i := 1; i <= 100; i++ {
		p := filepath.Join(dir, name+ext)
		if i > 1 {
			p = filepath.Join(dir, fmt.Sprintf("%s-%d%s", name, i, ext))
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("can't save the export: %w", err)
		}
		_ = f.Close()
		return p, nil
	}
	return "", fmt.Errorf("can't save the export: too many files named %s", name)
}
