// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package nessus

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Properties is the subset of GET /server/properties this server reads.
//
// The full response also carries license secrets (activation code, update password and
// others). They're deliberately not decoded, so they can't be logged or returned.
type Properties struct {
	NessusType      string          `json:"nessus_type"`
	ServerVersion   string          `json:"server_version"`
	UIVersion       string          `json:"nessus_ui_version"`
	ServerBuild     string          `json:"server_build"`
	PluginSet       string          `json:"plugin_set"`
	LoadedPluginSet string          `json:"loaded_plugin_set"`
	Platform        string          `json:"platform"`
	IsOffline       bool            `json:"is_offline"`
	FeedError       int             `json:"feed_error"`
	Features        map[string]bool `json:"features"`
	License         *License        `json:"license"` // nil when the request wasn't authenticated
}

// License is the subset of the license object this server reads.
type License struct {
	Type       string `json:"type"` // manager, professional, expert, …
	Name       string `json:"name"`
	Restricted bool   `json:"restricted"`
	Eval       int    `json:"eval"`
	IPs        int    `json:"ips"`
	Agents     int    `json:"agents"`
	Scanners   int    `json:"scanners"`
}

// Status is GET /server/status.
type Status struct {
	Status   string `json:"status"` // "ready" once plugins are loaded
	Progress *int   `json:"progress"`
	Code     int    `json:"code"`
}

// Session is the subset of GET /session this server reads.
type Session struct {
	Username    string `json:"username"`
	Permissions int    `json:"permissions"` // see Role
	Type        string `json:"type"`
}

// Session returns the user the API keys belong to. It's the cheapest call that fails
// with 401 when the keys are wrong; /server/properties quietly answers bad keys with
// its unauthenticated view instead.
func (c *Client) Session(ctx context.Context) (*Session, error) {
	var s Session
	if err := c.Get(ctx, "session", nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Properties returns the scanner's version, edition and license features.
func (c *Client) Properties(ctx context.Context) (*Properties, error) {
	var p Properties
	if err := c.Get(ctx, "server/properties", nil, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// Status returns whether the scanner is ready.
func (c *Client) Status(ctx context.Context) (*Status, error) {
	var s Status
	if err := c.Get(ctx, "server/status", nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Role names a Nessus permission level.
func Role(permissions int) string {
	switch {
	case permissions >= 128:
		return "system administrator"
	case permissions >= 64:
		return "administrator"
	case permissions >= 32:
		return "standard"
	case permissions >= 16:
		return "basic"
	}
	return "read-only"
}

// Capabilities is what the scanner's license allows, as far as this server's tools are
// concerned.
type Capabilities struct {
	Edition   string // license type: manager, professional, expert, …
	Product   string // nessus_type, e.g. "Nessus Manager"
	Version   string // the UI version, e.g. 10.13.0
	PluginSet string
	User      string
	Role      string // the user's role: basic, standard, administrator or system administrator
	// ScanAPI is the license's scan_api feature: listing, reading, exporting and changing
	// scans through the API. Professional and Expert licenses commonly don't include it.
	ScanAPI bool
	Agents  bool // the agents feature (Nessus Manager)
	Ready   bool // plugins are loaded
	// Features lists every enabled license feature, sorted.
	Features []string
}

// IsManager reports whether the scanner is Nessus Manager.
func (c Capabilities) IsManager() bool { return c.Edition == "manager" }

// ErrKeysRejected means the scanner refused the API keys.
var ErrKeysRejected = errors.New("the scanner rejected the API keys (401); keys stop working when they're regenerated in the Nessus UI")

// Detect reads the scanner's edition and license features.
func Detect(ctx context.Context, c *Client) (*Capabilities, error) {
	sess, err := c.Session(ctx)
	if IsUnauthorized(err) {
		return nil, ErrKeysRejected
	}
	if err != nil {
		return nil, err
	}
	props, err := c.Properties(ctx)
	if err != nil {
		return nil, err
	}
	if props.License == nil {
		return nil, fmt.Errorf("the scanner at %s returned no license details, so its edition can't be determined", c.Host())
	}
	caps := &Capabilities{
		Edition:   strings.ToLower(props.License.Type),
		Product:   props.NessusType,
		Version:   props.UIVersion,
		PluginSet: props.LoadedPluginSet,
		User:      sess.Username,
		Role:      Role(sess.Permissions),
		ScanAPI:   props.Features["scan_api"],
		Agents:    props.Features["agents"],
	}
	for name, on := range props.Features {
		if on {
			caps.Features = append(caps.Features, name)
		}
	}
	sort.Strings(caps.Features)
	if st, err := c.Status(ctx); err == nil {
		caps.Ready = st.Status == "ready"
	}
	return caps, nil
}
