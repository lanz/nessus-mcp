// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/lanz/nessus-mcp/internal/server"
)

// The config file holds scanner profiles, so the scanner's settings don't have to be in
// every MCP client's settings, or in a shell's startup file, which only programs started
// from that shell see. `nessus-mcp setup` writes it.

// Profile is one scanner's settings.
type Profile struct {
	URL       string `json:"url"`
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
	CABundle  string `json:"ca_bundle,omitempty"`
	Insecure  bool   `json:"insecure,omitempty"`
	// EnableWrites offers the write tools (Nessus Manager only), limited to
	// AllowedTargets, which it requires. AuditLog is where they record each action;
	// empty is the default. A profile without EnableWrites leaves the write settings to
	// the environment (NESSUS_MCP_ENABLE_WRITES and so on).
	EnableWrites   bool   `json:"enable_writes,omitempty"`
	AllowedTargets string `json:"allowed_targets,omitempty"`
	AuditLog       string `json:"audit_log,omitempty"`
	// ReportDirs are the folders the report tools may read .nessus files from, separated
	// like PATH, and ExportDir is where scan_export saves scans. Empty leaves them to the
	// environment (NESSUS_MCP_REPORT_DIRS and NESSUS_MCP_EXPORT_DIR).
	ReportDirs string `json:"report_dirs,omitempty"`
	ExportDir  string `json:"export_dir,omitempty"`
}

// Settings is the config file.
type Settings struct {
	// Default is the profile used when none is named.
	Default  string             `json:"default,omitempty"`
	Profiles map[string]Profile `json:"profiles"`
}

// profilePattern is what a profile's name may be.
var profilePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// defaultSettingsPath is where the config file is when NESSUS_MCP_CONFIG doesn't say;
// tests replace it.
var defaultSettingsPath = func() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("there's no user config folder for the config file; set NESSUS_MCP_CONFIG: %w", err)
	}
	return filepath.Join(dir, server.Name, "config.json"), nil
}

// settingsPath returns the config file's path: NESSUS_MCP_CONFIG, or the default.
func settingsPath(getenv func(string) string) (string, error) {
	if p := strings.TrimSpace(getenv("NESSUS_MCP_CONFIG")); p != "" {
		return p, nil
	}
	return defaultSettingsPath()
}

// maxSettingsBytes bounds the config file, which holds a few profiles.
const maxSettingsBytes = 1 << 20

// loadSettings reads the config file. A missing file is empty settings.
func loadSettings(path string) (Settings, error) {
	var s Settings
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return s, err
	}
	defer f.Close()
	dec := json.NewDecoder(&limitedReader{f, maxSettingsBytes})
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	for name := range s.Profiles {
		if !profilePattern.MatchString(name) {
			return s, fmt.Errorf("%s: profile name %q must be lower case letters, digits, hyphens, and underscores", path, name)
		}
	}
	if s.Default != "" {
		if _, ok := s.Profiles[s.Default]; !ok {
			return s, fmt.Errorf("%s: the default profile %q isn't in the file", path, s.Default)
		}
	}
	return s, nil
}

// limitedReader fails reads past n bytes, so an oversized file is an error rather than
// a truncated one that might still parse.
type limitedReader struct {
	f interface{ Read([]byte) (int, error) }
	n int64
}

func (r *limitedReader) Read(p []byte) (int, error) {
	if r.n <= 0 {
		return 0, errors.New("the config file is too large")
	}
	if int64(len(p)) > r.n {
		p = p[:r.n]
	}
	n, err := r.f.Read(p)
	r.n -= int64(n)
	return n, err
}

// saveSettings writes the config file, readable only by its owner, in a folder only its
// owner can open. It replaces the file in one step, so a reader never sees half of it.
func saveSettings(path string, s Settings) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// source is where the scanner's settings come from.
type source struct {
	// getenv reads the settings by their variable names (PREFIX_URL and so on); for a
	// profile, it answers those names from the profile, and the rest from the
	// environment.
	getenv func(string) string
	prefix string
	// profile and path are set when the settings come from the config file.
	profile, path string
	// profileWrites is set when the profile turns the write tools on, so their settings
	// come from it too.
	profileWrites bool
	// shadowed is the config file's default profile, and shadowedPath the file, when
	// the environment's settings are used instead of it.
	shadowed, shadowedPath string
}

// shadowHint explains, after a connection problem, that the settings came from the
// environment rather than the saved default profile, which is easy to miss: an MCP
// client whose settings set NESSUS_URL never uses the profile.
func (s source) shadowHint() string {
	if s.shadowed == "" {
		return ""
	}
	return fmt.Sprintf(". These settings come from %s_URL and the other %s_ variables (in the MCP client's settings, "+
		"or the shell), which take precedence over the %s profile in %s: remove them to use the profile",
		s.prefix, s.prefix, s.shadowed, s.shadowedPath)
}

// writesName says where a write setting comes from, for messages:
// NESSUS_MCP_ALLOWED_TARGETS, or the profile's allowed_targets.
func (s source) writesName(setting string) string {
	if s.profileWrites {
		return fmt.Sprintf("the %s profile's %s", s.profile, strings.ToLower(setting))
	}
	return "NESSUS_MCP_" + setting
}

// name says where a setting comes from, for messages: NESSUS_ACCESS_KEY, or the
// profile's access_key.
func (s source) name(setting string) string {
	if s.profile != "" {
		return fmt.Sprintf("the %s profile's %s", s.profile, strings.ToLower(setting))
	}
	return s.prefix + "_" + setting
}

// describe says where the settings come from, for doctor.
func (s source) describe() string {
	if s.profile != "" {
		return fmt.Sprintf("the %s profile in %s", s.profile, s.path)
	}
	return fmt.Sprintf("the environment (%s_*)", s.prefix)
}

// resolveSource decides where the scanner's settings come from, all from one place,
// never mixed:
//
//  1. a profile named with -profile, or NESSUS_PROFILE;
//  2. the environment, when PREFIX_URL is set;
//  3. otherwise, the config file's default profile (or its only one), for the
//     standard NESSUS prefix.
//
// With none of these, it's the environment, which then has no scanner.
func resolveSource(prefix, profile string, getenv func(string) string) (source, error) {
	env := source{getenv: getenv, prefix: prefix}
	if profile == "" {
		profile = strings.TrimSpace(getenv("NESSUS_PROFILE"))
	}
	if profile == "" && (strings.TrimSpace(getenv(prefix+"_URL")) != "" || prefix != "NESSUS") {
		if prefix == "NESSUS" {
			env.shadowed, env.shadowedPath = defaultProfile(getenv)
		}
		return env, nil
	}
	if profile != "" && !profilePattern.MatchString(profile) {
		return env, fmt.Errorf("profile name %q must be lower case letters, digits, hyphens, and underscores", profile)
	}
	path, err := settingsPath(getenv)
	if err != nil {
		if profile != "" {
			return env, err
		}
		return env, nil
	}
	s, err := loadSettings(path)
	if err != nil {
		return env, err
	}
	switch {
	case profile != "":
	case s.Default != "":
		profile = s.Default
	case len(s.Profiles) == 1:
		for name := range s.Profiles {
			profile = name
		}
	default:
		return env, nil
	}
	p, ok := s.Profiles[profile]
	if !ok {
		if len(s.Profiles) == 0 {
			return env, fmt.Errorf("there's no %s profile: %s has none yet; `%s setup -profile %s` adds it", profile, path, server.Name, profile)
		}
		names := make([]string, 0, len(s.Profiles))
		for n := range s.Profiles {
			names = append(names, n)
		}
		slices.Sort(names)
		return env, fmt.Errorf("there's no %s profile in %s; it has %s", profile, path, strings.Join(names, ", "))
	}
	values := map[string]string{
		prefix + "_URL":        p.URL,
		prefix + "_ACCESS_KEY": p.AccessKey,
		prefix + "_SECRET_KEY": p.SecretKey,
		prefix + "_CA_BUNDLE":  p.CABundle,
		prefix + "_INSECURE":   strconv.FormatBool(p.Insecure),
	}
	// A profile that turns the write tools on supplies all of their settings; one that
	// doesn't leaves them to the environment, as before profiles had them.
	if p.EnableWrites {
		values["NESSUS_MCP_ENABLE_WRITES"] = "true"
		values["NESSUS_MCP_ALLOWED_TARGETS"] = p.AllowedTargets
		values["NESSUS_MCP_AUDIT_LOG"] = p.AuditLog
	}
	// The folders, when the profile sets them; otherwise they come from the environment.
	if p.ReportDirs != "" {
		values["NESSUS_MCP_REPORT_DIRS"] = p.ReportDirs
	}
	if p.ExportDir != "" {
		values["NESSUS_MCP_EXPORT_DIR"] = p.ExportDir
	}
	return source{
		getenv: func(k string) string {
			if v, ok := values[k]; ok {
				return v
			}
			return getenv(k)
		},
		prefix: prefix, profile: profile, path: path, profileWrites: p.EnableWrites,
	}, nil
}

// defaultProfile returns the profile the config file would supply when none is named
// (its default, or its only one), and the file, or "" when there's none or the file
// can't be read.
func defaultProfile(getenv func(string) string) (string, string) {
	path, err := settingsPath(getenv)
	if err != nil {
		return "", ""
	}
	s, err := loadSettings(path)
	if err != nil {
		return "", ""
	}
	if s.Default != "" {
		return s.Default, path
	}
	if len(s.Profiles) == 1 {
		for name := range s.Profiles {
			return name, path
		}
	}
	return "", ""
}
