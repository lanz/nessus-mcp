// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/lanz/nessus-mcp/internal/server"
	"github.com/lanz/nessus-mcp/internal/tools"
	"github.com/lanz/nessus-mcp/internal/version"
)

// doctor checks the settings the server would start with, connects to the scanner,
// and says what to fix. It exits with 1 when a check fails. It only reads from the
// scanner; like the server, it creates the audit log when the write tools are on.
func doctor(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(server.Name+" doctor", flag.ContinueOnError)
	prefix := fs.String("env-prefix", "NESSUS", "check the scanner in PREFIX_URL, PREFIX_ACCESS_KEY, and so on")
	profile := fs.String("profile", "", "check this profile from the config file")
	setUsage(fs, stderr, "doctor [-profile NAME | -env-prefix PREFIX]",
		"check the scanner settings, the connection and certificate, the API keys, the license, and the report and "+
			"export folders, and say what to fix. It only reads from the scanner, and exits with 1 when a check fails")
	if err := fs.Parse(args); err != nil {
		return parseExit(err)
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	if !prefixPattern.MatchString(*prefix) {
		fmt.Fprintln(stderr, "doctor: -env-prefix must be upper case letters, digits, and underscores")
		return 2
	}
	s := styleFor(stdout)
	failed := false
	ok := func(format string, a ...any) {
		fmt.Fprintf(stdout, "%s "+format+"\n", append([]any{s.pass("✓")}, a...)...)
	}
	warn := func(format string, a ...any) {
		fmt.Fprintf(stdout, "%s "+format+"\n", append([]any{s.bold("!")}, a...)...)
	}
	bad := func(format string, a ...any) {
		failed = true
		fmt.Fprintf(stdout, "%s "+format+"\n", append([]any{s.fail("✗")}, a...)...)
	}

	fmt.Fprintf(stdout, "%s %s (%s, %s/%s)\n\n", server.Name, version.Get(), runtime.Version(), runtime.GOOS, runtime.GOARCH)

	// This program.
	if bin, err := executable(); err != nil {
		warn("can't find this program's path: %v", err)
	} else if isTemporary(bin) {
		warn("this is a temporary build (go run); MCP clients need an installed binary")
	} else {
		ok("program: %s", bin)
	}

	// The scanner, and where its settings come from.
	var sc *tools.Scanner
	src, err := resolveSource(*prefix, *profile, getenv)
	if err != nil {
		bad("%v", err)
		sc = &tools.Scanner{ConfigErr: err}
	} else {
		sc = connect(ctx, src, io.Discard)
		if sc.Client != nil || sc.ConfigErr != nil {
			ok("settings: %s", src.describe())
		}
		if src.shadowed != "" {
			warn("%s_URL is set, so the %s profile in %s isn't used; an MCP client whose settings set the %s_ "+
				"variables doesn't use it either: remove them to use the profile", src.prefix, src.shadowed, src.shadowedPath, src.prefix)
		}
		checkSettingsFile(src, warn)
		checkScanner(sc, src, ok, warn, bad)
	}

	// The report and export folders.
	reportDirs := filepath.SplitList(src.getenv("NESSUS_MCP_REPORT_DIRS"))
	checkReportDirs(reportDirs, ok, warn, bad)
	sc.ExportDir, sc.ExportErr = tools.ExportDir(src.getenv("NESSUS_MCP_EXPORT_DIR"), reportDirs)
	switch {
	case sc.ExportErr != nil:
		bad("export folder: %v", sc.ExportErr)
	case sc.ExportDir == "":
		warn("no export folder, so scan_export is off: `%s setup` saves one in a profile, or set NESSUS_MCP_EXPORT_DIR or NESSUS_MCP_REPORT_DIRS", server.Name)
	default:
		if err := writable(sc.ExportDir); err != nil {
			bad("export folder %s isn't writable: %v", sc.ExportDir, err)
		} else {
			ok("export folder: %s", sc.ExportDir)
		}
	}

	// The write tools: whether they're on, for which targets, and where that's set.
	sc.Writes = writes(src)
	switch {
	case sc.Writes.Err != nil:
		bad("write tools: %v", sc.Writes.Err)
	case sc.Writes.Enabled:
		where := "the environment"
		if src.profileWrites {
			where = "the " + src.profile + " profile"
		}
		ok("write tools: on (%s), limited to %s; audit log %s", where,
			strings.TrimSpace(src.getenv("NESSUS_MCP_ALLOWED_TARGETS")), sc.Writes.Audit.Path())
	default:
		hint := "`" + server.Name + " setup -allow-writes TARGETS` turns them on"
		if src.profile != "" {
			hint = "`" + server.Name + " setup -profile " + src.profile + " -allow-writes TARGETS` turns them on"
		}
		ok("write tools: off, so the scanner is read-only; %s", hint)
	}

	// What the server would offer, and why, as server_status says.
	fmt.Fprintf(stdout, "\n%s\n", s.heading("Tool groups"))
	writeRows(stdout, s, groupRows(sc.ToolGroups()), s.bold)

	fmt.Fprintln(stdout)
	if failed {
		fmt.Fprintln(stdout, "Fix the ✗ items above, and run doctor again.")
		return 1
	}
	fmt.Fprintln(stdout, "No problems found.")
	return 0
}

// checkScanner reports the scanner's settings, connection, keys, and license.
func checkScanner(sc *tools.Scanner, src source, ok, warn, bad func(string, ...any)) {
	get := func(name string) string { return strings.TrimSpace(src.getenv(src.prefix + "_" + name)) }
	switch {
	case sc.Client == nil && sc.ConfigErr == nil:
		warn("no scanner: %s isn't set, so only the report tools are offered", src.name("URL"))
		warn("save a scanner's settings with `%s setup`, so every MCP client finds them%s", server.Name, setupHint())
		return
	case sc.ConfigErr != nil:
		bad("%v", sc.ConfigErr)
		return
	}
	ok("scanner: %s", sc.Client.Host())
	if v, _ := strconv.ParseBool(get("INSECURE")); v {
		warn("TLS certificate verification is off (%s); set %s instead", src.name("INSECURE"), src.name("CA_BUNDLE"))
	} else if ca := get("CA_BUNDLE"); ca != "" {
		ok("trusting the CA certificates in %s", ca)
	}
	if sc.Caps == nil {
		bad("%v", sc.DetectErr)
		return
	}
	c := sc.Caps
	ok("connected: %s %s, as %s (%s)", c.Product, c.Version, c.User, c.Role)
	if c.Ready {
		ok("plugins loaded: %s", orUnknown(c.PluginSet))
	} else {
		warn("the scanner hasn't finished loading its plugins; scan and plugin tools may fail until it has")
	}
	ok("mode %s (%s license)", sc.Mode(), c.Edition)
}

// groupRows lists the tool groups, ✓ for offered and - for not, with groups that share
// a reason on one row, so one problem isn't repeated for every group.
func groupRows(groups []tools.ToolGroup) []helpRow {
	var rows []helpRow
	var reasons []string
	for _, g := range groups {
		mark := "-"
		if g.Available {
			mark = "✓"
		}
		if i := slices.Index(reasons, mark+g.Reason); i >= 0 {
			rows[i].left += ", " + g.Name
			continue
		}
		reasons = append(reasons, mark+g.Reason)
		rows = append(rows, helpRow{mark + " " + g.Name, upperFirst(g.Reason)})
	}
	return rows
}

// checkReportDirs reports whether each report folder can be read.
func checkReportDirs(dirs []string, ok, warn, bad func(string, ...any)) {
	var set []string
	for _, d := range dirs {
		if strings.TrimSpace(d) != "" {
			set = append(set, d)
		}
	}
	if len(set) == 0 {
		warn("no report folders, so the report tools may read any .nessus file: `%s setup` saves them in a profile, or set NESSUS_MCP_REPORT_DIRS", server.Name)
		return
	}
	for _, d := range set {
		info, err := os.Stat(d)
		switch {
		case err != nil:
			bad("report folder %s: %v", d, err)
		case !info.IsDir():
			bad("report folder %s isn't a folder", d)
		default:
			ok("report folder: %s", d)
		}
	}
}

// writable reports whether a file can be created in dir, by creating and removing one.
func writable(dir string) error {
	f, err := os.CreateTemp(dir, ".nessus-mcp-doctor-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

func orUnknown(s string) string {
	if s == "" {
		return "set unknown"
	}
	return s
}

// setupHint explains, on Windows, why variables a Git Bash startup file sets aren't
// seen elsewhere, which is the usual reason a scanner works in one terminal and not
// in an MCP client.
func setupHint() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	return ". Variables set in Git Bash's ~/.bashrc only reach programs started from Git Bash, not cmd, " +
		"PowerShell, or MCP clients; in Git Bash, `" + server.Name + " setup -from-env NESSUS` saves them for every client"
}

// checkSettingsFile warns when the config file other users can read: it holds API keys.
func checkSettingsFile(src source, warn func(string, ...any)) {
	if src.path == "" || runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(src.path)
	if err != nil {
		return
	}
	if info.Mode().Perm()&0o077 != 0 {
		warn("%s can be read by other users (%v), and it holds API keys: run chmod 600 on it", src.path, info.Mode().Perm())
	}
}
