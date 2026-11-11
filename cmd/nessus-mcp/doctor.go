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
	setUsage(fs, stderr, "doctor [-env-prefix PREFIX]",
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
		fmt.Fprintf(stdout, "%s "+format+"\n", append([]any{s.accent("✓")}, a...)...)
	}
	warn := func(format string, a ...any) {
		fmt.Fprintf(stdout, "%s "+format+"\n", append([]any{s.bold("!")}, a...)...)
	}
	bad := func(format string, a ...any) {
		failed = true
		fmt.Fprintf(stdout, "%s "+format+"\n", append([]any{s.bold("✗")}, a...)...)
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

	// The scanner.
	sc := connect(ctx, *prefix, getenv, io.Discard)
	checkScanner(sc, *prefix, getenv, ok, warn, bad)

	// The report and export folders.
	reportDirs := filepath.SplitList(getenv("NESSUS_MCP_REPORT_DIRS"))
	checkReportDirs(reportDirs, ok, warn, bad)
	sc.ExportDir, sc.ExportErr = tools.ExportDir(getenv("NESSUS_MCP_EXPORT_DIR"), reportDirs)
	switch {
	case sc.ExportErr != nil:
		bad("export folder: %v", sc.ExportErr)
	case sc.ExportDir == "":
		warn("no export folder, so scan_export is off: set NESSUS_MCP_EXPORT_DIR or NESSUS_MCP_REPORT_DIRS")
	default:
		if err := writable(sc.ExportDir); err != nil {
			bad("export folder %s isn't writable: %v", sc.ExportDir, err)
		} else {
			ok("export folder: %s", sc.ExportDir)
		}
	}

	// The write tools.
	sc.Writes = writes(getenv)
	if sc.Writes.Err != nil {
		bad("write tools: %v", sc.Writes.Err)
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
func checkScanner(sc *tools.Scanner, prefix string, getenv func(string) string, ok, warn, bad func(string, ...any)) {
	switch {
	case sc.Client == nil && sc.ConfigErr == nil:
		warn("no scanner: %s_URL isn't set, so only the report tools are offered", prefix)
		return
	case sc.ConfigErr != nil:
		bad("%v", sc.ConfigErr)
		return
	}
	ok("scanner: %s", sc.Client.Host())
	if v, _ := strconv.ParseBool(strings.TrimSpace(getenv(prefix + "_INSECURE"))); v {
		warn("TLS certificate verification is off (%s_INSECURE); set %s_CA_BUNDLE instead", prefix, prefix)
	} else if ca := strings.TrimSpace(getenv(prefix + "_CA_BUNDLE")); ca != "" {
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
		warn("NESSUS_MCP_REPORT_DIRS isn't set, so the report tools may read any .nessus file; set it to limit them")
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
