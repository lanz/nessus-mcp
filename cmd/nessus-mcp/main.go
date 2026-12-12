// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

// Command nessus-mcp is an MCP server for a local Tenable Nessus scanner and for
// .nessus report files.
//
// It speaks MCP over stdio, so stdout carries only protocol messages. Diagnostics go to
// stderr. Run "nessus-mcp help" for the commands: setup saves a scanner's settings as a
// profile in the config file, config prints an MCP client's settings, and doctor checks
// the scanner settings and connection.
//
// The scanner's settings come from one place: the profile named with -profile or
// NESSUS_PROFILE; else the environment, when NESSUS_URL is set; else the config file's
// default profile. NESSUS_MCP_CONFIG names the config file.
//
// Environment (the NESSUS prefix can be changed with -env-prefix):
//
//	NESSUS_URL              the scanner, e.g. https://scanner.example.com:8834; unset for
//	                        report tools only
//	NESSUS_ACCESS_KEY       API access key
//	NESSUS_SECRET_KEY       API secret key
//	NESSUS_CA_BUNDLE        PEM file of CA certificates to trust for the scanner
//	NESSUS_INSECURE         "true" to skip certificate verification (not recommended)
//	NESSUS_MCP_REPORT_DIRS  directories (separated like PATH) the report tools may read
//	                        .nessus files from; unset allows any .nessus file
//	NESSUS_MCP_EXPORT_DIR   where scan_export writes files; defaults to the first report
//	                        directory, and must be inside one when they're set
//
// Tools that change the scanner (Nessus Manager only) are off unless a profile turns
// them on (setup -allow-writes TARGETS), or:
//
//	NESSUS_MCP_ENABLE_WRITES     "true"
//	NESSUS_MCP_ALLOWED_TARGETS   the targets they may scan: IPs, CIDR blocks, ranges, host
//	                             names and *.domain wildcards, comma-separated
//	NESSUS_MCP_AUDIT_LOG         where every write attempt is recorded; defaults to
//	                             nessus-mcp/audit.log in the user's config directory
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
	"github.com/lanz/nessus-mcp/internal/safety"
	"github.com/lanz/nessus-mcp/internal/server"
	"github.com/lanz/nessus-mcp/internal/tools"
	"github.com/lanz/nessus-mcp/internal/version"
)

var prefixPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// run dispatches a command. With no command, or only flags, it runs the server, as MCP
// clients start it.
func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd, rest := "serve", args
	if len(args) > 0 {
		switch a := args[0]; {
		case a == "-h" || a == "-help" || a == "--help":
			cmd, rest = "help", nil
		case a != "" && a[0] != '-':
			cmd, rest = a, args[1:]
		}
	}
	switch cmd {
	case "serve":
		return serve(ctx, rest, getenv, stdout, stderr)
	case "setup":
		return setupCmd(ctx, rest, getenv, stdout, stderr)
	case "config":
		return configCmd(rest, getenv, stdout, stderr)
	case "doctor":
		return doctor(ctx, rest, getenv, stdout, stderr)
	case "version":
		if len(rest) > 0 {
			fmt.Fprintf(stderr, "%s version: unexpected argument %q\n", server.Name, rest[0])
			return 2
		}
		fmt.Fprintln(stdout, server.Name, version.Get())
		return 0
	case "help":
		return help(ctx, rest, getenv, stdout, stderr)
	}
	unknownCommand(stderr, cmd)
	return 2
}

// help writes the full help to stdout, or a command's to stderr, as its -h does.
func help(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeHelp(stdout)
		return 0
	}
	switch args[0] {
	case "serve", "setup", "config", "doctor":
		return run([]string{args[0], "-h"}, getenv, stdout, stderr)
	case "version":
		fmt.Fprintf(stdout, "Usage\n  %s version\n\n  Print the version.\n", server.Name)
		return 0
	case "help":
		writeHelp(stdout)
		return 0
	}
	unknownCommand(stderr, args[0])
	return 2
}

// serve runs the MCP server over stdio.
func serve(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(server.Name+" serve", flag.ContinueOnError)
	showVersion := fs.Bool("version", false, "print the version and exit")
	prefix := fs.String("env-prefix", "NESSUS", "the scanner variables' prefix: PREFIX_URL, PREFIX_ACCESS_KEY, and so on")
	profile := fs.String("profile", "", "use this profile from the config file, which `"+server.Name+" setup` writes")
	setUsage(fs, stderr, "serve [-profile NAME | -env-prefix PREFIX]",
		"run the MCP server over stdio, as MCP clients start it. It offers only the tools the scanner's license "+
			"allows, and server_status says which, and why",
		"with no command at all, "+server.Name+" does the same as serve")
	if err := fs.Parse(args); err != nil {
		return parseExit(err)
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s serve: unexpected argument %q\n", server.Name, fs.Arg(0))
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, server.Name, version.Get())
		return 0
	}
	if !prefixPattern.MatchString(*prefix) {
		fmt.Fprintln(stderr, server.Name+": -env-prefix must be upper case letters, digits, and underscores")
		return 2
	}

	// Someone who started the server by hand gets the launch screen instead of the
	// startup lines an MCP client logs.
	byHand := stdinIsTerminal()
	logs := stderr
	if byHand {
		logs = io.Discard
	}
	scanner, src, reportDirs := startScanner(ctx, *prefix, *profile, getenv, logs, stderr)
	if byHand {
		launchScreen(stderr, scanner, src)
	}
	srv, err := server.New(server.Options{ReportDirs: reportDirs, Scanner: scanner})
	if err != nil {
		fmt.Fprintln(stderr, server.Name+":", err)
		return 1
	}
	// A scanner that didn't answer, say before a VPN is up, is checked again in the
	// background, and its tools become usable when it answers.
	scanner.Log = logs
	go scanner.Watch(ctx)
	if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, server.Name+":", err)
		return 1
	}
	return 0
}

// startScanner resolves the scanner's settings, connects to it, and reads the folders and
// write settings, for serve. When the settings can't be resolved, such as a named
// profile that doesn't exist or a config file that can't be read, it connects to no
// scanner and turns no write tools on, rather than falling back to the environment's
// scanner, which isn't the one asked for. The report tools still work, with the
// environment's report folders, and server_status says why the scanner is missing.
func startScanner(ctx context.Context, prefix, profile string, getenv func(string) string, logs, stderr io.Writer) (*tools.Scanner, source, []string) {
	src, err := resolveSource(prefix, profile, getenv)
	// A profile can set the folders; src answers from the environment otherwise.
	reportDirs := filepath.SplitList(src.getenv("NESSUS_MCP_REPORT_DIRS"))
	if err != nil {
		fmt.Fprintln(stderr, server.Name+":", err)
		return &tools.Scanner{ConfigErr: err, Writes: &tools.Writes{}}, src, reportDirs
	}
	scanner := connect(ctx, src, logs)
	scanner.ExportDir, scanner.ExportErr = tools.ExportDir(src.getenv("NESSUS_MCP_EXPORT_DIR"), reportDirs)
	if scanner.ExportErr != nil {
		fmt.Fprintln(stderr, server.Name+":", scanner.ExportErr)
	}
	scanner.Writes = writes(src)
	if scanner.Writes.Err != nil {
		fmt.Fprintln(stderr, server.Name+": writes disabled:", scanner.Writes.Err)
	} else if scanner.Writes.Enabled {
		fmt.Fprintf(logs, "%s: write tools requested; audit log %s\n", server.Name, scanner.Writes.Audit.Path())
	}
	return scanner, src, reportDirs
}

// connect builds the scanner client from its settings (the environment, or a profile)
// and detects what its license allows. Problems are reported by server_status rather
// than stopping the server, so the report tools keep working and the user sees why the
// scanner tools are missing.
func connect(ctx context.Context, src source, stderr io.Writer) *tools.Scanner {
	env := func(name string) string { return strings.TrimSpace(src.getenv(src.prefix + "_" + name)) }
	sc := &tools.Scanner{}
	if env("URL") == "" {
		fmt.Fprintf(stderr, "%s: %s isn't set; only the report tools are available\n", server.Name, src.name("URL"))
		return sc
	}
	insecure := false
	if v := env("INSECURE"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			sc.ConfigErr = fmt.Errorf("%s must be true or false", src.name("INSECURE"))
			return sc
		}
		insecure = b
	}
	client, err := nessus.New(nessus.Config{
		URL:       env("URL"),
		AccessKey: env("ACCESS_KEY"),
		SecretKey: env("SECRET_KEY"),
		CABundle:  env("CA_BUNDLE"),
		Insecure:  insecure,
		UserAgent: fmt.Sprintf("Integration/1.0 (Community; %s; Build/%s)", server.Name, version.Get()),
	})
	if err != nil {
		where := src.prefix + "_*"
		if src.profile != "" {
			where = "the " + src.profile + " profile"
		}
		sc.ConfigErr = fmt.Errorf("scanner configuration (%s): %w%s", where, err, src.shadowHint())
		fmt.Fprintf(stderr, "%s: %v\n", server.Name, sc.ConfigErr)
		return sc
	}
	if insecure {
		fmt.Fprintf(stderr, "%s: warning: TLS certificate verification is off (%s)\n", server.Name, src.name("INSECURE"))
	}
	sc.Client = client
	dctx, cancel := context.WithTimeout(ctx, tools.DetectTimeout)
	defer cancel()
	sc.Caps, sc.DetectErr = nessus.Detect(dctx, client)
	if errors.Is(sc.DetectErr, nessus.ErrKeysRejected) {
		sc.DetectErr = fmt.Errorf("%w. Check %s and %s", sc.DetectErr, src.name("ACCESS_KEY"), src.name("SECRET_KEY"))
	}
	if sc.DetectErr != nil {
		if hint := src.shadowHint(); hint != "" {
			sc.DetectErr = fmt.Errorf("%w%s", sc.DetectErr, hint)
		}
		fmt.Fprintf(stderr, "%s: scanner %s: %v\n", server.Name, client.Host(), sc.DetectErr)
		return sc
	}
	fmt.Fprintf(stderr, "%s: connected to %s %s at %s as a %s user; mode %s\n",
		server.Name, sc.Caps.Product, sc.Caps.Version, client.Host(), sc.Caps.Role, sc.Mode())
	return sc
}

// defaultAuditLog is where the write tools record each action when no audit log is set:
// nessus-mcp/audit.log in the user's config folder. Tests replace it.
var defaultAuditLog = func() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", errors.New("there's no user config folder for the default audit log")
	}
	return filepath.Join(dir, server.Name, "audit.log"), nil
}

// writes reads the write-tool settings, from a profile that turns them on, or else the
// environment. Any problem leaves the write tools off, with the reason reported by
// server_status.
func writes(src source) *tools.Writes {
	w := &tools.Writes{}
	v := strings.TrimSpace(src.getenv("NESSUS_MCP_ENABLE_WRITES"))
	if v == "" {
		return w
	}
	enabled, err := strconv.ParseBool(v)
	if err != nil {
		w.Err = fmt.Errorf("%s must be true or false", src.writesName("ENABLE_WRITES"))
		return w
	}
	if !enabled {
		return w
	}
	w.Enabled = true
	allow := strings.TrimSpace(src.getenv("NESSUS_MCP_ALLOWED_TARGETS"))
	if allow == "" {
		w.Err = fmt.Errorf("%s must list the targets the write tools may scan", src.writesName("ALLOWED_TARGETS"))
		return w
	}
	if w.Allow, err = safety.ParseAllowlist(allow); err != nil {
		w.Err = fmt.Errorf("%s: %w", src.writesName("ALLOWED_TARGETS"), err)
		return w
	}
	path := strings.TrimSpace(src.getenv("NESSUS_MCP_AUDIT_LOG"))
	if path == "" {
		if path, err = defaultAuditLog(); err != nil {
			w.Err = fmt.Errorf("set %s: %w", src.writesName("AUDIT_LOG"), err)
			return w
		}
	}
	if w.Audit, err = safety.OpenAuditLog(path); err != nil {
		w.Err = err
	}
	return w
}
