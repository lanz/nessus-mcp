// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

// Command nessus-mcp is an MCP server for a local Tenable Nessus scanner and for
// .nessus report files.
//
// It speaks MCP over stdio, so stdout carries only protocol messages. Diagnostics go to
// stderr.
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
	"github.com/lanz/nessus-mcp/internal/server"
	"github.com/lanz/nessus-mcp/internal/tools"
	"github.com/lanz/nessus-mcp/internal/version"
)

var prefixPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(server.Name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "print the version and exit")
	prefix := fs.String("env-prefix", "NESSUS", "prefix of the scanner environment variables (<prefix>_URL, <prefix>_ACCESS_KEY, …)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, server.Name, version.Get())
		return 0
	}
	if !prefixPattern.MatchString(*prefix) {
		fmt.Fprintln(stderr, server.Name+": -env-prefix must be upper case letters, digits and underscores")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	reportDirs := filepath.SplitList(getenv("NESSUS_MCP_REPORT_DIRS"))
	scanner := connect(ctx, *prefix, getenv, stderr)
	scanner.ExportDir, scanner.ExportErr = tools.ExportDir(getenv("NESSUS_MCP_EXPORT_DIR"), reportDirs)
	if scanner.ExportErr != nil {
		fmt.Fprintln(stderr, server.Name+":", scanner.ExportErr)
	}
	srv, err := server.New(server.Options{ReportDirs: reportDirs, Scanner: scanner})
	if err != nil {
		fmt.Fprintln(stderr, server.Name+":", err)
		return 1
	}
	if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, server.Name+":", err)
		return 1
	}
	return 0
}

// connect builds the scanner client from the environment and detects what its license
// allows. Problems are reported by server_status rather than stopping the server, so the
// report tools keep working and the user sees why the scanner tools are missing.
func connect(ctx context.Context, prefix string, getenv func(string) string, stderr io.Writer) *tools.Scanner {
	env := func(name string) string { return strings.TrimSpace(getenv(prefix + "_" + name)) }
	sc := &tools.Scanner{}
	if env("URL") == "" {
		fmt.Fprintf(stderr, "%s: %s_URL isn't set; only the report tools are available\n", server.Name, prefix)
		return sc
	}
	insecure := false
	if v := env("INSECURE"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			sc.ConfigErr = fmt.Errorf("%s_INSECURE must be true or false", prefix)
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
		sc.ConfigErr = fmt.Errorf("scanner configuration (%s_*): %w", prefix, err)
		fmt.Fprintf(stderr, "%s: %v\n", server.Name, sc.ConfigErr)
		return sc
	}
	if insecure {
		fmt.Fprintf(stderr, "%s: warning: TLS certificate verification is off (%s_INSECURE)\n", server.Name, prefix)
	}
	sc.Client = client
	dctx, cancel := context.WithTimeout(ctx, tools.DetectTimeout)
	defer cancel()
	sc.Caps, sc.DetectErr = nessus.Detect(dctx, client)
	if errors.Is(sc.DetectErr, nessus.ErrKeysRejected) {
		sc.DetectErr = fmt.Errorf("%w. Check %s_ACCESS_KEY and %s_SECRET_KEY", sc.DetectErr, prefix, prefix)
	}
	if sc.DetectErr != nil {
		fmt.Fprintf(stderr, "%s: scanner %s: %v\n", server.Name, client.Host(), sc.DetectErr)
		return sc
	}
	fmt.Fprintf(stderr, "%s: connected to %s %s at %s as a %s user; mode %s\n",
		server.Name, sc.Caps.Product, sc.Caps.Version, client.Host(), sc.Caps.Role, sc.Mode())
	return sc
}
