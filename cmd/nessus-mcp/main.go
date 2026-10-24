// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

// Command nessus-mcp is an MCP server for a local Tenable Nessus scanner and for
// .nessus report files.
//
// It speaks MCP over stdio, so stdout carries only protocol messages. Diagnostics go to
// stderr.
//
// Environment:
//
//	NESSUS_MCP_REPORT_DIRS  directories (separated like PATH) the report tools may read
//	                        .nessus files from; unset allows any .nessus file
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
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/server"
	"github.com/lanz/nessus-mcp/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(server.Name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, server.Name, version.Get())
		return 0
	}

	srv, err := server.New(server.Options{ReportDirs: filepath.SplitList(os.Getenv("NESSUS_MCP_REPORT_DIRS"))})
	if err != nil {
		fmt.Fprintln(stderr, server.Name+":", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, server.Name+":", err)
		return 1
	}
	return 0
}
