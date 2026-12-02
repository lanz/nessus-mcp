// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"os"

	"github.com/lanz/nessus-mcp/internal/server"
	"github.com/lanz/nessus-mcp/internal/tools"
)

// repoURL is where the documentation is.
const repoURL = "https://github.com/lanz/nessus-mcp"

// commands are the command names, for the help and for suggesting one when a name is
// mistyped.
var commands = []string{"serve", "setup", "config", "doctor", "version", "help"}

func helpSections() []helpSection {
	return []helpSection{
		{"Commands", []helpRow{
			{"serve", "Run the MCP server over stdio (the default with no command)"},
			{"setup", "Save a scanner's settings, for every MCP client to use"},
			{"config", "Print the settings for your MCP client, ready to paste"},
			{"doctor", "Check the scanner settings, connection, keys, and folders"},
			{"version", "Print the version"},
			{"help [COMMAND]", "Show this help, or a command's"},
		}},
		{"What it offers", []helpRow{
			{"report tools", "Read .nessus files: summaries, findings, hosts, comparisons"},
			{"scanner reads", "Scans, results, plugins, policies, and templates"},
			{"Nessus Manager", "Linked scanners, agents, and agent groups"},
			{"write tools", "Create, launch, pause, resume, and stop scans (off by default)"},
			{"prompts", "Triage a scan, what changed, and stale agents"},
		}},
	}
}

type helpSection struct {
	title string
	rows  []helpRow
}

// writeHelp writes the full help.
func writeHelp(w io.Writer) {
	s := styleFor(w)
	header(w, s, isTerminalWriter(w))
	fmt.Fprintf(w, "\n%s\n", s.heading("Usage"))
	fmt.Fprintf(w, "  %s\n\n", s.bold(server.Name+" [COMMAND] [flags]"))
	writeParagraph(w, "With no command, it runs the MCP server over stdio, as MCP clients start it. "+
		"The server offers only the tools the scanner's license allows; server_status says which, and why.")
	col := 0
	for _, sec := range helpSections() {
		col = max(col, leftWidth(sec.rows))
	}
	for _, sec := range helpSections() {
		fmt.Fprintf(w, "\n%s\n", s.heading(sec.title))
		writeRowsAt(w, sec.rows, s.accent, col)
	}
	fmt.Fprintf(w, "\n%s\n", s.heading("Flags"))
	writeRows(w, s, []helpRow{
		{"-profile NAME", "Use this scanner profile from the config file (see setup)"},
		{"-env-prefix PREFIX", "The scanner variables' prefix (default NESSUS), for another scanner"},
		{"-version", "Print the version"},
	}, s.accent)
	fmt.Fprintf(w, "\n%s\n", s.heading("Environment"))
	writeRows(w, s, []helpRow{
		{"NESSUS_URL", "The scanner, such as https://localhost:8834"},
		{"NESSUS_ACCESS_KEY", "The API user's access key"},
		{"NESSUS_SECRET_KEY", "The API user's secret key"},
		{"NESSUS_CA_BUNDLE", "A PEM file of CA certificates to trust for the scanner"},
		{"NESSUS_INSECURE", "true: don't verify the scanner's certificate (labs only)"},
		{"NESSUS_PROFILE", "The config file's profile to use, as -profile does"},
		{"NESSUS_MCP_CONFIG", "The config file, instead of the default in your settings folder"},
		{"NESSUS_MCP_REPORT_DIRS", "The folders the report tools may read .nessus files from"},
		{"NESSUS_MCP_EXPORT_DIR", "Where scan_export writes files"},
		{"NESSUS_MCP_ENABLE_WRITES", "true: offer the write tools on Nessus Manager (or setup -allow-writes)"},
		{"NESSUS_MCP_ALLOWED_TARGETS", "The targets the write tools may scan (required for writes)"},
		{"NESSUS_MCP_AUDIT_LOG", "Where the write tools record each action"},
		{"NO_COLOR", "Set to turn off color"},
	}, s.accent)
	fmt.Fprintf(w, "\n%s\n", s.heading("Exit status"))
	writeParagraph(w, "0 when a command succeeds; 1 when doctor finds a problem or something goes wrong; "+
		"2 for a mistake in the command line.")
	fmt.Fprintf(w, "\nRun %s for a command's flags.\nDocumentation: %s\n", s.bold(server.Name+" COMMAND -h"), repoURL)
}

// unknownCommand says a command doesn't exist, and suggests the nearest.
func unknownCommand(w io.Writer, name string) {
	fmt.Fprintf(w, "%s: unknown command %q\n", server.Name, name)
	if c := closest(name, commands); c != "" {
		fmt.Fprintf(w, "Did you mean %q?\n", c)
	}
	fmt.Fprintf(w, "Run '%s help' for the list of commands.\n", server.Name)
}

// stdinIsTerminal reports whether someone started the server by hand, rather than an
// MCP client, which talks to it through a pipe. Tests replace it.
var stdinIsTerminal = func() bool { return isTerminal(os.Stdin) }

// isTerminalWriter reports whether w is a terminal.
func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && isTerminal(f)
}

// launchScreen tells someone who started the server by hand what it is, what it's
// connected to, and what to run instead, on stderr. stdout carries only the protocol.
func launchScreen(w io.Writer, sc *tools.Scanner, src source) {
	s := styleFor(w)
	header(w, s, true)
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s  %s\n", s.bold("Scanner"), scannerLine(sc, src))
	fmt.Fprintln(w)
	writeText(w, "This is an MCP server: your MCP client starts it, and talks to it over stdin and "+
		"stdout. It's running now, waiting for one. Press Ctrl+C to stop.")
	fmt.Fprintln(w)
	writeRows(w, s, []helpRow{
		{server.Name + " setup", "Save a scanner's settings, for every MCP client to use"},
		{server.Name + " config", "Settings for your MCP client"},
		{server.Name + " doctor", "Check the scanner settings and connection"},
		{server.Name + " help", "Every command"},
	}, s.accent)
	fmt.Fprintln(w)
}

// scannerLine says what the server is connected to, in a few words.
func scannerLine(sc *tools.Scanner, src source) string {
	switch {
	case sc == nil || sc.Client == nil && sc.ConfigErr == nil:
		return fmt.Sprintf("none configured (%s isn't set; `%s setup` saves one): the report tools only", src.name("URL"), server.Name)
	case sc.ConfigErr != nil:
		return "not used: " + sc.ConfigErr.Error()
	case sc.Caps == nil && sc.Waiting():
		return fmt.Sprintf("%s isn't reachable yet (%v); its tools work once it answers, which the server checks every 30 seconds",
			sc.Client.Host(), sc.DetectErr)
	case sc.Caps == nil:
		return fmt.Sprintf("%s isn't available: %v", sc.Client.Host(), sc.DetectErr)
	}
	return fmt.Sprintf("%s %s at %s, as a %s user (mode %s)", sc.Caps.Product, sc.Caps.Version, sc.Client.Host(), sc.Caps.Role, sc.Mode())
}
