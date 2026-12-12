// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/json"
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
)

// configClients are the clients config prints settings for, in order.
var configClients = []string{"claude-code", "claude-desktop", "vscode", "cursor", "devin-desktop", "gemini", "codex"}

// serverName is the name config gives the server in a client's settings.
const serverName = "nessus"

// Placeholders stand in for the API keys, which config never prints.
const (
	accessKeyPlaceholder = "YOUR_ACCESS_KEY"
	secretKeyPlaceholder = "YOUR_SECRET_KEY"
	defaultScannerURL    = "https://localhost:8834"
)

// executable returns this binary's path; tests replace it.
var executable = func() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p, nil
}

// configCmd prints ready-to-paste settings for MCP clients. It never edits a client's
// files, and never prints the API keys.
func configCmd(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(server.Name+" config", flag.ContinueOnError)
	client := fs.String("client", "", "only this client: "+strings.Join(configClients, ", ")+" (default: all of them)")
	prefix := fs.String("env-prefix", "NESSUS", "read the scanner's URL from PREFIX_URL")
	profile := fs.String("profile", "", "start the server with this profile from the config file")
	setUsage(fs, stderr, "config [-client NAME] [-profile NAME | -env-prefix PREFIX]",
		"print the settings that add this server to your MCP clients, ready to paste, with this program's path and the "+
			"scanner's URL filled in. It only prints, and never edits a client's files",
		"when a profile saved by `"+server.Name+" setup` applies, the settings hold no scanner settings, so there are "+
			"no keys to fill in. Otherwise the API keys are placeholders: replace "+accessKeyPlaceholder+" and "+
			secretKeyPlaceholder+" with the keys from the Nessus UI (Settings > My Account > API Keys). For .nessus "+
			"reports only, remove the NESSUS_ variables")
	if err := fs.Parse(args); err != nil {
		return parseExit(err)
	}
	if fs.NArg() > 0 || *client != "" && !slices.Contains(configClients, *client) {
		fs.Usage()
		return 2
	}
	if !prefixPattern.MatchString(*prefix) {
		fmt.Fprintln(stderr, "config: -env-prefix must be upper case letters, digits, and underscores")
		return 2
	}
	bin, err := executable()
	if err != nil {
		fmt.Fprintln(stderr, "config: can't find this program's path:", err)
		return 1
	}
	clients := configClients
	if *client != "" {
		clients = []string{*client}
	}
	src, err := resolveSource(*prefix, *profile, getenv)
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 1
	}
	var env map[string]string
	var serveArgs []string
	if src.profile != "" {
		env = profileEnv(getenv)
		// A profile named here, or by NESSUS_PROFILE, is named in the settings too; the
		// server finds the default profile without one.
		if *profile != "" || strings.TrimSpace(getenv("NESSUS_PROFILE")) != "" {
			serveArgs = []string{"serve", "-profile", src.profile}
		}
	} else {
		env = configEnv(*prefix, getenv)
	}
	for i, c := range clients {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		fmt.Fprint(stdout, clientConfig(c, bin, serveArgs, env))
	}
	if src.profile != "" {
		fmt.Fprintf(stderr, "\nThe server uses %s, so the settings hold no keys.\n", src.describe())
	} else {
		fmt.Fprintf(stderr, "\nReplace %s and %s with your API keys, or save them with `%s setup` instead.\n",
			accessKeyPlaceholder, secretKeyPlaceholder, server.Name)
		if env["NESSUS_INSECURE"] != "" {
			fmt.Fprintln(stderr, "Warning: NESSUS_INSECURE=true turns off TLS certificate verification; NESSUS_CA_BUNDLE is safer.")
		}
	}
	if isTemporary(bin) {
		fmt.Fprintf(stderr, "Note: %s is a temporary build (go run). Install the binary, for example with go install, and run config from it.\n", bin)
	}
	return 0
}

// configEnv is the environment the client gives the server: the scanner's URL from
// PREFIX_URL (or the default), placeholders for the keys, and the CA bundle and report
// folders when they're set here. The server reads them as NESSUS_*, whatever prefix
// they were read from. Write settings are left out: they're for the user to add.
func configEnv(prefix string, getenv func(string) string) map[string]string {
	get := func(name string) string { return strings.TrimSpace(getenv(name)) }
	u := get(prefix + "_URL")
	if u == "" {
		u = defaultScannerURL
	}
	env := map[string]string{
		"NESSUS_URL":        u,
		"NESSUS_ACCESS_KEY": accessKeyPlaceholder,
		"NESSUS_SECRET_KEY": secretKeyPlaceholder,
	}
	if ca := get(prefix + "_CA_BUNDLE"); ca != "" {
		if abs, err := filepath.Abs(ca); err == nil {
			ca = abs
		}
		env["NESSUS_CA_BUNDLE"] = ca
	}
	if b, err := strconv.ParseBool(get(prefix + "_INSECURE")); err == nil && b {
		env["NESSUS_INSECURE"] = "true"
	}
	for k, v := range profileEnv(getenv) {
		env[k] = v
	}
	return env
}

// profileEnv is the environment the client gives the server when a profile holds the
// scanner's settings: only the report and export folders, when they're set here.
func profileEnv(getenv func(string) string) map[string]string {
	env := map[string]string{}
	for _, name := range []string{"NESSUS_MCP_REPORT_DIRS", "NESSUS_MCP_EXPORT_DIR"} {
		if d := strings.TrimSpace(getenv(name)); d != "" {
			env[name] = d
		}
	}
	return env
}

// clientConfig is one client's settings for this server, with a heading saying where
// they go. args and env may be empty.
func clientConfig(client, bin string, args []string, env map[string]string) string {
	var b strings.Builder
	local := map[string]any{"command": bin}
	if len(args) > 0 {
		local["args"] = args
	}
	if len(env) > 0 {
		local["env"] = env
	}
	switch client {
	case "claude-code":
		b.WriteString("# Claude Code: run this command\n")
		// The name goes before -e, which takes any number of values; -- ends them.
		b.WriteString("claude mcp add --scope user " + serverName)
		for _, k := range sortedKeys(env) {
			b.WriteString(" -e " + shellQuote(k+"="+filepath.ToSlash(env[k])))
		}
		b.WriteString(" -- " + shellQuote(filepath.ToSlash(bin)))
		for _, a := range args {
			b.WriteString(" " + shellQuote(a))
		}
		b.WriteString("\n")
	case "claude-desktop":
		fmt.Fprintf(&b, "# Claude Desktop: add to %s (Settings > Developer > Edit Config)\n", desktopConfigPath())
		b.WriteString(jsonConfig("mcpServers", local))
	case "vscode":
		b.WriteString("# VS Code: add to .vscode/mcp.json in a workspace, or to your user mcp.json\n")
		vs := map[string]any{"type": "stdio"}
		for k, v := range local {
			vs[k] = v
		}
		b.WriteString(jsonConfig("servers", vs))
	case "cursor":
		b.WriteString("# Cursor: add to ~/.cursor/mcp.json\n")
		b.WriteString(jsonConfig("mcpServers", local))
	case "devin-desktop":
		fmt.Fprintf(&b, "# Devin Desktop (formerly Windsurf): add to %s\n", devinConfigPath())
		b.WriteString(jsonConfig("mcpServers", local))
	case "gemini":
		b.WriteString("# Gemini CLI: add to ~/.gemini/settings.json\n")
		b.WriteString(jsonConfig("mcpServers", local))
	case "codex":
		b.WriteString("# Codex: add to ~/.codex/config.toml\n")
		fmt.Fprintf(&b, "[mcp_servers.%s]\ncommand = %s\n", serverName, tomlString(bin))
		if len(args) > 0 {
			quoted := make([]string, len(args))
			for i, a := range args {
				quoted[i] = tomlString(a)
			}
			fmt.Fprintf(&b, "args = [%s]\n", strings.Join(quoted, ", "))
		}
		if len(env) > 0 {
			fmt.Fprintf(&b, "\n[mcp_servers.%s.env]\n", serverName)
			for _, k := range sortedKeys(env) {
				fmt.Fprintf(&b, "%s = %s\n", k, tomlString(env[k]))
			}
		}
	}
	return b.String()
}

// jsonConfig is a client's JSON settings for the server, escaped as JSON needs (a
// Windows path's backslashes doubled).
func jsonConfig(key string, entry map[string]any) string {
	data, _ := json.MarshalIndent(map[string]any{key: map[string]any{serverName: entry}}, "", "  ")
	return string(data) + "\n"
}

// tomlString quotes a TOML string: a literal string, which needs no escapes (so a
// Windows path keeps its backslashes as they are), unless it holds a quote or a
// newline, which a basic string escapes as JSON does.
func tomlString(s string) string {
	if !strings.ContainsAny(s, "'\n") {
		return "'" + s + "'"
	}
	q, _ := json.Marshal(s)
	return string(q)
}

// desktopConfigPath is where Claude Desktop keeps its settings on this platform.
func desktopConfigPath() string {
	switch runtime.GOOS {
	case "windows":
		return `%APPDATA%\Claude\claude_desktop_config.json`
	case "darwin":
		return "~/Library/Application Support/Claude/claude_desktop_config.json"
	}
	return "~/.config/Claude/claude_desktop_config.json"
}

// devinConfigPath is where Devin Desktop keeps the user's MCP servers on this platform.
func devinConfigPath() string {
	if runtime.GOOS == "windows" {
		return `%APPDATA%\devin\mcp_config.json`
	}
	return "~/.config/devin/mcp_config.json"
}

// shellQuote quotes a word for the shell config's commands are pasted into, only when it
// needs it: a POSIX shell, or on Windows, PowerShell.
func shellQuote(s string) string { return quoteFor(s, runtime.GOOS == "windows") }

func quoteFor(s string, powerShell bool) string {
	if s != "" && !strings.ContainsAny(s, " \t'\"$`\\!&|;<>()*?[]#~%") {
		return s
	}
	// Double quotes, which PowerShell and cmd read too, unless the word has something a
	// shell would expand inside them.
	if !strings.ContainsAny(s, "\"$`") {
		return `"` + s + `"`
	}
	// Single quotes take everything literally. A single quote inside is doubled in
	// PowerShell, and closed, escaped, and reopened in a POSIX shell.
	if powerShell {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// isTemporary reports whether a binary is go run's temporary build.
func isTemporary(bin string) bool {
	return strings.Contains(filepath.ToSlash(bin), "/go-build")
}
