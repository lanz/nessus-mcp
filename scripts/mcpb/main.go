// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

// Command mcpb writes the manifest.json of a Claude Desktop extension (an MCP Bundle,
// .mcpb), with the server's tools as the server itself lists them, and the settings
// Claude Desktop asks for when the extension is installed. The bundle holds a binary
// for each platform: server/darwin (universal, for Apple silicon and Intel),
// server/win32 (amd64, which Windows on Arm runs too), and server/linux (amd64).
//
//	go run ./scripts/mcpb -version v1.2.3 -out dir/manifest.json
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lanz/nessus-mcp/internal/nessus"
	"github.com/lanz/nessus-mcp/internal/safety"
	"github.com/lanz/nessus-mcp/internal/server"
	"github.com/lanz/nessus-mcp/internal/tools"
)

func main() {
	version := flag.String("version", "", "the release version, such as v1.2.3")
	out := flag.String("out", "manifest.json", "where to write the manifest")
	flag.Parse()
	if *version == "" {
		fmt.Fprintln(os.Stderr, "usage: mcpb -version v1.2.3 [-out manifest.json]")
		os.Exit(2)
	}
	m, err := manifest(strings.TrimPrefix(*version, "v"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpb:", err)
		os.Exit(1)
	}
	data, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "mcpb:", err)
		os.Exit(1)
	}
}

type tool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Bin is the path in the bundle of a platform's binary.
func Bin(platform string) string {
	if platform == "win32" {
		return "server/win32/" + server.Name + ".exe"
	}
	return "server/" + platform + "/" + server.Name
}

// setting is one of the settings Claude Desktop asks for.
type setting struct {
	name   string
	config map[string]any
}

// settings keeps the settings in order: Claude Desktop shows them in the order the
// manifest lists them, and a Go map would list them alphabetically.
type settings []setting

func (s settings) MarshalJSON() ([]byte, error) {
	var b strings.Builder
	b.WriteByte('{')
	for i, st := range s {
		if i > 0 {
			b.WriteByte(',')
		}
		name, _ := json.Marshal(st.name)
		value, err := json.Marshal(st.config)
		if err != nil {
			return nil, err
		}
		b.Write(name)
		b.WriteByte(':')
		b.Write(value)
	}
	b.WriteByte('}')
	return []byte(b.String()), nil
}

// userConfig is what Claude Desktop asks for when the extension is installed, in the
// order it shows them: the profile first, since it replaces the rest, then the scanner,
// its keys, its certificate, and the folders. Every setting is optional: with no
// scanner, the report tools still work. The write tools aren't settings here: they come
// from a profile that `nessus-mcp setup -allow-writes` saved, which keeps turning them
// on a deliberate step, with its target allowlist.
func userConfig() settings {
	opt := func(typ, title, desc string, extra ...any) map[string]any {
		m := map[string]any{"type": typ, "title": title, "description": desc, "required": false}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i].(string)] = extra[i+1]
		}
		if _, ok := m["default"]; !ok {
			m["default"] = ""
		}
		return m
	}
	return settings{
		{"profile", opt("string", "Profile",
			"A scanner profile saved with `nessus-mcp setup`, by name. It's used instead of the settings below, with its "+
				"write tools and folders if it sets them. Leave empty to use the settings below, or, when they're empty "+
				"too, the default profile.")},
		{"scanner_url", opt("string", "Scanner URL",
			"The Nessus scanner, such as https://nessus.example.com:8834. Leave empty to use a profile saved with "+
				"`nessus-mcp setup`, or only the .nessus report tools.")},
		{"access_key", opt("string", "Access key",
			"The API user's access key, from Settings > My Account > API Keys in Nessus.", "sensitive", true)},
		{"secret_key", opt("string", "Secret key", "The API user's secret key.", "sensitive", true)},
		{"ca_bundle", opt("file", "CA certificate",
			"A PEM file of CA certificates to trust for the scanner. Nessus signs its certificate with its own CA, "+
				"which https://<scanner>:8834/getcert downloads.")},
		{"insecure", opt("boolean", "Skip certificate verification",
			"Don't verify the scanner's certificate. Use it only in a lab.", "default", false)},
		{"report_dir", opt("directory", "Report folder",
			"The folder the report tools may read .nessus files from. Leave empty to allow any .nessus file.")},
		{"export_dir", opt("directory", "Export folder",
			"Where scan_export saves scans. Defaults to the report folder, and must be inside it when it's set.")},
	}
}

func manifest(version string) (map[string]any, error) {
	toolList, err := serverTools()
	if err != nil {
		return nil, err
	}
	env := map[string]string{
		"NESSUS_URL":             "${user_config.scanner_url}",
		"NESSUS_ACCESS_KEY":      "${user_config.access_key}",
		"NESSUS_SECRET_KEY":      "${user_config.secret_key}",
		"NESSUS_CA_BUNDLE":       "${user_config.ca_bundle}",
		"NESSUS_INSECURE":        "${user_config.insecure}",
		"NESSUS_MCP_REPORT_DIRS": "${user_config.report_dir}",
		"NESSUS_MCP_EXPORT_DIR":  "${user_config.export_dir}",
		// A named profile takes precedence over the settings above.
		"NESSUS_PROFILE": "${user_config.profile}",
		// The write tools come only from a profile that turns them on: these are empty,
		// so write settings in the environment Claude Desktop starts with don't apply,
		// and a profile's own write settings take precedence over them.
		"NESSUS_MCP_ENABLE_WRITES":   "",
		"NESSUS_MCP_ALLOWED_TARGETS": "",
		"NESSUS_MCP_AUDIT_LOG":       "",
	}
	// Each platform's launch is complete in itself, the command, its arguments, and its
	// environment, rather than relying on a client merging it with the default.
	launch := func(platform string) map[string]any {
		return map[string]any{"command": "${__dirname}/" + Bin(platform), "args": []string{"serve"}, "env": env}
	}
	return map[string]any{
		"manifest_version": "0.3",
		"name":             server.Name,
		"display_name":     "Nessus MCP",
		"version":          version,
		"description":      "Read a Tenable Nessus scanner's scans and plugins, and analyze .nessus reports.",
		"long_description": "Connects to a Nessus scanner with an API key and offers the tools its license allows: scans, " +
			"results, plugins, and policies, and, on Nessus Manager, linked scanners, agents, and agent groups. The report " +
			"tools analyze .nessus files from any edition, with no scanner at all: summaries, findings, hosts, and " +
			"comparisons between two scans. The tools that change a scanner (Nessus Manager only) are off unless a " +
			"profile saved with `nessus-mcp setup -allow-writes` turns them on, limited to the targets it lists.",
		"author":        map[string]string{"name": "Lance Duvall", "url": "https://github.com/lanz"},
		"repository":    map[string]string{"type": "git", "url": server.ProjectURL},
		"homepage":      server.ProjectURL,
		"documentation": server.ProjectURL + "#readme",
		"support":       server.ProjectURL + "/issues",
		"license":       "GPL-3.0-or-later",
		// build-release.sh copies docs/images/icon.png into the bundle.
		"icon":     "icon.png",
		"keywords": []string{"tenable", "nessus", "vulnerability", "scanner", "security", "nessus manager", "agents"},
		"server": map[string]any{
			"type":        "binary",
			"entry_point": Bin("darwin"),
			"mcp_config": map[string]any{
				"command": "${__dirname}/" + Bin("darwin"),
				"args":    []string{"serve"},
				"env":     env,
				"platform_overrides": map[string]any{
					"win32": launch("win32"),
					"linux": launch("linux"),
				},
			},
		},
		"user_config": userConfig(),
		"tools":       toolList,
		// Which tools a scanner gets depends on its edition and license.
		"tools_generated": true,
		// The prompts' text depends on their arguments, so the server makes it.
		"prompts_generated": true,
		"compatibility":     map[string]any{"platforms": []string{"darwin", "win32", "linux"}},
	}, nil
}

// serverTools lists the tools the server offers on Nessus Manager with the scan API
// and the write tools on, the most any scanner gets. Claude Desktop shows this list on
// the extension's page; the server offers the ones the scanner's license and the
// profile allow. Each has the first sentence of its description, and the write tools
// say they're off unless a profile turns them on. Nothing is sent to a scanner: tools
// are registered from the capabilities alone.
func serverTools() ([]tool, error) {
	c, err := nessus.New(nessus.Config{URL: "https://scanner.invalid:8834", AccessKey: "x", SecretKey: "x"})
	if err != nil {
		return nil, err
	}
	// The write tools need an allowlist and an audit log to be registered; they're
	// thrown away, since nothing is called.
	dir, err := os.MkdirTemp("", "mcpb-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	allow, err := safety.ParseAllowlist("192.0.2.0/24")
	if err != nil {
		return nil, err
	}
	audit, err := safety.OpenAuditLog(filepath.Join(dir, "audit.log"))
	if err != nil {
		return nil, err
	}
	sc := &tools.Scanner{
		Client:    c,
		Caps:      &nessus.Capabilities{Edition: "manager", Product: "Nessus Manager", ScanAPI: true, Agents: true, Ready: true},
		ExportDir: os.TempDir(),
		Writes:    &tools.Writes{Enabled: true, Allow: allow, Audit: audit},
	}
	srv, err := server.New(server.Options{Scanner: sc})
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "mcpb", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		return nil, err
	}
	defer cs.Close()
	res, err := cs.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		return nil, err
	}
	var out []tool
	for _, t := range res.Tools {
		desc := firstSentence(t.Description)
		if writeTools[t.Name] {
			desc = "Off unless a profile saved with `nessus-mcp setup -allow-writes` turns it on: " + lowerFirst(desc)
		}
		out = append(out, tool{Name: t.Name, Description: desc})
	}
	return out, nil
}

// writeTools are the tools that change a scanner.
var writeTools = map[string]bool{"scan_create": true, "scan_launch": true, "scan_pause": true, "scan_resume": true, "scan_stop": true}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i >= 0 {
		return s[:i+1]
	}
	return s
}
