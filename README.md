# Nessus MCP Server

An [MCP](https://modelcontextprotocol.io) server for a local Tenable Nessus scanner
(Nessus Manager, Professional or Expert) and for `.nessus` report files. It runs on your
machine, talks only to the scanner you configure, and works with any MCP client and any
model, including local ones.

> **Status: in development.** The offline report tools work. Tools that talk to a live
> scanner are next.

This is a community project. It isn't an official Tenable product or supported by Tenable
Support. Report problems in this repository's issues.

## Report tools

These work on `.nessus` files (Nessus v2 XML), which every edition can export from the
UI. They need no scanner and no network access, so they work on air-gapped networks.

| Tool | What it does |
|---|---|
| `report_list` | Lists the `.nessus` files in a directory, or in every allowed directory |
| `report_summary` | Scan window, host and finding counts by severity, credentialed hosts, top findings and top hosts. Start here |
| `report_hosts` | Hosts, most critical first, with severity counts, OS and whether the scan was credentialed |
| `report_findings` | Searches findings by severity, host, plugin, CVE, port, plugin family or text, with paging. Info-level findings are excluded unless asked for |
| `report_plugin` | One plugin's description, solution, CVEs and scores, and where it was found |
| `report_plugin_output` | One plugin's output on one host, truncated (16 KB by default) |
| `report_compare` | New and fixed findings between two scans of the same targets. Findings on hosts that only one scan covered are reported separately, never as fixed |

All of them are read-only and are marked that way for MCP clients.

- **What's read.** The parser streams the file and keeps an index of hosts, findings and
  plugin metadata. Plugin output is read from the file only when you ask for it. The scan
  policy section, which can contain credentials, is skipped entirely.
- **Which files.** Only files ending in `.nessus` are read, after resolving symlinks. Set
  `NESSUS_MCP_REPORT_DIRS` to limit reading to specific directories (separated like
  `PATH`). Without it, any `.nessus` file you name can be read.
- **Untrusted text.** Plugin output, banners and host names come from the scanned hosts.
  The tools label them as data, and an MCP client should never follow instructions found
  in them.

## Configuration

Point your MCP client at the binary. For example, in Claude Desktop's
`claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "nessus": {
      "command": "/path/to/nessus-mcp",
      "env": { "NESSUS_MCP_REPORT_DIRS": "/home/me/nessus-reports" }
    }
  }
}
```

Or with Claude Code:

```bash
claude mcp add nessus --env NESSUS_MCP_REPORT_DIRS=/home/me/nessus-reports -- /path/to/nessus-mcp
```

Other clients (Cursor, VS Code, Codex, Gemini CLI) take the same command and environment
in their own MCP configuration.

## Design

- **Edition-aware.** The Nessus scan API is a licensed feature, which Professional and
  Expert installations commonly lack. The server reads the scanner's license at startup
  and offers only the tools that license allows. It never works around the restriction.
- **Safe by default.** Read-only tools are always available. Scan operations on Nessus
  Manager are off unless explicitly enabled, are limited to a target allowlist, and need
  confirmation for each call.
- **Works offline.** The report tools analyze `.nessus` files exported from any edition.
- **One binary.** A single static executable per platform, with no runtime to install.

## Building

Go 1.25 or later:

```bash
go build ./cmd/nessus-mcp
./nessus-mcp -version
```

Release binaries for Windows, Linux and macOS (amd64 and arm64) will be published on the
Releases page with a `SHA256SUMS` file.

## Development

```bash
go vet ./...
go test -race ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
scripts/build-release.sh v0.0.0-dev   # cross-compile every release target into dist/
```

CI runs the same checks on every pull request.

## License

Copyright (C) 2026 Lance Duvall ([@lanz](https://github.com/lanz)).

This program is free software: you can redistribute it and/or modify it under the terms of
the GNU General Public License as published by the Free Software Foundation, either
version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE).
