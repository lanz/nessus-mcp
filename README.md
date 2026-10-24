# Nessus MCP Server

An [MCP](https://modelcontextprotocol.io) server for a local Tenable Nessus scanner
(Nessus Manager, Professional or Expert) and for `.nessus` report files. It runs on your
machine, talks only to the scanner you configure, and works with any MCP client and any
model, including local ones.

> **Status: in development.** This build starts and speaks MCP but has no tools yet. The
> tools are being added in stages, starting with read-only tools and offline `.nessus`
> analysis.

This is a community project. It isn't an official Tenable product or supported by Tenable
Support. Report problems in this repository's issues.

## Planned design

- **Edition-aware.** The Nessus scan API is a licensed feature, which Professional and
  Expert installations commonly lack. The server reads the scanner's license at startup
  and offers only the tools that license allows. It never works around the restriction.
- **Safe by default.** Read-only tools are always available. Scan operations on Nessus
  Manager are off unless explicitly enabled, are limited to a target allowlist, and need
  confirmation for each call.
- **Works offline.** Report tools analyze `.nessus` files exported from any edition, so
  it's useful on air-gapped networks.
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

Copyright (C) 2026 Tenable, Inc. Author: Lance Duvall
([@lanz](https://github.com/lanz)).

This program is free software: you can redistribute it and/or modify it under the terms of
the GNU General Public License as published by the Free Software Foundation, either
version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE).
