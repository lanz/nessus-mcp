# Nessus MCP Server

<p align="center">
  <img src="docs/images/social-preview.png" alt="A terminal window showing nessus-mcp's help: the Nessus MCP wordmark in yellow, the tagline &quot;Query your Tenable Nessus scanner and .nessus reports from any MCP client&quot;, and what it offers: report tools, scanner reads, Nessus Manager, write tools (off by default), and prompts." width="720">
</p>

An [MCP](https://modelcontextprotocol.io) server for a local Tenable Nessus scanner
(Nessus Manager, Professional or Expert) and for `.nessus` report files. It runs on your
machine, talks only to the scanner you configure, and works with any MCP client and any
model, including local ones.

This is a community project. It isn't an official Tenable product or supported by Tenable
Support. Report problems in this repository's issues.

## Install

Releases are on the [releases page](https://github.com/lanz/nessus-mcp/releases), with a
`SHA256SUMS` file, an SBOM of the released binaries, and build provenance attestations
for every file (`gh attestation verify FILE --repo lanz/nessus-mcp`). The archives are
reproducible: running `scripts/build-release.sh TAG` on the tag's commit, with GNU tar and
the Go version a binary records (`go version -m`), makes the same files.

- **Claude Desktop extension.** Download `nessus-mcp_<version>.mcpb` and open it, or
  drag it onto **Settings > Extensions**. Claude Desktop asks for the name of a
  [profile](#profiles), or for the scanner's URL, API keys, and CA certificate (or to skip
  certificate verification), and for a report folder and an export folder. Every setting
  is optional; with the profile and the scanner's URL empty, it uses the default profile. It holds a
  universal macOS binary and Windows and Linux (x64) binaries. The write tools come only
  from a profile that turns them on (`setup -allow-writes`).
- **A binary.** Download the archive for your platform (macOS, Linux, or Windows; x64
  or Arm), unpack it, and put `nessus-mcp` somewhere on your path. Then run
  `nessus-mcp config` for your client's settings (see [Configuration](#configuration)).
- **A container image.** `ghcr.io/lanz/nessus-mcp`, for x64 and Arm Linux, runs the
  server over stdio as a user without privileges. See
  [the container image](docs/clients.md#the-container-image) for the client settings.
- **The MCP Registry.** The server is listed in the
  [MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.lanz/nessus-mcp`,
  with the extension and the container image.
- **From source.** With Go 1.26 or later:
  `go install github.com/lanz/nessus-mcp/cmd/nessus-mcp@latest`.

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
  `PATH`). Without it, any `.nessus` file you name can be read. Paths are checked
  against those directories before anything is opened, and on Windows, network and
  device paths (`\\host\share\...`) are refused unless a report directory is on that
  share, so a path can't make Windows connect to another computer.
- **Untrusted text.** Plugin output, banners, host names, operating systems, and scan
  names come from the scanned hosts or other Nessus users. The plugin output tools label
  their output as untrusted, the server's instructions tell the model to treat all of it
  as data, and an MCP client should never follow instructions found in it.
- **Size.** Parsing a report keeps no plugin output in memory; it's read from the file
  when asked for. One call returns at most 1 MiB of plugin output.

## Scanner tools

With a scanner configured (see [Connecting to a scanner](#connecting-to-a-scanner)), the
server adds the tools its license allows:

| Tool | Needs | What it does |
|---|---|---|
| `server_status` | Nothing | Which scanner is connected, its edition, version and license features, and which tool groups are available and why |
| `plugin_details` | A scanner | A plugin's details from the scanner's plugin feed |
| `plugin_families` | A scanner | The plugin families with how many plugins each holds, or one family's plugins, filtered by name |
| `policy_list` | A scanner | The scan policies: name, description, template, owner, sharing, and dates |
| `scan_list` | The scan API | Scans with status, folder, owner, schedule and last change. Scans in the trash are left out by default |
| `scan_details` | The scan API | One scan's results (latest run, or a past one by `history_id`): targets, policy, time window, hosts by severity, the most severe findings, and run history |
| `scan_host` | The scan API | One host's findings in a scan, with its IP, FQDN, OS and whether it was credentialed |
| `scan_plugin_output` | The scan API | One plugin's output on one host, truncated and labelled as untrusted |
| `scan_templates` | The scan API | The scan templates, and which are network scan templates `scan_create` accepts |
| `scan_find_target` | The scan API | Which scans target an IP address, CIDR block, range or host name, and how each matches. Scans it can't check are listed separately (see below) |
| `scan_export` | The scan API and an export directory | Exports a scan to a `.nessus` or CSV file in the export directory, for the report tools |

On Nessus Manager, three more tools cover its scanners and agents:

| Tool | What it does |
|---|---|
| `scanner_list` | The manager and its linked scanners: name, type, status, versions, plugin set, last connection, and load |
| `agent_list` | Linked agents: status, IP, platform, version, groups, and last connection and scan, least recently seen first. Filters by status, group, name or IP, and `not_seen_days`, to find agents that stopped checking in |
| `agent_group_list` | The agent groups, with how many agents each holds |

On Nessus 10.12 and later, listing agents and agent groups needs an administrator.

Every scanner tool is read-only except `scan_export`, which writes a local file. The scan
itself isn't changed. The server never returns a scan's policy settings, or the license's
activation code, keys, or tokens, which the API mixes into its responses; `server_status`
reports only the edition and which license features are on. Policy settings can include
credentials, such as SNMP community strings, which come back in plain text.

### Finding the scans that target a host

`scan_find_target` answers "is this host in any scan, and which?" It reads each scan's
configured targets from the scan editor, one request per scan, most recently changed
first (200 by default, up to 2,000 with `max_scans`). It returns only the targets that
matched, never other settings. Each match says how it relates to the query: `exact`,
`contains` (a CIDR or range that includes it), `within` (part of the range you asked
about), or `overlaps`. Host names match exactly, or as `possible` when the short names
agree and one side has no domain, or `possible-mask` when a scan target is a host name
with a mask (`www.example.com/24`), whose network depends on DNS.

- **Nothing is resolved through DNS.** An address matches only targets written as
  addresses, and a host name only targets written as host names. Search for both.
- **Scans it can't check are listed under `not_checked`, with the reason:** an uploaded
  target file, asset lists, target groups, tag targets, an agent scan, host-name targets when you searched by
  address, link6 discovery, targets it couldn't parse, or settings the API user isn't
  allowed to read. "Not checked" means it might target the host, not that it doesn't.
- Accepted target formats are the ones Nessus accepts: addresses, CIDR blocks, netmasks,
  ranges (`192.0.2.1-20`), octet ranges (`192.0.2-3.1-20`), host names, `name[address]`
  and IPv6.

## Prompts

Prompts appear as slash commands in clients that support them. Each points the model at the right tools for the scanner it's connected to, falling back to the report tools:

| Prompt | Arguments | What it does |
|---|---|---|
| `triage-scan` | `scan`: a scan ID, or a `.nessus` file | A prioritized list of what to fix first, on which hosts, and why |
| `what-changed` | `before` and `after`: two `.nessus` files, or a scan ID alone to compare its last two runs (which needs an export folder, since the runs are exported to compare them) | The new, fixed, and still-open findings |
| `stale-agents` | `days` (default 7) | Nessus Manager only: the agents that haven't connected for that long, by group and platform |

## Write tools (Nessus Manager)

These change the scanner, so they're **off by default** and offered only on Nessus
Manager. Turn them on for a profile, and limit them to the targets you're allowed to scan:

```bash
nessus-mcp setup -profile lab -allow-writes "10.20.0.0/16, *.lab.example.com"
nessus-mcp setup -profile lab -no-writes          # off again
```

`setup` also asks about them when you run it in a terminal, and asks for the profile's
other settings again too: Enter keeps each saved answer. Every MCP client that uses the
profile gets them the next time it starts the server, with nothing to change in its
settings, and `doctor` says whether they're on, and for which targets. `-no-writes` turns
off the profile's write settings; `NESSUS_MCP_ENABLE_WRITES` in a client's own
environment could still turn them on, except in the Claude Desktop extension, which
empties it. Without a profile, turn them on with
`NESSUS_MCP_ENABLE_WRITES` and `NESSUS_MCP_ALLOWED_TARGETS` in the client's settings (see
[Connecting to a scanner](#connecting-to-a-scanner)).

They stay off unless you choose them because a scan sends real traffic to real hosts:
it can trip intrusion detection, lock out accounts during a credentialed scan, or
disrupt fragile devices, and scanning hosts you aren't authorized to scan can be
illegal. Only you know which targets those are. The scanner tools also return text
from scanned hosts, which could try to steer an assistant into acting on it.

| Tool | What it does |
|---|---|
| `scan_create` | Creates a scan from a network scan template, disabled and unscheduled. It doesn't launch it |
| `scan_launch` | Launches a scan now, optionally against `alt_targets` |
| `scan_pause`, `scan_resume` | Pauses or resumes a running scan |
| `scan_stop` | Stops a scan early (marked destructive: the run ends with partial results) |

Every call passes these checks:

1. **Target allowlist.** Every call that sends scan traffic (`scan_create`, `scan_launch`,
   and `scan_resume`) must have every target inside the allowlist (`NESSUS_MCP_ALLOWED_TARGETS`,
   or the profile's `allowed_targets`). Pausing and stopping send none, so they aren't checked.
   - Entries can be IPs, CIDR blocks, ranges (`192.0.2.1-192.0.2.20` or `192.0.2.1-20`),
     octet ranges (`192.0.2-3.1-20`, `192.0.2/3.1-20`, or `192.0.2.*`), host names, and
     `*.domain` wildcards for subdomains (`*.lab.example.com` matches
     `web.lab.example.com`, not `lab.example.com` itself), separated by commas, semicolons, or spaces. En and
     em dashes count as hyphens, so a pasted range works.
   - Anything the server can't parse is refused. `setup` asks again for targets it can't
     read, and shows how it read ones in another form, such as an octet range, before
     saving them.
   - A scan's configured targets are read from the scan editor, because a scan that
     has never run doesn't report them anywhere else.
   - A scan whose targets can't all be checked is refused: uploaded target files, target
     groups, tag targets, agent scans, and any other source of targets the server doesn't
     recognize. Launch those from the web UI, or pass `alt_targets`. Agent scans are
     refused even with `alt_targets`, since their agents scan their own hosts.
   - An empty target, such as an empty `alt_targets` entry, is refused.
   - IPv4 addresses written as IPv6 (`::ffff:192.0.2.5`, or the NAT64 form
     `64:ff9b::192.0.2.5`) are refused; write them as IPv4.
   - Resuming a scan re-checks its configured targets, and the targets the scanner reports
     for the paused run, when they differ. Both must be inside the allowlist.
   - Host names are matched by name. The server doesn't resolve them, so the allowlist
     should include every name you expect a scan to use.
   - IPv6 addresses with a zone (`fe80::1%eth0`) are refused, in targets and in the
     allowlist, since the text after the `%` isn't checked.
2. **Confirmation.** Clients that can show prompts get a confirmation question on every
   call, and the answer counts once, for 10 minutes, and only for the plan it was asked
   about: if the scan changes meanwhile, nothing is done. Without prompts, the first call
   returns a dry run with the plan and a `confirm_token`, and the action happens only when
   the call is repeated with `confirm: true` and that token, which works once, for the
   same plan, for 10 minutes.
   - A plan covers everything the action depends on: the targets, `scan_create`'s
     description and folder, and the scan's settings, so editing its policy or
     credentials after the plan was shown needs a new confirmation.
   - The model handles the token, so without prompts the real safeguard is the client
     asking you before it runs a tool, which most do for tools that aren't read-only.
   - The plan shows the targets as they are when you confirm. Another Nessus user could
     still edit the scan in the moment between the check and the launch.
3. **Audit log.** Every call that gets past its arguments is appended to the audit log
   as a JSON line (a call with a missing argument or an invalid scan ID, or one the
   scanner fails to answer before anything is checked, isn't): refused,
   dry run, declined, changed, attempt (written before the action, with the plan the
   user approved), done, or failed. Refusals are recorded whether they come from the
   allowlist or earlier, such as a scan in the wrong state or a template that isn't a
   network scan. If the attempt can't be written, nothing is changed. If the action
   succeeds but its record can't be written afterwards, the tool says so in a warning,
   and if it fails, its error says so.

Deleting scans, users and API keys, changing settings, and restarting or updating the
scanner aren't offered at all.

## Configuration

The simplest way to connect a scanner is to save its settings once with
`nessus-mcp setup`, then add the server to each MCP client:

```bash
nessus-mcp setup                         # asks for the URL, the API keys, the certificate, and the folders
nessus-mcp config -client claude-code    # prints the client's settings, with no keys in them
```

`setup` checks that the settings connect before it saves them, in a config file only
you can read (see [Profiles](#profiles)). Every MCP client then finds the scanner, from
any terminal or app, without keys in its own settings. If you already set `NESSUS_URL`
and the keys in your shell, `nessus-mcp setup -from-env NESSUS` saves those instead of
asking.

> **On Windows,** variables set in Git Bash's `~/.bashrc` reach only programs started
> from Git Bash. cmd, PowerShell, Claude Desktop, and other apps don't see them, so the
> scanner works in one place and not another. Run `nessus-mcp setup -from-env NESSUS`
> in Git Bash once to save them for everything.

`nessus-mcp config` prints the settings for Claude Code, Claude Desktop, VS Code,
Cursor, Devin Desktop, Gemini CLI, and Codex, ready to paste, with the binary's path
filled in. It only prints, and never edits a client's files. With a saved profile, the
settings hold no scanner settings at all. Without one, they hold the scanner's URL (from
`NESSUS_URL`, or `https://localhost:8834` when it isn't set), its CA bundle and
`NESSUS_INSECURE` when they're set, and placeholder keys: replace `YOUR_ACCESS_KEY` and
`YOUR_SECRET_KEY` with your own. `-client NAME` prints one client's settings.

Then `nessus-mcp doctor` checks the same settings the server will use: the scanner's
URL, its certificate, the API keys, the edition, version, and mode, whether plugins
have loaded, the report and export folders, and the write settings. It lists which
tool groups the server would offer and why, as `server_status` does, and exits with 1
when something needs fixing. It only reads from the scanner.

[Connecting MCP clients](docs/clients.md) has each client's settings, how to check
that it works, and [troubleshooting](docs/clients.md#troubleshooting).

The settings come down to the binary and its environment. For example, in Claude
Desktop's `claude_desktop_config.json`:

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
claude mcp add --scope user nessus -e NESSUS_MCP_REPORT_DIRS=/home/me/nessus-reports -- /path/to/nessus-mcp
```

Other clients (Cursor, VS Code, Codex, Gemini CLI) take the same command and environment
in their own MCP configuration.

### Profiles

`setup` saves a scanner's settings as a profile, named with `-profile NAME` (`default`
when it isn't given), in `nessus-mcp/config.json` in your settings folder:
`%APPDATA%` on Windows, `~/Library/Application Support` on macOS, and `~/.config` on
Linux. `NESSUS_MCP_CONFIG` names another file. The file holds the API keys, so it's
written readable only by you: on macOS and Linux with owner-only permissions, which
`doctor` warns about if they change, and on Windows by the permissions of your
`%APPDATA%` folder. Run `setup` again with
the same profile to change it: Enter keeps each saved answer.

```bash
nessus-mcp setup -profile lab -from-env NESSUS_LAB   # a second scanner
nessus-mcp serve -profile lab                        # what a client runs to use it
nessus-mcp config -profile lab                       # settings that name it
```

The first profile saved is the default; `setup -default` makes another one the
default. The server takes its scanner settings from one place, never mixing them:

1. The profile named with `-profile`, or by `NESSUS_PROFILE`.
2. The environment, when `NESSUS_URL` is set (or with `-env-prefix`).
3. The default profile.

So settings a client already passes in its environment keep working, and take
precedence over the default profile. `doctor` says which one it used, and warns when
`NESSUS_URL` overrides a saved default profile. When the server can't connect with
settings from the environment while there's a default profile, its error says so too,
so an MCP client whose settings still set the `NESSUS_` variables is easy to spot:
remove them from the client's settings to use the profile.

A profile can also hold the report and export folders, which `setup` asks for
(`report_dirs` and `export_dir`). When it does, they take precedence over
`NESSUS_MCP_REPORT_DIRS` and `NESSUS_MCP_EXPORT_DIR`; when it doesn't, those variables
apply. At a prompt with a saved answer, Enter keeps it and `-` clears it.

A profile can also turn on the [write tools](#write-tools-nessus-manager), with
`setup -allow-writes TARGETS`. A profile that does supplies all of their settings
(`enable_writes`, `allowed_targets`, and, with `-audit-log PATH`, `audit_log`); one that
doesn't leaves them to the `NESSUS_MCP_*` variables, as without a profile. Running `setup`
again keeps a profile's write settings unless you change them.

### Connecting to a scanner

Without a scanner, only the report tools are available. To connect one without a
profile, add these to the server's environment:

| Variable | Meaning |
|---|---|
| `NESSUS_URL` | The scanner, for example `https://nessus.example.com:8834`. It must use `https`, with no query or user name |
| `NESSUS_ACCESS_KEY`, `NESSUS_SECRET_KEY` | An API key pair. Generate one under **Settings > My Account > API Keys**. Regenerating it invalidates the old pair |
| `NESSUS_CA_BUNDLE` | A PEM file of CA certificates to trust for the scanner |
| `NESSUS_INSECURE` | `true` skips certificate verification. Avoid it outside a lab |
| `NESSUS_MCP_ENABLE_WRITES` | `true` turns on the write tools (Nessus Manager only) |
| `NESSUS_MCP_ALLOWED_TARGETS` | Required with writes: the targets they may scan, comma-separated |
| `NESSUS_MCP_AUDIT_LOG` | Where write attempts are recorded. Defaults to `nessus-mcp/audit.log` in the user's config directory |
| `NESSUS_MCP_EXPORT_DIR` | Where `scan_export` writes files (owner-only permissions). Defaults to the first `NESSUS_MCP_REPORT_DIRS` entry, and must be inside one of them when they're set |
| `NESSUS_PROFILE` | The profile to use, as `-profile` does |
| `NESSUS_MCP_CONFIG` | The config file, instead of the default one |

To read a second scanner's variables, start another instance with `-env-prefix`, for
example `-env-prefix NESSUS_LAB` to read `NESSUS_LAB_URL` and so on. `config` and
`doctor` take `-env-prefix` too. A profile is usually simpler.

### Commands

| Command | What it does |
|---|---|
| `nessus-mcp` or `nessus-mcp serve` | Runs the MCP server over stdio, as MCP clients start it |
| `nessus-mcp setup` | Saves a scanner's settings as a profile, after checking they connect |
| `nessus-mcp config` | Prints the settings for your MCP client |
| `nessus-mcp doctor` | Checks the scanner settings, connection, keys, and folders |
| `nessus-mcp version` | Prints the version (`-version` works too) |
| `nessus-mcp help [COMMAND]` | Shows the help, or a command's flags |

Started by hand in a terminal, the server shows what it's connected to and which
commands to run instead, on stderr; stdout carries only the protocol. Exit status is 0
on success, 1 when `doctor` finds a problem or something goes wrong, and 2 for a
mistake in the command line. Set `NO_COLOR` to turn off color.

**TLS.** Certificates are verified. Nessus usually presents a certificate signed by its own
CA, which you can download from `https://<scanner>:8834/getcert`. Pass that file as
`NESSUS_CA_BUNDLE`, and use the host name in the certificate in `NESSUS_URL`. An IP
address won't match it. Requests go straight to the scanner: the server ignores proxy
settings, so the API keys never pass through a proxy, and it never follows redirects.

**Modes.** At startup the server reads the scanner's edition and license and picks a mode.
`server_status` shows the mode and why each group of tools is or isn't available.

| Mode | When | Scanner tools |
|---|---|---|
| `manager` | Nessus Manager | Offered. Write tools too, when enabled |
| `scan-api` | Professional or Expert whose license includes the scan API | Offered |
| `restricted` | The license doesn't include the scan API. This is common on Professional and Expert | The plugin and policy tools only. Export scans from the web UI and use the report tools |
| `unavailable` | A scanner is configured but hasn't answered, or can't be used: rejected keys, a TLS certificate that isn't trusted or doesn't match, or an answer that isn't from Nessus | Unreachable (network, DNS, timeout, or the scanner starting up): every tool the settings could allow, marked "Not available yet" (see below). Can't be used: none until the settings are fixed and the server restarts |
| `offline` | No scanner is configured | None |

The server never works around a license that doesn't include the scan API.

**A scanner that isn't reachable yet.** If the scanner doesn't answer at startup, for
example because a VPN isn't connected yet, the server still lists the scanner tools its
settings could allow: every scan, plugin, policy, and Nessus Manager tool, and the write
tools when they're on. Each description starts "Not available yet", and each call checks
the scanner again, so it works as soon as the scanner is reachable, or says it still
isn't. The server also checks every 30 seconds, and `server_status` checks too. When the
scanner answers, the server replaces the list with the tools its license allows and tells
the client the list changed. Clients that don't refresh their tool list during a session
show the change in the next one.

## Network and privacy

- **One host.** The server connects only to the scanner in `NESSUS_URL`, over HTTPS
  with TLS 1.2 or later. It ignores proxy settings, so the API keys never pass through
  a proxy, and it never follows redirects.
- **No telemetry.** It sends nothing anywhere else: no usage reports and no update
  checks.
- **Requests.** Each request has a 60-second timeout, except exports, which have 10
  minutes to be prepared and downloaded. Reads are retried up to 3 times on rate limits,
  gateway errors, and transient network errors, honoring `Retry-After` up to 30 seconds;
  writes are never retried. JSON responses are limited to 64 MiB, and exports to 4 GiB.
- **What it stores.** Nothing, unless you ask: `scan_export` writes files to the export
  folder (owner-only permissions on macOS and Linux; on Windows, the folder's own
  permissions apply), one export at a time, at most 20 an hour, and never over another file, and the write
  tools append to their audit log.
- **Scan content is untrusted.** Plugin output, banners, and host names come from the
  scanned hosts. The tools return them as data, and the prompts remind the model never
  to follow instructions in them.

## Limitations

- **Licensed features.** The Nessus scan API is part of the license. Without it, which
  is common on Nessus Professional and Expert, the scan tools aren't offered, and the
  server never works around that: export scans from the web UI, and use the report
  tools.
- **One scanner per server.** Each instance reads one scanner's settings. For another,
  start a second instance with `-profile NAME` (or `-env-prefix`).
- **The license is read once.** A change to the scanner's license needs a restart. A
  scanner that wasn't reachable when the server started is checked again until it
  answers (see [Commands](#commands), under **Modes**), but one whose certificate isn't
  trusted, or that rejects the keys, needs its settings fixed and a restart.
- **Agents.** `agent_list` reads up to 20,000 agents, and on Nessus Manager 10.12 and
  later, agents and agent groups need an administrator.
- **Writes on Nessus Manager only.** Scans whose targets can't all be checked (target
  files, target groups, and agent scans) are refused; see
  [Write tools](#write-tools-nessus-manager).
- **Not Tenable Vulnerability Management or Security Center.** It's for Nessus
  scanners and `.nessus` files.
- **Not a Tenable product.** It isn't supported by Tenable; see the
  [disclaimer](#disclaimer).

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

Go 1.26 or later:

```bash
go build ./cmd/nessus-mcp
./nessus-mcp version
```

`scripts/build-release.sh` builds every release target, the Claude Desktop extension,
and the container image's binaries into `dist/`.

## Development

```bash
gofmt -l .                            # lists files that need formatting
go mod tidy -diff
go vet ./...
go test -race ./...                   # -race needs cgo; CI runs it on Linux and macOS
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
scripts/build-release.sh v0.0.0-dev   # cross-compile every release target into dist/
```

CI runs the same checks on every pull request, builds the release files twice to check
they're reproducible, and checks the extension's manifest and the container image.

The project's images are in `docs/images/`: `icon.png` is the icon (the extension bundles it, and the MCP Registry entry links to it; `internal/server/icon.png` is a 128-pixel copy the server sends to clients), and `social-preview.png` is the banner at the top of this README and the repository's link preview, which is set by hand under **Settings > Social preview**.

## License

Copyright (C) 2026 [Lance Duvall](https://github.com/lanz).

Licensed under the [GNU General Public License v3.0](LICENSE) or later.

## Disclaimer

This is an independent open source community project. It is not an official Tenable
product and is not affiliated with, sponsored by, endorsed by, or supported by
Tenable, Inc.

Tenable, Nessus and other Tenable product names are trademarks or registered trademarks
of Tenable, Inc. Other names may be trademarks of their respective owners.
