# Connecting MCP clients

How to add the Nessus MCP server to each MCP client. First, [install it](../README.md#install), and save your scanner's settings once with `nessus-mcp setup` (see [Profiles](../README.md#profiles)), so no client needs the API keys. Then:

```bash
nessus-mcp config
```

prints every client's settings below with this computer's path to the binary already filled in, and quoted correctly; `-client NAME` prints one (`claude-code`, `claude-desktop`, `vscode`, `cursor`, `devin-desktop`, `gemini`, or `codex`). It only prints, and never edits a client's files. With a saved profile, the settings hold no scanner settings. Without one, they hold your scanner's URL (from `NESSUS_URL`) and placeholder keys: replace `YOUR_ACCESS_KEY` and `YOUR_SECRET_KEY` with a key pair from **Settings > My Account > API Keys** in Nessus.

In the examples, `/path/to/nessus-mcp` is the binary's full path. On Windows, JSON needs doubled backslashes (`"C:\\tools\\nessus-mcp.exe"`), and shell commands take forward slashes. For `.nessus` reports only, with no scanner, leave out the `NESSUS_URL` and key variables.

The keys go in the client's settings file, in plain text, so keep that file to yourself. Use an API user with only the access it needs; listing agents and agent groups on Nessus Manager 10.12 and later needs an administrator.

- [Claude Desktop](#claude-desktop)
- [Claude Code](#claude-code)
- [VS Code](#vs-code)
- [Cursor](#cursor)
- [Devin Desktop (formerly Windsurf)](#devin-desktop-formerly-windsurf)
- [Gemini CLI](#gemini-cli)
- [Codex](#codex)
- [Check that it works](#check-that-it-works)
- [The container image](#the-container-image)
- [Troubleshooting](#troubleshooting)

## Claude Desktop

**The easiest way:** download `nessus-mcp_<version>.mcpb` from the [latest release](https://github.com/lanz/nessus-mcp/releases/latest) and open it, or drag it onto **Settings > Extensions**. Claude Desktop asks for the scanner's URL, the API keys (which it treats as secrets), a CA certificate, and the report and export folders, or the name of a profile saved with `nessus-mcp setup`. Every setting is optional. With the scanner's settings empty, the extension uses the default profile, if there is one; with none, the report tools still work. The write tools come only from a profile that turns them on, with `nessus-mcp setup -allow-writes TARGETS`: name it in the extension's **Profile** setting, or make it the default. If the scanner isn't reachable when Claude Desktop starts, for example before a VPN connects, its tools are listed as "Not available yet", and work once it's reachable: each call checks it again, and the server checks every 30 seconds.

**Or, with a binary you installed:** choose **Settings > Developer > Edit Config**, and add the server to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "nessus": {
      "command": "/path/to/nessus-mcp",
      "env": {
        "NESSUS_URL": "https://nessus.example.com:8834",
        "NESSUS_ACCESS_KEY": "YOUR_ACCESS_KEY",
        "NESSUS_SECRET_KEY": "YOUR_SECRET_KEY",
        "NESSUS_MCP_REPORT_DIRS": "/home/me/nessus-reports"
      }
    }
  }
}
```

Then quit and reopen Claude Desktop.

## Claude Code

```bash
claude mcp add --scope user nessus \
  -e NESSUS_URL=https://nessus.example.com:8834 \
  -e NESSUS_ACCESS_KEY=YOUR_ACCESS_KEY -e NESSUS_SECRET_KEY=YOUR_SECRET_KEY \
  -- /path/to/nessus-mcp
```

`--scope user` makes it available in every project. The server's name goes before `-e`, which takes any number of values; `--` ends them. `/mcp` shows the server and its tools, and its prompts appear as slash commands, such as `/mcp__nessus__triage-scan`.

## VS Code

In GitHub Copilot's agent mode, MCP servers come from `mcp.json`: `.vscode/mcp.json` in a workspace, or your user `mcp.json` (**MCP: Open User Configuration** in the Command Palette). VS Code can ask for the keys when the server starts, so they're never written to the file:

```json
{
  "inputs": [
    { "type": "promptString", "id": "nessus-access-key", "description": "Nessus access key", "password": true },
    { "type": "promptString", "id": "nessus-secret-key", "description": "Nessus secret key", "password": true }
  ],
  "servers": {
    "nessus": {
      "type": "stdio",
      "command": "/path/to/nessus-mcp",
      "env": {
        "NESSUS_URL": "https://nessus.example.com:8834",
        "NESSUS_ACCESS_KEY": "${input:nessus-access-key}",
        "NESSUS_SECRET_KEY": "${input:nessus-secret-key}"
      }
    }
  }
}
```

Start the server from the **Start** link above its entry, or from **MCP: List Servers**. Choose **Agent** in the Chat view, and the tools appear under **Configure Tools**.

## Cursor

In `~/.cursor/mcp.json` (every project) or `.cursor/mcp.json` (one project):

```json
{
  "mcpServers": {
    "nessus": {
      "command": "/path/to/nessus-mcp",
      "env": {
        "NESSUS_URL": "https://nessus.example.com:8834",
        "NESSUS_ACCESS_KEY": "YOUR_ACCESS_KEY",
        "NESSUS_SECRET_KEY": "YOUR_SECRET_KEY"
      }
    }
  }
}
```

The server appears in **Cursor Settings**, in its MCP section, where you can turn it on and off. Keep a project's `.cursor/mcp.json` out of version control when it holds keys.

## Devin Desktop (formerly Windsurf)

Windsurf is now called Devin Desktop. In its Agents window, open **Customize > MCPs**, choose **This computer**, and open the config file, or edit it directly: `~/.config/devin/mcp_config.json` (on Windows, `%APPDATA%\devin\mcp_config.json`):

```json
{
  "mcpServers": {
    "nessus": {
      "command": "/path/to/nessus-mcp",
      "env": {
        "NESSUS_URL": "https://nessus.example.com:8834",
        "NESSUS_ACCESS_KEY": "YOUR_ACCESS_KEY",
        "NESSUS_SECRET_KEY": "YOUR_SECRET_KEY"
      }
    }
  }
}
```

Refresh the list under **This computer** to load it. By default, Devin Desktop asks before each tool call. Versions from before the rename read `~/.codeium/windsurf/mcp_config.json` instead.

## Gemini CLI

In `~/.gemini/settings.json` (every project) or `.gemini/settings.json` (one project):

```json
{
  "mcpServers": {
    "nessus": {
      "command": "/path/to/nessus-mcp",
      "env": {
        "NESSUS_URL": "https://nessus.example.com:8834",
        "NESSUS_ACCESS_KEY": "YOUR_ACCESS_KEY",
        "NESSUS_SECRET_KEY": "YOUR_SECRET_KEY"
      }
    }
  }
}
```

`/mcp` in Gemini CLI lists the servers and their tools.

## Codex

In `~/.codex/config.toml`, which the Codex CLI, the IDE extension, and the desktop app share:

```toml
[mcp_servers.nessus]
command = '/path/to/nessus-mcp'

[mcp_servers.nessus.env]
NESSUS_URL = 'https://nessus.example.com:8834'
NESSUS_ACCESS_KEY = 'YOUR_ACCESS_KEY'
NESSUS_SECRET_KEY = 'YOUR_SECRET_KEY'
```

Single quotes make TOML literal strings, so a Windows path keeps its backslashes as they are (`'C:\tools\nessus-mcp.exe'`). `codex mcp list` shows the servers.

## Check that it works

Run `nessus-mcp doctor` in a terminal with the same variables set. It checks the settings the server will use, connects to the scanner, and lists the tool groups the server will offer, and why.

Then ask something the scanner answers, such as:

> What's this Nessus scanner, and which tools do you have for it?

A good answer comes from `server_status`: the edition, version, mode, and which tool groups are offered. Then try a scan:

> Triage my most recent scan.

Or, for a `.nessus` file, "Summarize /home/me/nessus-reports/week1.nessus". Most clients show the tool calls too.

## The container image

Every client above can run the server from its container image instead of a binary. Use `docker` as the command, pass the variables with `-e` (each takes its value from the client's `env`), and mount a folder of `.nessus` files read-only for the report tools:

```json
{
  "mcpServers": {
    "nessus": {
      "command": "docker",
      "args": ["run", "-i", "--rm",
        "-e", "NESSUS_URL", "-e", "NESSUS_ACCESS_KEY", "-e", "NESSUS_SECRET_KEY",
        "-e", "NESSUS_MCP_REPORT_DIRS=/reports",
        "--mount", "type=bind,src=/home/me/nessus-reports,dst=/reports,readonly",
        "ghcr.io/lanz/nessus-mcp"],
      "env": {
        "NESSUS_URL": "https://nessus.example.com:8834",
        "NESSUS_ACCESS_KEY": "YOUR_ACCESS_KEY",
        "NESSUS_SECRET_KEY": "YOUR_SECRET_KEY"
      }
    }
  }
}
```

Inside the container, `localhost` is the container itself: use the scanner's host name, or, with Docker Desktop, `host.docker.internal` for a scanner on the same computer, if its certificate lists that name. A CA bundle needs mounting too, with `NESSUS_CA_BUNDLE` set to its path in the container. For `scan_export`, mount the reports folder without `readonly`. The image runs as user 65532, not as you, so on Linux (unlike Docker Desktop), that user needs to be able to write to the folder: run the container as yourself with `--user "$(id -u):$(id -g)"`, or give the folder to that user.

## Troubleshooting

`nessus-mcp doctor` checks everything below and says what to fix. The most common problems:

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| The client says the server failed to start | The path is wrong, or a Windows path in JSON has single backslashes | Run `nessus-mcp config -client NAME` and paste its output, which has the right path and escaping |
| "its TLS certificate isn't trusted" | Nessus signs its certificate with its own CA | Download the CA from `https://<scanner>:8834/getcert` and set `NESSUS_CA_BUNDLE` to it |
| "doesn't match the host name" | `NESSUS_URL` uses an IP address, or a name the certificate doesn't list | Use the host name in the scanner's certificate |
| The scanner works in one terminal, but not in the client or another terminal | The variables are set in a shell startup file, such as Git Bash's `~/.bashrc`, which only programs started from that shell see | In that shell, run `nessus-mcp setup -from-env NESSUS` to save them as a profile, and remove the `NESSUS_` variables from the client's settings |
| `doctor` passes in a terminal, but the client can't connect, with an error that the `NESSUS_` variables take precedence over the default profile | The client's own settings still set `NESSUS_URL` and the keys, so it doesn't use the profile `setup` saved (and, without `NESSUS_INSECURE` or `NESSUS_CA_BUNDLE`, can't verify the scanner's certificate) | Remove the `NESSUS_` variables from the client's settings, or run `nessus-mcp config -client NAME` and use its output |
| "the scanner rejected the API keys" | The keys are wrong, or were regenerated in the Nessus UI, which invalidates the old pair | Generate a new pair, and run `nessus-mcp setup` again (or update the client's settings) |
| No scan tools, and `server_status` says mode `restricted` | The scanner's license doesn't include the scan API, which is common on Nessus Professional and Expert | The plugin and policy tools still work. Export scans as `.nessus` files from the web UI, and use the report tools |
| No `scan_export` | No export folder is set | Set `NESSUS_MCP_EXPORT_DIR`, or `NESSUS_MCP_REPORT_DIRS` |
| `agent_list` says it needs an administrator | Nessus Manager 10.12 and later limit agent listings to administrators | Use an administrator's API keys |
| A tool says the scanner is still loading plugins | Nessus is starting, or updating its plugins | Wait for it to finish; `server_status` says when it's ready |
| The scanner's license changed, but the tools didn't | The server reads the license when it starts | Restart the server from the client |
