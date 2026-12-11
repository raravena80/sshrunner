# sshrunner [![Go Report Card](https://goreportcard.com/badge/github.com/raravena80/sshrunner)](https://goreportcard.com/report/github.com/raravena80/sshrunner) [![Apache Licensed](https://img.shields.io/badge/license-Apache2.0-blue.svg)](https://raw.githubusercontent.com/raravena80/sshrunner/main/LICENSE)

`sshrunner` is an **agent-friendly parallel SSH command and script runner** with structured JSON/JSONL output, error classification, safety guardrails (`--read-only`, `--dry-run`, `--canary`), named inventory groups, and a built-in **Model Context Protocol (MCP)** server.

## Features

- **Structured Agent Output (`--output json | jsonl`)**: Captures per-host `stdout`, `stderr`, `exit_code`, `duration_ms`, output truncation status, and actionable `error_category` enums (`policy_blocked`, `auth_failed`, `connection_refused`, `host_unreachable`, `timeout`, `command_failed`, `skipped_canary_failed`).
- **Built-in MCP Server (`sshrunner mcp`)**: Native JSON-RPC 2.0 MCP server over `stdio` exposing `ssh_exec`, `ssh_list_inventory`, and `ssh_check_connectivity` for Claude Code, Antigravity, Codex, and Cursor.
- **Agent Safety Guardrails**:
  - `--read-only`: Blocks destructive commands (`rm -rf`, `mkfs`, `reboot`, `systemctl stop/restart`, `kill`, firewall flushes, package removals).
  - `--dry-run`: Validates policy and resolves targets without opening SSH connections.
  - `--canary N`: Runs on `N` canary hosts first; automatically aborts remaining hosts if any canary fails.
  - `--max-output-bytes`: Caps per-host stream output (default 64 KB) so runaway logs never overflow an agent's context window.
- **Script & Structured Input Modes**: Execute local scripts remotely via `--script ./diagnose.sh` or pass a single JSON request via `--input-json '{...}'` to avoid complex shell quoting.
- **Named Host Groups (`--group`)**: Define reusable host groups with optional per-group `user`, `port`, and `key` overrides in `~/.sshrunner.yaml`.

## Usage

```text
Usage:
  sshrunner [flags]
  sshrunner [command]

Available Commands:
  inventory   List configured default machines and named host groups as JSON
  mcp         Start the built-in Model Context Protocol (MCP) server over stdio
  schema      Print machine-readable JSON schema and capabilities for AI agents

Flags:
  -s, --agentsocket string     Socket for the SSH agent
      --canary int             Run on N canary hosts first; abort remaining hosts if any canary fails
  -c, --command string         Command to run
  -P, --concurrency int        Maximum number of concurrent SSH connections (default 20)
      --config string          config file (default is $HOME/.sshrunner.yaml)
      --dry-run                Validate policy and resolve targets without opening SSH connections
  -g, --group strings          Named host groups from config file (sshrunner.groups.<name>)
  -h, --help                   help for sshrunner
      --input-json string      Structured JSON payload overriding execution options
  -k, --key string             SSH key to use for authentication, full path
  -m, --machines strings       Hosts to run command on (host or host:port)
      --max-output-bytes int   Maximum bytes captured per stream (stdout/stderr) per host (default 65536)
  -o, --output string          Output format: text, json, or jsonl (default "text")
  -p, --port int               SSH port to connect to (default 22)
      --read-only              Block destructive commands (rm -rf, mkfs, reboot, systemctl stop, etc.)
      --script string          Local script file to execute remotely over SSH
      --stdin string           Standard input string to pipe to the remote command
  -t, --timeout int            Per-host connection and command timeout in seconds (default 10)
  -a, --useagent               Use SSH agent for authentication
  -u, --user string            User to run the command as
```

## Examples

Run a command across two servers:
```bash
$ sshrunner -c "mkdir -p /tmp/tmpdir" -m 10.0.1.10,10.0.1.11
```

Run a read-only diagnostic check on a named group with structured JSON output and 1 canary host:
```bash
$ sshrunner --group prod-web -c "uptime && df -h" --output json --read-only --canary 1
```

Execute a local script remotely across hosts:
```bash
$ sshrunner --script ./diagnose.sh --group prod-web --output json
```

Start the MCP server over `stdio` (in read-only mode):
```bash
$ sshrunner mcp --read-only
```

## Configuration (`~/.sshrunner.yaml`)

```yaml
sshrunner:
  user: ubuntu
  key: /Users/username/.ssh/id_ed25519
  useagent: true
  timeout: 15
  concurrency: 20
  read_only: false
  machines:
    - 172.16.1.1
    - 172.16.1.2
  groups:
    prod-web:
      description: Production web servers
      user: deploy
      port: 22
      machines:
        - 10.0.1.10
        - 10.0.1.11
    db-replicas:
      description: Read-only database replicas
      user: postgres
      port: 2222
      machines:
        - 10.0.2.10:2222
```

## AI Agent Integration

See [SKILL.md](SKILL.md) for instructions on using `sshrunner` from Claude Code, Antigravity, Codex, or any MCP-compatible client.
