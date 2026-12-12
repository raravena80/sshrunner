# sshrunner [![CI](https://github.com/raravena80/sshrunner/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/raravena80/sshrunner/actions/workflows/ci.yml) [![Go Reference](https://pkg.go.dev/badge/github.com/raravena80/sshrunner.svg)](https://pkg.go.dev/github.com/raravena80/sshrunner) [![Go Version](https://img.shields.io/github/go-mod/go-version/raravena80/sshrunner)](https://github.com/raravena80/sshrunner/blob/main/go.mod) [![Release](https://img.shields.io/github/v/tag/raravena80/sshrunner?label=release)](https://github.com/raravena80/sshrunner/tags) [![golangci-lint](https://img.shields.io/badge/golangci--lint-passing-brightgreen)](https://github.com/raravena80/sshrunner/actions/workflows/ci.yml) [![MCP](https://img.shields.io/badge/MCP-stdio-blueviolet)](https://modelcontextprotocol.io) [![Apache Licensed](https://img.shields.io/badge/license-Apache2.0-blue.svg)](https://raw.githubusercontent.com/raravena80/sshrunner/main/LICENSE)

`sshrunner` is an **agent-friendly parallel SSH command, script, and file runner** with structured JSON/JSONL output, fleet output deduplication, ProxyJump bastion tunneling, `~/.ssh/config` & `known_hosts` support, safety guardrails (`--read-only`, `--dry-run`, `--canary`), named inventory groups, and a built-in **Model Context Protocol (MCP)** server.

<p align="center">
  <img src="assets/demo.svg" alt="sshrunner animated terminal demo" width="860">
</p>

## Features

- **Structured Agent Output (`--output json | jsonl`)**: Captures per-host `stdout`, `stderr`, `exit_code`, `duration_ms`, retry `attempts`, output truncation status, and actionable `error_category` enums (`policy_blocked`, `host_key_mismatch`, `auth_failed`, `connection_refused`, `host_unreachable`, `timeout`, `command_failed`, `skipped_canary_failed`).
- **Fleet Output Deduplication (`--dedupe`) & Drift Diffing (`--diff`)**: Automatically groups hosts with identical `(exit_code, stdout, stderr)` into `unique_outputs` and computes a unified line diff for outlier hosts against the majority baseline so AI agents and operators can immediately spot fleet drift.
- **Built-in MCP Server (`sshrunner mcp`)**: Native JSON-RPC 2.0 MCP server over `stdio` exposing `ssh_exec`, `ssh_upload`, `ssh_list_inventory`, and `ssh_check_connectivity`.
- **ProxyJump Bastion, `~/.ssh/config`, & `known_hosts`**:
  - Tunnel through a jump host via `--jump` / `-J user@bastion:22` (or `ProxyJump` in `~/.ssh/config`).
  - Automatically resolves `Host` aliases (`HostName`, `User`, `Port`, `IdentityFile`, `ProxyJump`) from `~/.ssh/config`.
  - Verify host keys against `~/.ssh/known_hosts` with `--strict-host-key` or `--known-hosts`.
- **Resilience & File Upload**:
  - `--retries N` (`-r`): Retries transient connection/timeout failures with exponential backoff.
  - `--upload local_path:remote_path`: Uploads a local file across target hosts over SSH (preserving file permissions) before running an optional command.
- **Agent Safety Guardrails**:
  - `--read-only`: Blocks file uploads and destructive commands (`rm -rf`, `mkfs`, `reboot`, `systemctl stop/restart`, `kill`, firewall flushes, package removals).
  - `--dry-run`: Validates policy and resolves targets without opening SSH connections.
  - `--canary N`: Runs on `N` canary hosts first; automatically aborts remaining hosts if any canary fails.
  - `--max-output-bytes`: Caps per-host stream output (default 64 KB) so runaway logs never overflow an agent's context window.

## Architecture

```mermaid
flowchart LR
    Agent["Human SRE / AI Agent"] --> CLI["sshrunner CLI or MCP (stdio)"]
    CLI --> Policy["Safety Guardrails (--read-only / --dry-run)"]
    Policy --> Canary["Canary Stage (--canary N)"]
    Canary -->|Pass| Fleet["Parallel Fleet Execution (--concurrency / -J Bastion)"]
    Canary -->|Fail| Abort["Abort Remaining Hosts (skipped_canary_failed)"]
    Fleet --> Dedupe["Deduplication & Drift Diff (--dedupe / --diff)"]
```

## Installation

```bash
# Homebrew (macOS & Linux)
brew install raravena80/tap/sshrunner

# Go Install
go install github.com/raravena80/sshrunner@latest
```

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
      --dedupe                 Group identical host outputs into unique_outputs to highlight fleet outliers
      --diff                   Compute unified drift diff for outlier host outputs against majority baseline (implies --dedupe)
      --dry-run                Validate policy and resolve targets without opening SSH connections
      --exclude strings        Filter target hosts by exclude glob pattern (e.g. '*-canary')
      --from-ssh-config        Auto-discover concrete Host aliases from ~/.ssh/config
  -g, --group strings          Named host groups from config file (sshrunner.groups.<name>)
  -h, --help                   help for sshrunner
      --hosts-cmd string       Shell command to dynamically discover target hosts (stdout newline/space/comma or JSON array)
      --hosts-file string      Read target hosts from file path or '-' for stdin
  -H, --include strings        Filter target hosts by include glob pattern (e.g. 'prod-web-*')
      --input-json string      Structured JSON payload overriding execution options
  -J, --jump string            Connect via ProxyJump / bastion host ([user@]host[:port])
  -k, --key string             SSH key to use for authentication, full path
      --known-hosts string     Path to known_hosts file (enables host key verification)
  -m, --machines strings       Hosts to run command on (host, alias, or host:port)
      --max-output-bytes int   Maximum bytes captured per stream (stdout/stderr) per host (default 65536)
  -o, --output string          Output format: text, json, or jsonl (default "text")
  -p, --port int               SSH port to connect to (default 22)
      --read-only              Block destructive commands and file uploads
  -r, --retries int            Number of retries on transient connection or timeout errors
      --script string          Local script file to execute remotely over SSH
      --ssh-config string      Path to OpenSSH config file (defaults to ~/.ssh/config)
      --stdin string           Standard input string to pipe to the remote command
      --strict-host-key        Verify host keys against ~/.ssh/known_hosts
  -t, --timeout int            Per-host connection and command timeout in seconds (default 10)
      --upload string          Upload local file to remote path (format: local_path:remote_path)
  -a, --useagent               Use SSH agent for authentication
  -u, --user string            User to run the command as
```

## Examples

Run a read-only diagnostic check on a named group with structured JSON output, output deduplication, and 1 canary host:
```bash
$ sshrunner --group prod-web -c "uptime && df -h" --output json --dedupe --read-only --canary 1
```

Auto-discover hosts from `~/.ssh/config` filtered by glob pattern, or dynamically query AWS EC2 via `awsvm`:
```bash
$ sshrunner --from-ssh-config --include "prod-web-*" --exclude "*-canary" -c "uptime" --diff
$ sshrunner --hosts-cmd "awsvm exec prod aws ec2 describe-instances --filters Name=instance-state-name,Values=running --query 'Reservations[].Instances[].PrivateIpAddress' --output text" -c "df -h" --output json
```

Connect through a bastion jump host with automatic retries:
```bash
$ sshrunner -m 10.0.1.10,10.0.1.11 -J ubuntu@bastion.example.com:22 -c "uname -a" --retries 2
```

Upload a file across a host group and verify it:
```bash
$ sshrunner --group prod-web --upload ./app.conf:/etc/app/app.conf -c "ls -l /etc/app/app.conf"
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
  retries: 1
  dedupe: false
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
    aws-prod-api:
      description: Dynamically discovered AWS EC2 API fleet
      user: ubuntu
      hosts_cmd: "awsvm exec prod aws ec2 describe-instances --filters Name=tag:Role,Values=api Name=instance-state-name,Values=running --query 'Reservations[].Instances[].PrivateIpAddress' --output text"
    ssh-bastions:
      description: Auto-discovered bastion hosts from ~/.ssh/config
      ssh_config: "bastion-*"
    db-replicas:
      description: Read-only database replicas
      user: postgres
      port: 2222
      machines:
        - 10.0.2.10:2222
```

## AI Agent Integration

Auto-register `sshrunner` in Claude Code (`~/.claude.json`), Cursor (`~/.cursor/mcp.json`), and Antigravity with a single command:
```bash
$ sshrunner mcp --install --read-only
```

See [SKILL.md](SKILL.md) for instructions on using `sshrunner` from Claude Code, Antigravity, Codex, or any MCP-compatible client.

## Part of the Agent-Native Infrastructure Toolkit

| Tool | Description | Install |
| :--- | :--- | :--- |
| **[`sshrunner`](https://github.com/raravena80/sshrunner)** | Parallel SSH command, script, and file runner with fleet drift diffing (`--diff`), ProxyJump bastion support, canary rollouts, and MCP server | `brew install raravena80/tap/sshrunner` |
| **[`ya`](https://github.com/raravena80/ya)** | Parallel SSH command runner and recursive SCP file/directory copier (`ya scp -r`) with glob filtering, drift diffing, and MCP server | `brew install raravena80/tap/ya` |
| **[`awsvm`](https://github.com/raravena80/awsvm)** | AWS configuration & environment manager with `.awsvm` local overrides, safety guardrails, and MCP server | `brew install raravena80/tap/awsvm` |
| **[`gotestsshd`](https://github.com/raravena80/gotestsshd)** | Lightweight embeddable SSH and SCP server in Go with fault injection for integration testing | `go get github.com/raravena80/gotestsshd` |
