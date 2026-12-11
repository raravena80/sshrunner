---
name: sshrunner
description: Run SSH commands, local scripts, or file uploads across multiple servers or named inventory groups with structured JSON/JSONL output, output deduplication (--dedupe), ProxyJump bastion tunneling (--jump), known_hosts verification (--strict-host-key), safety guardrails (--read-only, --dry-run, --canary), and a built-in MCP server. Use when diagnosing, inspecting, or managing remote Linux/Unix hosts over SSH.
---

# sshrunner — Agent Usage Guide

`sshrunner` is an agent-friendly parallel SSH execution tool with structured output, fleet output deduplication, ProxyJump bastion tunneling, OpenSSH `~/.ssh/config` resolution, error categorization, output truncation, safety policies, and a built-in Model Context Protocol (MCP) server.

## 1. Quick Discovery

Before executing commands on unfamiliar infrastructure, inspect available host groups and the CLI schema:

```bash
# Inspect configured default machines and named host groups from ~/.sshrunner.yaml
sshrunner inventory

# Inspect full JSON schema for CLI flags, --input-json payload, and output format
sshrunner schema
```

## 2. Recommended CLI Invocation for Agents

Always pass `--output json` (or `-o json`) so you receive structured per-host `stdout`, `stderr`, `exit_code`, `duration_ms`, and `error_category`.
When running across multiple machines, pass `--dedupe` so identical host outputs are grouped into `unique_outputs[]` (making fleet outliers immediately visible while saving context window tokens):

```bash
# Run a read-only diagnostic command on a named group with output deduplication
sshrunner --group prod-web -c "uptime && df -h" --output json --dedupe --read-only

# Connect through a bastion jump host with retries and 1 canary host
sshrunner -m 10.0.1.10,10.0.1.11 -J ubuntu@bastion:22 -c "systemctl status nginx" \
  --output json --read-only --canary 1 --retries 2 --timeout 15
```

### Avoiding Shell Quoting Issues (`--script`, `--upload`, or `--input-json`)

If you need to run a multi-line script, upload a file, or avoid complex shell quoting:

```bash
# Execute a local script file remotely
sshrunner --group prod-web --script ./diagnose.sh --output json --read-only

# Upload a configuration file and run a post-upload verification command
sshrunner --group prod-web --upload ./app.conf:/etc/app/app.conf -c "ls -la /etc/app/app.conf" --output json

# Pass structured JSON input directly
sshrunner --output json --input-json '{
  "groups": ["prod-web"],
  "command": "journalctl -u nginx -n 50 --no-pager",
  "dedupe": true,
  "read_only": true,
  "retries": 1,
  "timeout_seconds": 15,
  "max_output_bytes": 32768
}'
```

## 3. Safety Guardrails & Security

- `--read-only`: Blocks file uploads and destructive commands (`rm -rf`, `mkfs`, `dd of=/dev/...`, `reboot`/`shutdown`, `systemctl stop|restart`, `kill`/`pkill`, `iptables -F`, `apt/yum/apk` mutations) with `error_category: "policy_blocked"`.
- `--dry-run`: Validates `--read-only` policy and resolves target hosts/ports (including `~/.ssh/config` aliases) without opening SSH connections.
- `--canary <N>`: Executes on the first `N` hosts and verifies exit code `0` before running on the rest of the fleet. If any canary fails, remaining hosts are skipped with `error_category: "skipped_canary_failed"`.
- `--strict-host-key` / `--known-hosts <path>`: Enforces host key verification against `~/.ssh/known_hosts` (returns `error_category: "host_key_mismatch"` on unknown or mismatched host keys).
- `--max-output-bytes <bytes>`: Caps `stdout` and `stderr` per host (default `65536` bytes) and sets `"truncated": true`.

## 4. Interpreting `error_category`

Each entry in `results[]` includes an `error_category` when `ok` is `false`:
- `policy_blocked`: Command or upload violated `--read-only` policy.
- `host_key_mismatch`: Remote host key failed `known_hosts` verification.
- `auth_failed`: SSH key or agent authentication failed. Check `--user`, `--key`, or `--useagent`.
- `connection_refused` / `host_unreachable`: Target port is closed or host is down.
- `timeout`: Connection or remote command exceeded `--timeout`.
- `command_failed`: SSH succeeded, but the remote command exited non-zero (check `exit_code` and `stderr`).
- `skipped_canary_failed`: Host was skipped because an earlier canary host failed.

## 5. Built-in MCP Server (`sshrunner mcp`)

`sshrunner` includes a native MCP server over `stdio`. Register it in your agent's MCP configuration:

```json
{
  "mcpServers": {
    "sshrunner": {
      "command": "sshrunner",
      "args": ["mcp", "--read-only"]
    }
  }
}
```

Exposed MCP tools:
- `ssh_list_inventory`: Returns configured default settings, default machines, and named host groups.
- `ssh_check_connectivity`: Runs a fast parallel connectivity and auth probe across hosts or groups.
- `ssh_exec`: Executes a command, script, or upload across hosts or groups with deduplication, bastion support, retries, and safety guardrails.
- `ssh_upload`: Uploads a local file to a remote path across hosts or groups with optional post-upload command execution.
