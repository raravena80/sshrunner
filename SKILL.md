---
name: sshrunner
description: Run SSH commands or local scripts across multiple servers or named inventory groups with structured JSON/JSONL output, safety guardrails (--read-only, --dry-run, --canary), and a built-in MCP server. Use when diagnosing, inspecting, or managing remote Linux/Unix hosts over SSH.
---

# sshrunner — Agent Usage Guide

`sshrunner` is an agent-friendly parallel SSH execution tool with structured output, error categorization, output truncation, safety policies, and a built-in Model Context Protocol (MCP) server.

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
When performing diagnostics or inspection, enable `--read-only` to prevent accidental destructive commands:

```bash
# Run a read-only diagnostic command on a named group
sshrunner --group prod-web -c "uptime && df -h" --output json --read-only

# Run across explicit hosts with a 15-second timeout and 1 canary host
sshrunner -m 10.0.1.10,10.0.1.11:2222 -c "systemctl status nginx" \
  --output json --read-only --canary 1 --timeout 15
```

### Avoiding Shell Quoting Issues (`--script` or `--input-json`)

If you need to run a multi-line script or complex command with quotes, either pass a local script file via `--script` or pass a single JSON payload via `--input-json`:

```bash
# Execute a local script file remotely
sshrunner --group prod-web --script ./diagnose.sh --output json --read-only

# Pass structured JSON input directly
sshrunner -- output json --input-json '{
  "groups": ["prod-web"],
  "command": "journalctl -u nginx -n 50 --no-pager",
  "read_only": true,
  "timeout_seconds": 15,
  "max_output_bytes": 32768
}'
```

## 3. Safety Guardrails

- `--read-only`: Blocks destructive commands (`rm -rf`, `mkfs`, `dd of=/dev/...`, `reboot`/`shutdown`, `systemctl stop|restart`, `kill`/`pkill`, `iptables -F`, `apt/yum/apk` mutations) with `error_category: "policy_blocked"`.
- `--dry-run`: Validates `--read-only` policy and resolves target hosts/ports without opening SSH connections.
- `--canary <N>`: Executes on the first `N` hosts and verifies exit code `0` before running on the rest of the fleet. If any canary fails, remaining hosts are skipped with `error_category: "skipped_canary_failed"`.
- `--max-output-bytes <bytes>`: Caps `stdout` and `stderr` per host (default `65536` bytes) and sets `"truncated": true` so large log dumps never overflow your context window.

## 4. Interpreting `error_category`

Each entry in `results[]` includes an `error_category` when `ok` is `false`:
- `policy_blocked`: Command violated `--read-only` policy. Rewrite using non-destructive inspection commands.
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
- `ssh_exec`: Executes a command or script across hosts or groups with structured output and safety guardrails.
