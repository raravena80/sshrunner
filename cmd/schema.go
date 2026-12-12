package cmd

import (
	"encoding/json"
	"os"

	"github.com/spf13/cobra"
)

// InputPayload defines the structured JSON input accepted via --input-json.
type InputPayload struct {
	Machines       []string `json:"machines,omitempty"`
	Groups         []string `json:"groups,omitempty"`
	HostsCmd       string   `json:"hosts_cmd,omitempty"`
	HostsFile      string   `json:"hosts_file,omitempty"`
	FromSSHConfig  *bool    `json:"from_ssh_config,omitempty"`
	HostPatterns   []string `json:"host_patterns,omitempty"`
	HostExcludes   []string `json:"host_excludes,omitempty"`
	Command        string   `json:"command,omitempty"`
	Script         string   `json:"script,omitempty"`
	Upload         string   `json:"upload,omitempty"`
	Stdin          string   `json:"stdin,omitempty"`
	User           string   `json:"user,omitempty"`
	Port           int      `json:"port,omitempty"`
	Key            string   `json:"key,omitempty"`
	UseAgent       *bool    `json:"use_agent,omitempty"`
	AgentSocket    string   `json:"agent_socket,omitempty"`
	JumpHost       string   `json:"jump_host,omitempty"`
	SSHConfigFile  string   `json:"ssh_config_file,omitempty"`
	KnownHostsFile string   `json:"known_hosts_file,omitempty"`
	StrictHostKey  *bool    `json:"strict_host_key,omitempty"`
	Retries        int      `json:"retries,omitempty"`
	Dedupe         *bool    `json:"dedupe,omitempty"`
	Diff           *bool    `json:"diff,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	Concurrency    int      `json:"concurrency,omitempty"`
	MaxOutputBytes int      `json:"max_output_bytes,omitempty"`
	ReadOnly       *bool    `json:"read_only,omitempty"`
	DryRun         *bool    `json:"dry_run,omitempty"`
	Canary         int      `json:"canary,omitempty"`
}

var schemaCmd = &cobra.Command{
	Use:   "schema",
	Short: "Print machine-readable JSON schema and capabilities for AI agents",
	Long:  "Outputs the JSON schema for sshrunner CLI flags, --input-json payload, output envelope, and MCP tools.",
	RunE: func(cmd *cobra.Command, args []string) error {
		doc := map[string]any{
			"name":        "sshrunner",
			"version":     Version,
			"description": "Agent-friendly parallel SSH command, script, and file runner with structured output, deduplication, ProxyJump bastion support, known_hosts verification, safety guardrails, inventory groups, and built-in MCP server.",
			"subcommands": []map[string]string{
				{"name": "mcp", "description": "Start a Model Context Protocol (MCP) server over stdio"},
				{"name": "inventory", "description": "List configured machines and named host groups as JSON"},
				{"name": "schema", "description": "Print machine-readable JSON schema for CLI and agent integration"},
			},
			"input_json_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"machines":         map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "Target hosts (host, ssh_config alias, or host:port)"},
					"groups":           map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "Named host groups from .sshrunner.yaml"},
					"hosts_cmd":        map[string]any{"type": "string", "description": "Shell command to dynamically discover target hosts"},
					"hosts_file":       map[string]any{"type": "string", "description": "File path (or '-' for stdin) containing target hosts"},
					"from_ssh_config":  map[string]any{"type": "boolean", "description": "Auto-discover concrete Host entries from ~/.ssh/config"},
					"host_patterns":    map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "Include glob patterns for filtering target hosts"},
					"host_excludes":    map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "Exclude glob patterns for filtering target hosts"},
					"command":          map[string]any{"type": "string", "description": "Command to execute remotely"},
					"script":           map[string]any{"type": "string", "description": "Path to local script file to execute remotely"},
					"upload":           map[string]any{"type": "string", "description": "Upload local file to remote path (local_path:remote_path)"},
					"stdin":            map[string]any{"type": "string", "description": "Standard input string passed to remote command"},
					"user":             map[string]any{"type": "string", "description": "SSH user"},
					"port":             map[string]any{"type": "integer", "default": 22, "description": "Default SSH port"},
					"key":              map[string]any{"type": "string", "description": "Path to SSH private key"},
					"use_agent":        map[string]any{"type": "boolean", "description": "Authenticate via SSH agent"},
					"agent_socket":     map[string]any{"type": "string", "description": "SSH_AUTH_SOCK path"},
					"jump_host":        map[string]any{"type": "string", "description": "Bastion / ProxyJump host ([user@]host[:port])"},
					"ssh_config_file":  map[string]any{"type": "string", "description": "Custom OpenSSH config file path"},
					"known_hosts_file": map[string]any{"type": "string", "description": "Custom known_hosts file path"},
					"strict_host_key":  map[string]any{"type": "boolean", "default": false, "description": "Verify host keys against known_hosts"},
					"retries":          map[string]any{"type": "integer", "default": 0, "description": "Retries on transient connection/timeout failures"},
					"dedupe":           map[string]any{"type": "boolean", "default": false, "description": "Group identical host outputs into unique_outputs"},
					"diff":             map[string]any{"type": "boolean", "default": false, "description": "Compute unified drift diff for outlier outputs against majority baseline"},
					"timeout_seconds":  map[string]any{"type": "integer", "default": 10, "description": "Per-host connection and execution timeout in seconds"},
					"concurrency":      map[string]any{"type": "integer", "default": 20, "description": "Max concurrent SSH connections"},
					"max_output_bytes": map[string]any{"type": "integer", "default": 65536, "description": "Max bytes captured per stream (stdout/stderr) per host"},
					"read_only":        map[string]any{"type": "boolean", "default": false, "description": "Block destructive commands and file uploads"},
					"dry_run":          map[string]any{"type": "boolean", "default": false, "description": "Validate policy and resolve targets without connecting"},
					"canary":           map[string]any{"type": "integer", "default": 0, "description": "Run on N canary hosts first; abort remaining hosts if any canary fails"},
				},
			},
			"output_json_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"ok":      map[string]string{"type": "boolean"},
					"command": map[string]string{"type": "string"},
					"script":  map[string]string{"type": "string"},
					"upload":  map[string]string{"type": "string"},
					"user":    map[string]string{"type": "string"},
					"error":   map[string]string{"type": "string"},
					"summary": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"total":               map[string]string{"type": "integer"},
							"succeeded":           map[string]string{"type": "integer"},
							"failed":              map[string]string{"type": "integer"},
							"skipped":             map[string]string{"type": "integer"},
							"unique_output_count": map[string]string{"type": "integer"},
							"duration_ms":         map[string]string{"type": "integer"},
							"dry_run":             map[string]string{"type": "boolean"},
							"read_only":           map[string]string{"type": "boolean"},
							"canary_count":        map[string]string{"type": "integer"},
						},
					},
					"unique_outputs": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"fingerprint": map[string]string{"type": "string"},
								"count":       map[string]string{"type": "integer"},
								"hosts":       map[string]any{"type": "array", "items": map[string]string{"type": "string"}},
								"ok":          map[string]string{"type": "boolean"},
								"exit_code":   map[string]string{"type": "integer"},
								"stdout":      map[string]string{"type": "string"},
								"stderr":      map[string]string{"type": "string"},
							},
						},
					},
					"results": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"host":           map[string]string{"type": "string"},
								"resolved_host":  map[string]string{"type": "string"},
								"port":           map[string]string{"type": "integer"},
								"ok":             map[string]string{"type": "boolean"},
								"skipped":        map[string]string{"type": "boolean"},
								"dry_run":        map[string]string{"type": "boolean"},
								"attempts":       map[string]string{"type": "integer"},
								"exit_code":      map[string]string{"type": "integer"},
								"stdout":         map[string]string{"type": "string"},
								"stderr":         map[string]string{"type": "string"},
								"truncated":      map[string]string{"type": "boolean"},
								"duration_ms":    map[string]string{"type": "integer"},
								"error":          map[string]string{"type": "string"},
								"error_category": map[string]any{"type": "string", "enum": []string{"validation_error", "policy_blocked", "auth_failed", "host_key_mismatch", "connection_refused", "host_unreachable", "timeout", "session_failed", "command_failed", "skipped_canary_failed"}},
							},
						},
					},
				},
			},
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(doc)
	},
}

var inventoryCmd = &cobra.Command{
	Use:   "inventory",
	Short: "List configured default machines and named host groups as JSON",
	RunE: func(cmd *cobra.Command, args []string) error {
		inv := LoadInventory()
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(inv)
	},
}

func init() {
	RootCmd.AddCommand(schemaCmd)
	RootCmd.AddCommand(inventoryCmd)
}
