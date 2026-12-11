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
	Command        string   `json:"command,omitempty"`
	Script         string   `json:"script,omitempty"`
	Stdin          string   `json:"stdin,omitempty"`
	User           string   `json:"user,omitempty"`
	Port           int      `json:"port,omitempty"`
	Key            string   `json:"key,omitempty"`
	UseAgent       *bool    `json:"use_agent,omitempty"`
	AgentSocket    string   `json:"agent_socket,omitempty"`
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
			"description": "Agent-friendly parallel SSH command and script runner with structured output, safety guardrails, inventory groups, and built-in MCP server.",
			"subcommands": []map[string]string{
				{"name": "mcp", "description": "Start a Model Context Protocol (MCP) server over stdio"},
				{"name": "inventory", "description": "List configured machines and named host groups as JSON"},
				{"name": "schema", "description": "Print machine-readable JSON schema for CLI and agent integration"},
			},
			"input_json_schema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"machines":         map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "Target hosts (host or host:port)"},
					"groups":           map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "Named host groups from .sshrunner.yaml"},
					"command":          map[string]any{"type": "string", "description": "Command to execute remotely"},
					"script":           map[string]any{"type": "string", "description": "Path to local script file to execute remotely"},
					"stdin":            map[string]any{"type": "string", "description": "Standard input string passed to remote command"},
					"user":             map[string]any{"type": "string", "description": "SSH user"},
					"port":             map[string]any{"type": "integer", "default": 22, "description": "Default SSH port"},
					"key":              map[string]any{"type": "string", "description": "Path to SSH private key"},
					"use_agent":        map[string]any{"type": "boolean", "description": "Authenticate via SSH agent"},
					"agent_socket":     map[string]any{"type": "string", "description": "SSH_AUTH_SOCK path"},
					"timeout_seconds":  map[string]any{"type": "integer", "default": 10, "description": "Per-host connection and execution timeout in seconds"},
					"concurrency":      map[string]any{"type": "integer", "default": 20, "description": "Max concurrent SSH connections"},
					"max_output_bytes": map[string]any{"type": "integer", "default": 65536, "description": "Max bytes captured per stream (stdout/stderr) per host"},
					"read_only":        map[string]any{"type": "boolean", "default": false, "description": "Block destructive commands (rm -rf, reboot, mkfs, systemctl stop, etc.)"},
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
					"user":    map[string]string{"type": "string"},
					"error":   map[string]string{"type": "string"},
					"summary": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"total":        map[string]string{"type": "integer"},
							"succeeded":    map[string]string{"type": "integer"},
							"failed":       map[string]string{"type": "integer"},
							"skipped":      map[string]string{"type": "integer"},
							"duration_ms":  map[string]string{"type": "integer"},
							"dry_run":      map[string]string{"type": "boolean"},
							"read_only":    map[string]string{"type": "boolean"},
							"canary_count": map[string]string{"type": "integer"},
						},
					},
					"results": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"host":           map[string]string{"type": "string"},
								"port":           map[string]string{"type": "integer"},
								"ok":             map[string]string{"type": "boolean"},
								"skipped":        map[string]string{"type": "boolean"},
								"dry_run":         map[string]string{"type": "boolean"},
								"exit_code":      map[string]string{"type": "integer"},
								"stdout":         map[string]string{"type": "string"},
								"stderr":         map[string]string{"type": "string"},
								"truncated":      map[string]string{"type": "boolean"},
								"duration_ms":    map[string]string{"type": "integer"},
								"error":          map[string]string{"type": "string"},
								"error_category": map[string]any{"type": "string", "enum": []string{"validation_error", "policy_blocked", "auth_failed", "connection_refused", "host_unreachable", "timeout", "session_failed", "command_failed", "skipped_canary_failed"}},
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
