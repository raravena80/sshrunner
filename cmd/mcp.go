package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/raravena80/sshrunner/mcp"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	mcpReadOnly bool
	mcpInstall  bool
)

func installMCPConfig(binaryName string, readOnly bool) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	exePath, err := os.Executable()
	if err != nil || exePath == "" {
		exePath = binaryName
	}
	mcpArgs := []string{"mcp"}
	if readOnly {
		mcpArgs = append(mcpArgs, "--read-only")
	}

	targets := []string{
		filepath.Join(home, ".claude.json"),
		filepath.Join(home, ".cursor", "mcp.json"),
		filepath.Join(home, ".gemini", "antigravity", "mcp_config.json"),
	}

	var updated []string
	for _, cfgPath := range targets {
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0755); err != nil {
			continue
		}
		root := make(map[string]any)
		if data, err := os.ReadFile(cfgPath); err == nil && len(data) > 0 {
			_ = json.Unmarshal(data, &root)
		}
		servers, ok := root["mcpServers"].(map[string]any)
		if !ok || servers == nil {
			servers = make(map[string]any)
		}
		servers[binaryName] = map[string]any{
			"command": exePath,
			"args":    mcpArgs,
		}
		root["mcpServers"] = servers
		out, err := json.MarshalIndent(root, "", "  ")
		if err != nil {
			continue
		}
		if err := os.WriteFile(cfgPath, append(out, '\n'), 0644); err == nil {
			updated = append(updated, cfgPath)
		}
	}
	return updated, nil
}

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Start the built-in Model Context Protocol (MCP) server over stdio (or register via --install)",
	Long: `Starts an MCP JSON-RPC 2.0 server over stdin/stdout exposing:
  - ssh_exec: Run a command, script, or upload across hosts/groups with deduplication, drift diffing, bastion support, and guardrails
  - ssh_upload: Upload a local file across hosts/groups with optional post-upload command
  - ssh_list_inventory: Inspect configured host groups and defaults from ~/.sshrunner.yaml
  - ssh_check_connectivity: Fast parallel SSH reachability & auth check across targets

Pass --install to automatically register sshrunner in Claude Code (~/.claude.json), Cursor (~/.cursor/mcp.json), and Antigravity.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		ro := viper.GetBool("sshrunner.read_only")
		if cmd.Flags().Changed("read-only") {
			ro = mcpReadOnly
		}

		if mcpInstall {
			updated, err := installMCPConfig("sshrunner", ro)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(os.Stdout, "✓ Registered sshrunner MCP server in: %v\n", updated)
			return nil
		}

		srv := &mcp.Server{
			Version: Version,
			Defaults: mcp.Defaults{
				User:           viper.GetString("sshrunner.user"),
				Port:           viper.GetInt("sshrunner.port"),
				Key:            viper.GetString("sshrunner.key"),
				UseAgent:       viper.GetBool("sshrunner.useagent"),
				AgentSocket:    viper.GetString("sshrunner.agentsocket"),
				JumpHost:       viper.GetString("sshrunner.jump"),
				SSHConfigFile:  viper.GetString("sshrunner.ssh_config"),
				KnownHostsFile: viper.GetString("sshrunner.known_hosts"),
				StrictHostKey:  viper.GetBool("sshrunner.strict_host_key"),
				Retries:        viper.GetInt("sshrunner.retries"),
				ReadOnly:       ro,
				TimeoutSeconds: viper.GetInt("sshrunner.timeout"),
				Concurrency:    viper.GetInt("sshrunner.concurrency"),
				MaxOutputBytes: viper.GetInt("sshrunner.max_output_bytes"),
			},
			ResolveTargets: func(machines []string, groups []string) ([]string, string, int, string, error) {
				opts := DiscoveryOptions{
					Machines:      machines,
					Groups:        groups,
					SSHConfigFile: viper.GetString("sshrunner.ssh_config"),
					Includes:      viper.GetStringSlice("sshrunner.host_patterns"),
					Excludes:      viper.GetStringSlice("sshrunner.host_excludes"),
				}
				if len(machines) == 0 && len(groups) == 0 {
					opts.Machines = viper.GetStringSlice("sshrunner.machines")
					opts.HostsCmd = viper.GetString("sshrunner.hosts_cmd")
					opts.HostsFile = viper.GetString("sshrunner.hosts_file")
					opts.FromSSHConfig = viper.GetBool("sshrunner.from_ssh_config")
				}
				return ResolveDynamicTargets(opts)
			},
			LoadInventoryFunc: func() any {
				return LoadInventory()
			},
		}

		return srv.Serve(context.Background(), os.Stdin, os.Stdout)
	},
}

func init() {
	mcpCmd.Flags().BoolVar(&mcpReadOnly, "read-only", false, "Enforce read-only destructive command policy for all MCP calls")
	mcpCmd.Flags().BoolVar(&mcpInstall, "install", false, "Auto-register sshrunner MCP server in Claude Code, Cursor, and Antigravity")
	RootCmd.AddCommand(mcpCmd)
}
