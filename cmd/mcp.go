package cmd

import (
	"context"
	"os"

	"github.com/raravena80/sshrunner/mcp"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var mcpReadOnly bool

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Start the built-in Model Context Protocol (MCP) server over stdio",
	Long: `Starts an MCP JSON-RPC 2.0 server over stdin/stdout exposing:
  - ssh_exec: Run a command, script, or upload across hosts/groups with deduplication, bastion support, and guardrails
  - ssh_upload: Upload a local file across hosts/groups with optional post-upload command
  - ssh_list_inventory: Inspect configured host groups and defaults from ~/.sshrunner.yaml
  - ssh_check_connectivity: Fast parallel SSH reachability & auth check across targets`,
	RunE: func(cmd *cobra.Command, args []string) error {
		ro := viper.GetBool("sshrunner.read_only")
		if cmd.Flags().Changed("read-only") {
			ro = mcpReadOnly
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
				if len(machines) == 0 && len(groups) == 0 {
					machines = viper.GetStringSlice("sshrunner.machines")
				}
				return ResolveTargets(machines, groups)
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
	RootCmd.AddCommand(mcpCmd)
}
