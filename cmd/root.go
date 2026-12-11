// Copyright © 2017-2026 Ricardo Aravena <raravena@branch.io>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"time"

	"github.com/raravena80/sshrunner/exec"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	cfgFile        string
	command        string
	script         string
	stdinData      string
	sshUser        string
	key            string
	agentsocket    string
	port           int
	machines       []string
	groups         []string
	timeoutSec     int
	concurrency    int
	maxOutputBytes int
	readOnly       bool
	dryRun         bool
	canary         int
	outputFormat   string
	inputJSON      string
	Version        string
)

// RootCmd Main root initializer command
var RootCmd = &cobra.Command{
	Use:   "sshrunner",
	Short: "Agent-friendly parallel SSH command and script runner",
	Long: `Sshrunner runs SSH commands or scripts across multiple servers with
structured JSON/JSONL output, safety guardrails, host groups, and an MCP server.

Examples:
  # Run a command across two hosts
  $ sshrunner -c "uptime" -m 10.0.0.1,10.0.0.2

  # Agent-friendly structured JSON output with read-only guardrail and canary
  $ sshrunner -c "df -h" --group prod-web --output json --read-only --canary 1

  # Execute a local script remotely without shell quoting headaches
  $ sshrunner --script ./diagnose.sh -m host1,host2 --output json

  # Start the built-in Model Context Protocol (MCP) server over stdio
  $ sshrunner mcp
`,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		opts, outFmt, err := buildExecOptions(cmd)
		if err != nil {
			if outFmt == "json" {
				rep := exec.RunReport{
					OK:    false,
					Error: err.Error(),
				}
				_ = exec.FormatReport(os.Stdout, rep, "json")
			}
			return err
		}

		report := exec.Execute(context.Background(), opts...)
		if err := exec.FormatReport(os.Stdout, report, outFmt); err != nil {
			return err
		}
		if !report.OK {
			os.Exit(1)
		}
		return nil
	},
	Version: Version,
}

func buildExecOptions(cmd *cobra.Command) ([]func(*exec.Options), string, error) {
	mList := viper.GetStringSlice("sshrunner.machines")
	gList := viper.GetStringSlice("sshrunner.groups_selected")
	u := viper.GetString("sshrunner.user")
	p := viper.GetInt("sshrunner.port")
	c := viper.GetString("sshrunner.command")
	scr := viper.GetString("sshrunner.script")
	std := viper.GetString("sshrunner.stdin")
	k := viper.GetString("sshrunner.key")
	useAg := viper.GetBool("sshrunner.useagent")
	agSock := viper.GetString("sshrunner.agentsocket")
	tSec := viper.GetInt("sshrunner.timeout")
	conc := viper.GetInt("sshrunner.concurrency")
	maxBytes := viper.GetInt("sshrunner.max_output_bytes")
	ro := viper.GetBool("sshrunner.read_only")
	dr := viper.GetBool("sshrunner.dry_run")
	can := viper.GetInt("sshrunner.canary")
	outFmt := viper.GetString("sshrunner.output")

	if inputJSON != "" {
		var payload InputPayload
		if err := json.Unmarshal([]byte(inputJSON), &payload); err != nil {
			return nil, outFmt, fmt.Errorf("invalid --input-json payload: %w", err)
		}
		if len(payload.Machines) > 0 {
			mList = payload.Machines
		}
		if len(payload.Groups) > 0 {
			gList = payload.Groups
		}
		if payload.Command != "" {
			c = payload.Command
		}
		if payload.Script != "" {
			scr = payload.Script
		}
		if payload.Stdin != "" {
			std = payload.Stdin
		}
		if payload.User != "" {
			u = payload.User
		}
		if payload.Port > 0 {
			p = payload.Port
		}
		if payload.Key != "" {
			k = payload.Key
		}
		if payload.UseAgent != nil {
			useAg = *payload.UseAgent
		}
		if payload.AgentSocket != "" {
			agSock = payload.AgentSocket
		}
		if payload.TimeoutSeconds > 0 {
			tSec = payload.TimeoutSeconds
		}
		if payload.Concurrency > 0 {
			conc = payload.Concurrency
		}
		if payload.MaxOutputBytes > 0 {
			maxBytes = payload.MaxOutputBytes
		}
		if payload.ReadOnly != nil {
			ro = *payload.ReadOnly
		}
		if payload.DryRun != nil {
			dr = *payload.DryRun
		}
		if payload.Canary > 0 {
			can = payload.Canary
		}
	}

	resolvedMachines, groupUser, groupPort, groupKey, err := ResolveTargets(mList, gList)
	if err != nil {
		return nil, outFmt, err
	}
	if !cmd.Flags().Changed("user") && groupUser != "" {
		u = groupUser
	}
	if !cmd.Flags().Changed("port") && groupPort > 0 {
		p = groupPort
	}
	if !cmd.Flags().Changed("key") && groupKey != "" {
		k = groupKey
	}

	var options []func(*exec.Options)
	options = append(options,
		exec.Machines(resolvedMachines),
		exec.User(u),
		exec.Port(p),
		exec.Cmd(c),
		exec.Script(scr),
		exec.Stdin(std),
		exec.Key(k),
		exec.UseAgent(useAg),
		exec.AgentSocket(agSock),
		exec.Timeout(time.Duration(tSec)*time.Second),
		exec.Concurrency(conc),
		exec.MaxOutputBytes(maxBytes),
		exec.ReadOnly(ro),
		exec.DryRun(dr),
		exec.Canary(can),
		exec.OutputFormat(outFmt),
	)
	return options, outFmt, nil
}

// Execute adds all child commands to the root command and sets flags appropriately.
func Execute() {
	if err := RootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func defaultUsername() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("LOGNAME")
}

func defaultSSHKey() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = os.Getenv("HOME")
	}
	ed25519Path := filepath.Join(home, ".ssh", "id_ed25519")
	if _, err := os.Stat(ed25519Path); err == nil {
		return ed25519Path
	}
	return filepath.Join(home, ".ssh", "id_rsa")
}

func init() {
	cobra.OnInitialize(initConfig)

	curUser := defaultUsername()
	sshKey := defaultSSHKey()

	// Persistent flags
	RootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is $HOME/.sshrunner.yaml)")

	// Target & execution flags
	RootCmd.Flags().StringSliceVarP(&machines, "machines", "m", []string{}, "Hosts to run command on (host or host:port)")
	_ = viper.BindPFlag("sshrunner.machines", RootCmd.Flags().Lookup("machines"))

	RootCmd.Flags().StringSliceVarP(&groups, "group", "g", []string{}, "Named host groups from config file (sshrunner.groups.<name>)")
	_ = viper.BindPFlag("sshrunner.groups_selected", RootCmd.Flags().Lookup("group"))

	RootCmd.Flags().IntVarP(&port, "port", "p", 22, "SSH port to connect to")
	_ = viper.BindPFlag("sshrunner.port", RootCmd.Flags().Lookup("port"))

	RootCmd.Flags().StringVarP(&command, "command", "c", "", "Command to run")
	_ = viper.BindPFlag("sshrunner.command", RootCmd.Flags().Lookup("command"))

	RootCmd.Flags().StringVar(&script, "script", "", "Local script file to execute remotely over SSH")
	_ = viper.BindPFlag("sshrunner.script", RootCmd.Flags().Lookup("script"))

	RootCmd.Flags().StringVar(&stdinData, "stdin", "", "Standard input string to pipe to the remote command")
	_ = viper.BindPFlag("sshrunner.stdin", RootCmd.Flags().Lookup("stdin"))

	RootCmd.Flags().StringVarP(&sshUser, "user", "u", curUser, "User to run the command as")
	_ = viper.BindPFlag("sshrunner.user", RootCmd.Flags().Lookup("user"))

	RootCmd.Flags().StringVarP(&key, "key", "k", sshKey, "SSH key to use for authentication, full path")
	_ = viper.BindPFlag("sshrunner.key", RootCmd.Flags().Lookup("key"))

	RootCmd.Flags().BoolP("useagent", "a", false, "Use SSH agent for authentication")
	_ = viper.BindPFlag("sshrunner.useagent", RootCmd.Flags().Lookup("useagent"))

	RootCmd.Flags().StringVarP(&agentsocket, "agentsocket", "s", os.Getenv("SSH_AUTH_SOCK"), "Socket for the SSH agent")
	_ = viper.BindPFlag("sshrunner.agentsocket", RootCmd.Flags().Lookup("agentsocket"))

	// Agentic & reliability flags
	RootCmd.Flags().StringVarP(&outputFormat, "output", "o", "text", "Output format: text, json, or jsonl")
	_ = viper.BindPFlag("sshrunner.output", RootCmd.Flags().Lookup("output"))

	RootCmd.Flags().IntVarP(&timeoutSec, "timeout", "t", 10, "Per-host connection and command timeout in seconds")
	_ = viper.BindPFlag("sshrunner.timeout", RootCmd.Flags().Lookup("timeout"))

	RootCmd.Flags().IntVarP(&concurrency, "concurrency", "P", 20, "Maximum number of concurrent SSH connections")
	_ = viper.BindPFlag("sshrunner.concurrency", RootCmd.Flags().Lookup("concurrency"))

	RootCmd.Flags().IntVar(&maxOutputBytes, "max-output-bytes", 65536, "Maximum bytes captured per stream (stdout/stderr) per host")
	_ = viper.BindPFlag("sshrunner.max_output_bytes", RootCmd.Flags().Lookup("max-output-bytes"))

	RootCmd.Flags().BoolVar(&readOnly, "read-only", false, "Block destructive commands (rm -rf, mkfs, reboot, systemctl stop, etc.)")
	_ = viper.BindPFlag("sshrunner.read_only", RootCmd.Flags().Lookup("read-only"))

	RootCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Validate policy and resolve targets without opening SSH connections")
	_ = viper.BindPFlag("sshrunner.dry_run", RootCmd.Flags().Lookup("dry-run"))

	RootCmd.Flags().IntVar(&canary, "canary", 0, "Run on N canary hosts first; abort remaining hosts if any canary fails")
	_ = viper.BindPFlag("sshrunner.canary", RootCmd.Flags().Lookup("canary"))

	RootCmd.Flags().StringVar(&inputJSON, "input-json", "", "Structured JSON payload overriding execution options")
}

// initConfig reads in config file and ENV variables if set.
func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		viper.AddConfigPath(home)
		viper.SetConfigName(".sshrunner")
	}

	viper.AutomaticEnv()

	if err := viper.ReadInConfig(); err == nil {
		if viper.GetString("sshrunner.output") == "text" {
			// Send config notice to stderr so stdout remains clean for pipes/JSON
			fmt.Fprintln(os.Stderr, "Using config file:", viper.ConfigFileUsed())
		}
	}
}
