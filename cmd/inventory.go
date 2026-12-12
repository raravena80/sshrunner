package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	sshrexec "github.com/raravena80/sshrunner/exec"
	"github.com/spf13/viper"
)

// GroupInfo describes a named inventory group defined in configuration.
type GroupInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	User        string   `json:"user,omitempty"`
	Port        int      `json:"port,omitempty"`
	Key         string   `json:"key,omitempty"`
	HostsCmd    string   `json:"hosts_cmd,omitempty"`
	HostsFile   string   `json:"hosts_file,omitempty"`
	SSHConfig   string   `json:"ssh_config,omitempty"`
	Machines    []string `json:"machines"`
}

// InventoryInfo summarizes all configured machines, dynamic sources, and groups for agent discovery.
type InventoryInfo struct {
	ConfigFile       string      `json:"config_file,omitempty"`
	DefaultUser      string      `json:"default_user"`
	DefaultPort      int         `json:"default_port"`
	DefaultKey       string      `json:"default_key,omitempty"`
	UseAgent         bool        `json:"use_agent"`
	DefaultMachines  []string    `json:"default_machines,omitempty"`
	DefaultHostsCmd  string      `json:"default_hosts_cmd,omitempty"`
	DefaultHostsFile string      `json:"default_hosts_file,omitempty"`
	FromSSHConfig    bool        `json:"from_ssh_config,omitempty"`
	SSHConfigHosts   []string    `json:"ssh_config_hosts,omitempty"`
	Groups           []GroupInfo `json:"groups,omitempty"`
}

// DiscoveryOptions specifies all static and dynamic host target sources.
type DiscoveryOptions struct {
	Machines      []string
	Groups        []string
	HostsCmd      string
	HostsFile     string
	FromSSHConfig bool
	SSHConfigFile string
	Includes      []string
	Excludes      []string
	Stdin         io.Reader
}

// ParseHostOutput parses hostnames/IPs from dynamic command or file output.
// Supports JSON arrays of strings (["host1", "host2"]), JSON arrays of objects
// ([{"host": "host1"}, {"hostname": "host2"}, {"ip": "1.2.3.4"}]), or newline/comma/space-separated text
// with '#' comments ignored.
func ParseHostOutput(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	var hosts []string
	seen := make(map[string]bool)
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}

	if strings.HasPrefix(trimmed, "[") {
		var strSlice []string
		if err := json.Unmarshal([]byte(trimmed), &strSlice); err == nil {
			for _, h := range strSlice {
				add(h)
			}
			return hosts
		}
		var objSlice []map[string]any
		if err := json.Unmarshal([]byte(trimmed), &objSlice); err == nil {
			for _, obj := range objSlice {
				for _, k := range []string{"host", "hostname", "ip", "address", "name", "dns_name"} {
					if v, ok := obj[k].(string); ok && v != "" {
						add(v)
						break
					}
				}
			}
			return hosts
		}
	}

	for _, line := range strings.Split(trimmed, "\n") {
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for _, field := range strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\r'
		}) {
			add(field)
		}
	}
	return hosts
}

// RunHostsCmd executes a shell command to dynamically discover hosts.
// It fails if the command exits non-zero, times out, fails in a pipeline, or returns zero hosts.
func RunHostsCmd(cmdStr string) ([]string, error) {
	cmdStr = strings.TrimSpace(cmdStr)
	if cmdStr == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var c *exec.Cmd
	if bashPath, err := exec.LookPath("bash"); err == nil {
		c = exec.CommandContext(ctx, bashPath, "-o", "pipefail", "-c", cmdStr)
	} else {
		c = exec.CommandContext(ctx, "sh", "-c", cmdStr)
	}

	var stdout, stderr bytes.Buffer
	c.Stdout = &stdout
	c.Stderr = &stderr

	if err := c.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("dynamic discovery command %q timed out after 15s", cmdStr)
		}
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		if detail != "" {
			return nil, fmt.Errorf("dynamic discovery command %q failed: %w (%s)", cmdStr, err, detail)
		}
		return nil, fmt.Errorf("dynamic discovery command %q failed: %w", cmdStr, err)
	}

	hosts := ParseHostOutput(stdout.String())
	if len(hosts) == 0 {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return nil, fmt.Errorf("dynamic discovery command %q returned no hosts (stderr: %s)", cmdStr, detail)
		}
		return nil, fmt.Errorf("dynamic discovery command %q returned no hosts", cmdStr)
	}
	return hosts, nil
}

// ReadHostsFile reads hosts from a file path or stdin ("-").
func ReadHostsFile(path string, stdin io.Reader) ([]string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	var data []byte
	var err error
	if path == "-" {
		if stdin == nil {
			stdin = os.Stdin
		}
		data, err = io.ReadAll(stdin)
	} else {
		if strings.HasPrefix(path, "~/") {
			if home, herr := os.UserHomeDir(); herr == nil {
				path = filepath.Join(home, path[2:])
			}
		}
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, fmt.Errorf("reading hosts_file %q: %w", path, err)
	}
	hosts := ParseHostOutput(string(data))
	if len(hosts) == 0 {
		return nil, fmt.Errorf("hosts_file %q contained no hosts", path)
	}
	return hosts, nil
}

// FilterHosts filters a slice of hosts using optional include and exclude glob patterns.
func FilterHosts(hosts []string, includes []string, excludes []string) []string {
	var cleanIncludes, cleanExcludes []string
	for _, inc := range includes {
		for _, p := range strings.Split(inc, ",") {
			if p = strings.TrimSpace(p); p != "" {
				cleanIncludes = append(cleanIncludes, p)
			}
		}
	}
	for _, exc := range excludes {
		for _, p := range strings.Split(exc, ",") {
			if p = strings.TrimSpace(p); p != "" {
				cleanExcludes = append(cleanExcludes, p)
			}
		}
	}
	if len(cleanIncludes) == 0 && len(cleanExcludes) == 0 {
		return hosts
	}

	var filtered []string
	for _, h := range hosts {
		hostOnly := h
		if idx := strings.Index(h, ":"); idx >= 0 {
			hostOnly = h[:idx]
		}
		if len(cleanIncludes) > 0 {
			matched := false
			for _, pat := range cleanIncludes {
				if ok, _ := filepath.Match(pat, h); ok {
					matched = true
					break
				}
				if ok, _ := filepath.Match(pat, hostOnly); ok {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		excluded := false
		for _, pat := range cleanExcludes {
			if ok, _ := filepath.Match(pat, h); ok {
				excluded = true
				break
			}
			if ok, _ := filepath.Match(pat, hostOnly); ok {
				excluded = true
				break
			}
		}
		if !excluded {
			filtered = append(filtered, h)
		}
	}
	return filtered
}

// LoadInventory reads the current Viper configuration and returns all configured groups and defaults.
func LoadInventory() InventoryInfo {
	sshCfgPath := viper.GetString("sshrunner.ssh_config")
	sshHosts, _ := sshrexec.DiscoverSSHConfigHosts(sshCfgPath, "")

	inv := InventoryInfo{
		ConfigFile:       viper.ConfigFileUsed(),
		DefaultUser:      viper.GetString("sshrunner.user"),
		DefaultPort:      viper.GetInt("sshrunner.port"),
		DefaultKey:       viper.GetString("sshrunner.key"),
		UseAgent:         viper.GetBool("sshrunner.useagent"),
		DefaultMachines:  viper.GetStringSlice("sshrunner.machines"),
		DefaultHostsCmd:  viper.GetString("sshrunner.hosts_cmd"),
		DefaultHostsFile: viper.GetString("sshrunner.hosts_file"),
		FromSSHConfig:    viper.GetBool("sshrunner.from_ssh_config"),
		SSHConfigHosts:   sshHosts,
	}
	if inv.DefaultPort <= 0 {
		inv.DefaultPort = 22
	}

	rawGroups := viper.GetStringMap("sshrunner.groups")
	if len(rawGroups) == 0 {
		return inv
	}

	names := make([]string, 0, len(rawGroups))
	for k := range rawGroups {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		prefix := "sshrunner.groups." + name
		var g GroupInfo
		g.Name = name

		// Support `groups.<name>: [host1, host2]` and `groups.<name>: { machines/hosts: [...], hosts_cmd: ..., ssh_config: ... }`
		machines := viper.GetStringSlice(prefix + ".machines")
		if len(machines) == 0 {
			machines = viper.GetStringSlice(prefix + ".hosts")
		}
		g.Description = viper.GetString(prefix + ".description")
		g.User = viper.GetString(prefix + ".user")
		g.Port = viper.GetInt(prefix + ".port")
		g.Key = viper.GetString(prefix + ".key")
		g.HostsCmd = viper.GetString(prefix + ".hosts_cmd")
		g.HostsFile = viper.GetString(prefix + ".hosts_file")
		g.SSHConfig = viper.GetString(prefix + ".ssh_config")

		if len(machines) > 0 || g.HostsCmd != "" || g.HostsFile != "" || g.SSHConfig != "" || g.Description != "" || g.User != "" {
			g.Machines = machines
		} else if directSlice := viper.GetStringSlice(prefix); len(directSlice) > 0 {
			g.Machines = directSlice
		}
		inv.Groups = append(inv.Groups, g)
	}
	return inv
}

// ResolveTargets merges explicit machines and named groups into a deduplicated host list.
func ResolveTargets(explicitMachines []string, groupNames []string) (machines []string, groupUser string, groupPort int, groupKey string, err error) {
	return ResolveDynamicTargets(DiscoveryOptions{
		Machines: explicitMachines,
		Groups:   groupNames,
	})
}

// ResolveDynamicTargets resolves all static and dynamic host sources (explicit machines,
// groups with static/dynamic rules, --hosts-cmd, --hosts-file, --from-ssh-config) and applies
// --include / --exclude glob filtering.
func ResolveDynamicTargets(opts DiscoveryOptions) (machines []string, groupUser string, groupPort int, groupKey string, err error) {
	seen := make(map[string]bool)
	addMachine := func(m string) {
		m = strings.TrimSpace(m)
		if m != "" && !seen[m] {
			seen[m] = true
			machines = append(machines, m)
		}
	}

	for _, m := range opts.Machines {
		for _, part := range strings.Split(m, ",") {
			addMachine(part)
		}
	}

	if len(opts.Groups) > 0 {
		inv := LoadInventory()
		groupMap := make(map[string]GroupInfo, len(inv.Groups))
		for _, g := range inv.Groups {
			groupMap[strings.ToLower(g.Name)] = g
		}

		for _, rawName := range opts.Groups {
			for _, gName := range strings.Split(rawName, ",") {
				gName = strings.TrimSpace(gName)
				if gName == "" {
					continue
				}
				g, ok := groupMap[strings.ToLower(gName)]
				if !ok {
					return nil, "", 0, "", fmt.Errorf("unknown host group %q (define it under sshrunner.groups.%s in config)", gName, gName)
				}
				for _, m := range g.Machines {
					addMachine(m)
				}
				if g.HostsCmd != "" {
					cmdHosts, cerr := RunHostsCmd(g.HostsCmd)
					if cerr != nil {
						return nil, "", 0, "", fmt.Errorf("group %q: %w", g.Name, cerr)
					}
					for _, m := range cmdHosts {
						addMachine(m)
					}
				}
				if g.HostsFile != "" {
					fileHosts, ferr := ReadHostsFile(g.HostsFile, opts.Stdin)
					if ferr != nil {
						return nil, "", 0, "", fmt.Errorf("group %q: %w", g.Name, ferr)
					}
					for _, m := range fileHosts {
						addMachine(m)
					}
				}
				if g.SSHConfig != "" && strings.ToLower(g.SSHConfig) != "false" {
					pat := g.SSHConfig
					if strings.ToLower(pat) == "true" {
						pat = "*"
					}
					cfgHosts, serr := sshrexec.DiscoverSSHConfigHosts(opts.SSHConfigFile, pat)
					if serr != nil {
						return nil, "", 0, "", fmt.Errorf("group %q ssh_config discovery: %w", g.Name, serr)
					}
					for _, m := range cfgHosts {
						addMachine(m)
					}
				}
				if groupUser == "" && g.User != "" {
					groupUser = g.User
				}
				if groupPort == 0 && g.Port > 0 {
					groupPort = g.Port
				}
				if groupKey == "" && g.Key != "" {
					groupKey = g.Key
				}
			}
		}
	}

	if opts.HostsCmd != "" {
		cmdHosts, cerr := RunHostsCmd(opts.HostsCmd)
		if cerr != nil {
			return nil, "", 0, "", cerr
		}
		for _, m := range cmdHosts {
			addMachine(m)
		}
	}

	if opts.HostsFile != "" {
		fileHosts, ferr := ReadHostsFile(opts.HostsFile, opts.Stdin)
		if ferr != nil {
			return nil, "", 0, "", ferr
		}
		for _, m := range fileHosts {
			addMachine(m)
		}
	}

	if opts.FromSSHConfig {
		cfgHosts, serr := sshrexec.DiscoverSSHConfigHosts(opts.SSHConfigFile, "*")
		if serr != nil {
			return nil, "", 0, "", serr
		}
		for _, m := range cfgHosts {
			addMachine(m)
		}
	}

	machines = FilterHosts(machines, opts.Includes, opts.Excludes)
	return machines, groupUser, groupPort, groupKey, nil
}
