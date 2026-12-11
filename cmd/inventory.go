package cmd

import (
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/viper"
)

// GroupInfo describes a named inventory group defined in configuration.
type GroupInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	User        string   `json:"user,omitempty"`
	Port        int      `json:"port,omitempty"`
	Key         string   `json:"key,omitempty"`
	Machines    []string `json:"machines"`
}

// InventoryInfo summarizes all configured machines and groups for agent discovery.
type InventoryInfo struct {
	ConfigFile      string      `json:"config_file,omitempty"`
	DefaultUser     string      `json:"default_user"`
	DefaultPort     int         `json:"default_port"`
	DefaultKey      string      `json:"default_key,omitempty"`
	UseAgent        bool        `json:"use_agent"`
	DefaultMachines []string    `json:"default_machines,omitempty"`
	Groups          []GroupInfo `json:"groups,omitempty"`
}

// LoadInventory reads the current Viper configuration and returns all configured groups and defaults.
func LoadInventory() InventoryInfo {
	inv := InventoryInfo{
		ConfigFile:      viper.ConfigFileUsed(),
		DefaultUser:     viper.GetString("sshrunner.user"),
		DefaultPort:     viper.GetInt("sshrunner.port"),
		DefaultKey:      viper.GetString("sshrunner.key"),
		UseAgent:        viper.GetBool("sshrunner.useagent"),
		DefaultMachines: viper.GetStringSlice("sshrunner.machines"),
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

		// Support both `groups.<name>: [host1, host2]` and `groups.<name>: { machines: [...], description: ... }`
		if slice := viper.GetStringSlice(prefix + ".machines"); len(slice) > 0 {
			g.Machines = slice
			g.Description = viper.GetString(prefix + ".description")
			g.User = viper.GetString(prefix + ".user")
			g.Port = viper.GetInt(prefix + ".port")
			g.Key = viper.GetString(prefix + ".key")
		} else if directSlice := viper.GetStringSlice(prefix); len(directSlice) > 0 {
			g.Machines = directSlice
		}
		inv.Groups = append(inv.Groups, g)
	}
	return inv
}

// ResolveTargets merges explicit machines and named groups into a deduplicated host list.
// If a single group is selected and defines user/port/key overrides, those are also returned.
func ResolveTargets(explicitMachines []string, groupNames []string) (machines []string, groupUser string, groupPort int, groupKey string, err error) {
	seen := make(map[string]bool)
	addMachine := func(m string) {
		m = strings.TrimSpace(m)
		if m != "" && !seen[m] {
			seen[m] = true
			machines = append(machines, m)
		}
	}

	for _, m := range explicitMachines {
		for _, part := range strings.Split(m, ",") {
			addMachine(part)
		}
	}

	if len(groupNames) > 0 {
		inv := LoadInventory()
		groupMap := make(map[string]GroupInfo, len(inv.Groups))
		for _, g := range inv.Groups {
			groupMap[strings.ToLower(g.Name)] = g
		}

		for _, rawName := range groupNames {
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

	return machines, groupUser, groupPort, groupKey, nil
}
