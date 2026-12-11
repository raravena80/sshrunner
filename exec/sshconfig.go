package exec

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// SSHHostConfig holds resolved parameters for a host from ~/.ssh/config.
type SSHHostConfig struct {
	HostName     string
	User         string
	Port         int
	IdentityFile string
	ProxyJump    string
}

type sshConfigBlock struct {
	patterns []string
	cfg      SSHHostConfig
}

// ResolveSSHConfig looks up a host alias in the given ssh_config file (or ~/.ssh/config if empty).
func ResolveSSHConfig(alias string, configPath string) SSHHostConfig {
	if configPath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return SSHHostConfig{}
		}
		configPath = filepath.Join(home, ".ssh", "config")
	}
	f, err := os.Open(configPath)
	if err != nil {
		return SSHHostConfig{}
	}
	defer func() { _ = f.Close() }()

	blocks := parseSSHConfig(f)
	var merged SSHHostConfig
	for _, b := range blocks {
		if matchHostPatterns(alias, b.patterns) {
			if merged.HostName == "" && b.cfg.HostName != "" {
				merged.HostName = expandTokens(b.cfg.HostName, alias)
			}
			if merged.User == "" && b.cfg.User != "" {
				merged.User = b.cfg.User
			}
			if merged.Port == 0 && b.cfg.Port > 0 {
				merged.Port = b.cfg.Port
			}
			if merged.IdentityFile == "" && b.cfg.IdentityFile != "" {
				merged.IdentityFile = expandHomePath(b.cfg.IdentityFile)
			}
			if merged.ProxyJump == "" && b.cfg.ProxyJump != "" && strings.ToLower(b.cfg.ProxyJump) != "none" {
				merged.ProxyJump = b.cfg.ProxyJump
			}
		}
	}
	return merged
}

func parseSSHConfig(f *os.File) []sshConfigBlock {
	var blocks []sshConfigBlock
	var current *sshConfigBlock

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		key, val := splitSSHDirective(line)
		if key == "" || val == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "host":
			if current != nil {
				blocks = append(blocks, *current)
			}
			current = &sshConfigBlock{
				patterns: strings.Fields(val),
			}
		case "hostname":
			if current != nil && current.cfg.HostName == "" {
				current.cfg.HostName = val
			}
		case "user":
			if current != nil && current.cfg.User == "" {
				current.cfg.User = val
			}
		case "port":
			if current != nil && current.cfg.Port == 0 {
				if p, err := strconv.Atoi(val); err == nil && p > 0 {
					current.cfg.Port = p
				}
			}
		case "identityfile":
			if current != nil && current.cfg.IdentityFile == "" {
				current.cfg.IdentityFile = strings.Trim(val, "\"")
			}
		case "proxyjump":
			if current != nil && current.cfg.ProxyJump == "" {
				current.cfg.ProxyJump = val
			}
		}
	}
	if current != nil {
		blocks = append(blocks, *current)
	}
	return blocks
}

func splitSSHDirective(line string) (string, string) {
	line = strings.TrimSpace(line)
	for i, r := range line {
		if r == ' ' || r == '\t' || r == '=' {
			k := strings.TrimSpace(line[:i])
			v := strings.TrimSpace(strings.TrimLeft(line[i:], " \t="))
			return k, v
		}
	}
	return "", ""
}

func matchHostPatterns(host string, patterns []string) bool {
	matched := false
	for _, pat := range patterns {
		negated := strings.HasPrefix(pat, "!")
		cleanPat := strings.TrimPrefix(pat, "!")
		ok, err := filepath.Match(cleanPat, host)
		if err != nil {
			continue
		}
		if ok {
			if negated {
				return false
			}
			matched = true
		}
	}
	return matched
}

func expandTokens(val, host string) string {
	return strings.ReplaceAll(val, "%h", host)
}

func expandHomePath(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
