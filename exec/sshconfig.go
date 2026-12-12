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
	blocks := parseSSHConfigFile(configPath, make(map[string]bool))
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

// DiscoverSSHConfigHosts returns concrete (non-wildcard) Host aliases defined in
// the given OpenSSH config file (or ~/.ssh/config if empty), following Include directives.
// If pattern is non-empty and not "*", only hosts matching filepath.Match(pattern, host) are returned.
func DiscoverSSHConfigHosts(configPath string, pattern string) ([]string, error) {
	if configPath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		configPath = filepath.Join(home, ".ssh", "config")
	}
	if _, err := os.Stat(configPath); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	blocks := parseSSHConfigFile(configPath, make(map[string]bool))
	seen := make(map[string]bool)
	var hosts []string
	for _, b := range blocks {
		for _, pat := range b.patterns {
			if strings.ContainsAny(pat, "*?!") {
				continue
			}
			if pattern != "" && pattern != "*" {
				if ok, err := filepath.Match(pattern, pat); err != nil || !ok {
					continue
				}
			}
			if !seen[pat] {
				seen[pat] = true
				hosts = append(hosts, pat)
			}
		}
	}
	return hosts, nil
}

func parseSSHConfigFile(configPath string, visited map[string]bool) []sshConfigBlock {
	absPath, err := filepath.Abs(expandHomePath(configPath))
	if err != nil {
		absPath = configPath
	}
	if visited[absPath] {
		return nil
	}
	visited[absPath] = true

	f, err := os.Open(absPath)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	return parseSSHConfigReader(f, filepath.Dir(absPath), visited)
}

func parseSSHConfig(f *os.File) []sshConfigBlock {
	return parseSSHConfigReader(f, "", make(map[string]bool))
}

func parseSSHConfigReader(f *os.File, baseDir string, visited map[string]bool) []sshConfigBlock {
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
		case "include":
			if current != nil {
				blocks = append(blocks, *current)
				current = nil
			}
			for _, incPat := range strings.Fields(val) {
				incPat = expandHomePath(strings.Trim(incPat, "\""))
				if !filepath.IsAbs(incPat) && baseDir != "" {
					incPat = filepath.Join(baseDir, incPat)
				}
				matches, err := filepath.Glob(incPat)
				if err == nil {
					for _, m := range matches {
						blocks = append(blocks, parseSSHConfigFile(m, visited)...)
					}
				}
			}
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
