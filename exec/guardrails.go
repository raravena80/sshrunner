package exec

import (
	"fmt"
	"regexp"
	"strings"
)

type destructivePattern struct {
	name    string
	pattern *regexp.Regexp
	reason  string
}

var destructivePatterns = []destructivePattern{
	{
		name:    "rm_recursive_force",
		pattern: regexp.MustCompile(`(?i)(?:^|[;&|]\s*|\bsudo\s+)rm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+|--(?:recursive|force|no-preserve-root)\s+)+`),
		reason:  "recursive or forced file deletion (rm -rf / rm -f)",
	},
	{
		name:    "filesystem_format",
		pattern: regexp.MustCompile(`(?i)(?:^|[;&|]\s*|\bsudo\s+)(?:mkfs(?:\.[a-z0-9]+)?|fdisk|parted|wipefs|dd\s+.*of=/dev/)`),
		reason:  "disk formatting or raw block device write",
	},
	{
		name:    "system_power",
		pattern: regexp.MustCompile(`(?i)(?:^|[;&|]\s*|\bsudo\s+)(?:reboot|shutdown|poweroff|halt|init\s+[06])\b`),
		reason:  "system reboot, shutdown, or halt",
	},
	{
		name:    "service_mutation",
		pattern: regexp.MustCompile(`(?i)(?:^|[;&|]\s*|\bsudo\s+)(?:systemctl\s+(?:stop|restart|disable|mask|kill)|service\s+\S+\s+(?:stop|restart))\b`),
		reason:  "stopping, restarting, or disabling system services",
	},
	{
		name:    "process_kill",
		pattern: regexp.MustCompile(`(?i)(?:^|[;&|]\s*|\bsudo\s+)(?:kill\s+|killall\s+|pkill\s+)`),
		reason:  "terminating processes (kill/pkill/killall)",
	},
	{
		name:    "firewall_mutation",
		pattern: regexp.MustCompile(`(?i)(?:^|[;&|]\s*|\bsudo\s+)(?:iptables\s+-(?:F|X|D|A|I)|ufw\s+(?:disable|reset|delete|deny)|nft\s+(?:flush|delete))`),
		reason:  "modifying or flushing firewall rules",
	},
	{
		name:    "permission_chown_chmod",
		pattern: regexp.MustCompile(`(?i)(?:^|[;&|]\s*|\bsudo\s+)(?:chmod|chown)\s+-R\s+`),
		reason:  "recursive permission or ownership modification",
	},
	{
		name:    "package_mutation",
		pattern: regexp.MustCompile(`(?i)(?:^|[;&|]\s*|\bsudo\s+)(?:apt(?:-get)?\s+(?:remove|purge|install|upgrade|dist-upgrade)|yum\s+(?:remove|erase|install|update)|dnf\s+(?:remove|erase|install|upgrade)|apk\s+(?:del|add))\b`),
		reason:  "installing or removing system packages",
	},
}

// ValidateReadOnly checks whether a command or script contains potentially
// destructive operations when running in --read-only / safe agent mode.
func ValidateReadOnly(command string) error {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return nil
	}
	for _, dp := range destructivePatterns {
		if dp.pattern.MatchString(trimmed) {
			return fmt.Errorf("blocked by read-only policy (%s): command matches %s", dp.name, dp.reason)
		}
	}
	return nil
}
