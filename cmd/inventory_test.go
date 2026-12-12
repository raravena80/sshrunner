package cmd

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestParseHostOutput(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want []string
	}{
		{
			name: "newline space comma and comments",
			raw:  "# comment\nweb-01, web-02\nweb-03\tweb-04 # inline comment\nweb-01\n",
			want: []string{"web-01", "web-02", "web-03", "web-04"},
		},
		{
			name: "json string array",
			raw:  `["api-01.prod", "api-02.prod", "api-01.prod"]`,
			want: []string{"api-01.prod", "api-02.prod"},
		},
		{
			name: "json object array",
			raw:  `[{"host": "db-01"}, {"hostname": "db-02"}, {"ip": "10.0.0.5"}]`,
			want: []string{"db-01", "db-02", "10.0.0.5"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseHostOutput(tc.raw)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ParseHostOutput() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestResolveDynamicTargets(t *testing.T) {
	tmpDir := t.TempDir()

	sshCfg := filepath.Join(tmpDir, "ssh_config")
	if err := os.WriteFile(sshCfg, []byte("Host web-01 web-02 db-01\n  User ubuntu\nHost *\n  Port 22\n"), 0600); err != nil {
		t.Fatal(err)
	}

	hostsFile := filepath.Join(tmpDir, "hosts.txt")
	if err := os.WriteFile(hostsFile, []byte("cache-01\ncache-02 # redis\n"), 0600); err != nil {
		t.Fatal(err)
	}

	viper.Reset()
	viper.Set("sshrunner.groups.dynamic.hosts_cmd", "printf 'cmd-01\\ncmd-02\\n'")
	viper.Set("sshrunner.groups.dynamic.hosts_file", hostsFile)
	viper.Set("sshrunner.groups.dynamic.ssh_config", "web-*")
	viper.Set("sshrunner.groups.dynamic.user", "deploy")

	got, u, _, _, err := ResolveDynamicTargets(DiscoveryOptions{
		Machines:      []string{"explicit-01"},
		Groups:        []string{"dynamic"},
		HostsCmd:      `echo '["extra-01", "extra-canary"]'`,
		HostsFile:     "-",
		Stdin:         strings.NewReader("stdin-01\n"),
		SSHConfigFile: sshCfg,
		Excludes:      []string{"*-canary"},
	})
	if err != nil {
		t.Fatalf("ResolveDynamicTargets failed: %v", err)
	}
	if u != "deploy" {
		t.Errorf("groupUser = %q, want deploy", u)
	}
	want := []string{"explicit-01", "cmd-01", "cmd-02", "cache-01", "cache-02", "web-01", "web-02", "extra-01", "stdin-01"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ResolveDynamicTargets() = %v, want %v", got, want)
	}
}

func TestResolveDynamicTargetsFailures(t *testing.T) {
	defer viper.Reset()

	// 1. Non-zero exit code with stderr
	_, _, _, _, err := ResolveDynamicTargets(DiscoveryOptions{
		HostsCmd: "echo 'AWS token expired' >&2; exit 2",
	})
	if err == nil || !strings.Contains(err.Error(), "AWS token expired") {
		t.Errorf("expected error containing stderr 'AWS token expired', got: %v", err)
	}

	// 2. Pipeline failure (upstream command fails, downstream succeeds) caught by pipefail
	_, _, _, _, err = ResolveDynamicTargets(DiscoveryOptions{
		HostsCmd: "sh -c 'echo upstream-err >&2; exit 1' | cat",
	})
	if err == nil || !strings.Contains(err.Error(), "upstream-err") {
		t.Errorf("expected pipeline failure error containing 'upstream-err', got: %v", err)
	}

	// 3. Discovery command exits 0 but returns zero hosts
	_, _, _, _, err = ResolveDynamicTargets(DiscoveryOptions{
		HostsCmd: "printf '   \\n# only comment\\n'",
	})
	if err == nil || !strings.Contains(err.Error(), "returned no hosts") {
		t.Errorf("expected 'returned no hosts' error, got: %v", err)
	}

	// 4. Group hosts_cmd failure
	viper.Reset()
	viper.Set("sshrunner.groups.broken.hosts_cmd", "echo 'group-cmd-boom' >&2; exit 1")
	_, _, _, _, err = ResolveDynamicTargets(DiscoveryOptions{
		Groups: []string{"broken"},
	})
	if err == nil || !strings.Contains(err.Error(), `group "broken"`) || !strings.Contains(err.Error(), "group-cmd-boom") {
		t.Errorf("expected group failure error, got: %v", err)
	}

	// 5. Empty hosts_file
	_, _, _, _, err = ResolveDynamicTargets(DiscoveryOptions{
		HostsFile: "-",
		Stdin:     strings.NewReader("# nothing here\n"),
	})
	if err == nil || !strings.Contains(err.Error(), "contained no hosts") {
		t.Errorf("expected 'contained no hosts' error, got: %v", err)
	}
}
