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
