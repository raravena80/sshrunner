package cmd

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/spf13/viper"
)

func TestResolveTargetsAndInventory(t *testing.T) {
	viper.Reset()
	defer viper.Reset()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, ".sshrunner.yaml")
	cfgContent := `
sshrunner:
  user: deploy
  port: 22
  machines:
    - 10.0.0.99
  groups:
    prod-web:
      description: Production web tier
      user: ubuntu
      port: 2222
      machines:
        - 10.0.1.1
        - 10.0.1.2
    db:
      - 10.0.2.1
`
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}

	viper.SetConfigFile(cfgPath)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatalf("failed to read config: %v", err)
	}

	inv := LoadInventory()
	if inv.DefaultUser != "deploy" || len(inv.Groups) != 2 {
		t.Fatalf("unexpected inventory: %+v", inv)
	}

	machines, u, p, _, err := ResolveTargets([]string{"10.0.9.9"}, []string{"prod-web", "db"})
	if err != nil {
		t.Fatalf("unexpected error resolving targets: %v", err)
	}
	expected := []string{"10.0.9.9", "10.0.1.1", "10.0.1.2", "10.0.2.1"}
	if !reflect.DeepEqual(machines, expected) {
		t.Fatalf("expected machines %v, got %v", expected, machines)
	}
	if u != "ubuntu" || p != 2222 {
		t.Fatalf("expected group overrides user=ubuntu port=2222, got user=%s port=%d", u, p)
	}

	_, _, _, _, err = ResolveTargets(nil, []string{"nonexistent"})
	if err == nil {
		t.Fatal("expected error for unknown group")
	}
}

func TestBuildExecOptionsAndSchema(t *testing.T) {
	viper.Reset()
	defer viper.Reset()

	inputJSON = `{
		"machines": ["10.0.0.5:2222"],
		"command": "uname -a",
		"user": "admin",
		"port": 2200,
		"timeout_seconds": 15,
		"concurrency": 5,
		"max_output_bytes": 1024,
		"read_only": true,
		"dry_run": true,
		"canary": 1
	}`
	defer func() { inputJSON = "" }()

	viper.Set("sshrunner.output", "json")
	opts, outFmt, err := buildExecOptions(RootCmd)
	if err != nil {
		t.Fatalf("unexpected error in buildExecOptions: %v", err)
	}
	if outFmt != "json" {
		t.Fatalf("expected outFmt=json, got %s", outFmt)
	}
	if len(opts) == 0 {
		t.Fatal("expected non-empty exec options")
	}

	// Test invalid JSON input
	inputJSON = `{invalid`
	if _, _, err := buildExecOptions(RootCmd); err == nil {
		t.Fatal("expected error for invalid --input-json")
	}
	inputJSON = ""

	// Test schema and inventory subcommands
	if err := schemaCmd.RunE(schemaCmd, nil); err != nil {
		t.Fatalf("schemaCmd failed: %v", err)
	}
	if err := inventoryCmd.RunE(inventoryCmd, nil); err != nil {
		t.Fatalf("inventoryCmd failed: %v", err)
	}
}

