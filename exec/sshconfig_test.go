package exec

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDiscoverSSHConfigHosts(t *testing.T) {
	tmpDir := t.TempDir()
	incDir := filepath.Join(tmpDir, "config.d")
	if err := os.MkdirAll(incDir, 0755); err != nil {
		t.Fatal(err)
	}

	incFile := filepath.Join(incDir, "db.conf")
	incContent := `
Host db-primary-01 db-replica-01
  HostName 10.0.2.10
  User postgres

Host *.internal
  User admin
`
	if err := os.WriteFile(incFile, []byte(incContent), 0600); err != nil {
		t.Fatal(err)
	}

	mainConfig := filepath.Join(tmpDir, "config")
	mainContent := `
Include config.d/*.conf

Host *
  ServerAliveInterval 30

Host web-prod-01 web-prod-02 !web-prod-bad
  HostName %h.example.com
  User ubuntu

Host bastion-01
  HostName 203.0.113.5
`
	if err := os.WriteFile(mainConfig, []byte(mainContent), 0600); err != nil {
		t.Fatal(err)
	}

	hosts, err := DiscoverSSHConfigHosts(mainConfig, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantAll := []string{"db-primary-01", "db-replica-01", "web-prod-01", "web-prod-02", "bastion-01"}
	if !reflect.DeepEqual(hosts, wantAll) {
		t.Errorf("got %v, want %v", hosts, wantAll)
	}

	webOnly, err := DiscoverSSHConfigHosts(mainConfig, "web-*")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantWeb := []string{"web-prod-01", "web-prod-02"}
	if !reflect.DeepEqual(webOnly, wantWeb) {
		t.Errorf("got %v, want %v", webOnly, wantWeb)
	}
}
