package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPServer(t *testing.T) {
	srv := &Server{
		Version: "0.2.0-test",
		Defaults: Defaults{
			User:           "testuser",
			Port:           22,
			TimeoutSeconds: 5,
			Concurrency:    10,
			MaxOutputBytes: 4096,
		},
		ResolveTargets: func(machines []string, groups []string) ([]string, string, int, string, error) {
			if len(groups) > 0 && groups[0] == "web" {
				return []string{"10.0.0.1", "10.0.0.2"}, "ubuntu", 2222, "", nil
			}
			return machines, "", 0, "", nil
		},
		LoadInventoryFunc: func() any {
			return map[string]any{
				"default_user": "testuser",
				"groups": []map[string]any{
					{"name": "web", "machines": []string{"10.0.0.1", "10.0.0.2"}},
				},
			}
		},
	}

	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ssh_list_inventory"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ssh_exec","arguments":{"groups":["web"],"command":"uptime","dry_run":true}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ssh_exec","arguments":{"machines":["10.0.0.1"],"command":"rm -rf /","read_only":true}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":7,"method":"unknown_method"}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"unknown_tool"}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ssh_check_connectivity","arguments":{"machines":["127.0.0.1:1"],"timeout_seconds":1}}}`,
		`{invalid_json`,
	}

	input := strings.Join(requests, "\n") + "\n"
	var out bytes.Buffer

	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve returned unexpected error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 10 {
		t.Fatalf("expected 10 JSON-RPC responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}

	// Verify tools/list response (id=2)
	var listResp struct {
		ID     int `json:"id"`
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatalf("failed to unmarshal tools/list response: %v", err)
	}
	if len(listResp.Result.Tools) != 3 {
		t.Fatalf("expected 3 MCP tools, got %d", len(listResp.Result.Tools))
	}

	// Verify dry_run ssh_exec (id=4)
	var execResp struct {
		ID     int            `json:"id"`
		Result callToolResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &execResp); err != nil {
		t.Fatalf("failed to unmarshal ssh_exec dry_run response: %v", err)
	}
	if execResp.Result.IsError {
		t.Fatalf("expected dry_run ssh_exec to succeed, got error: %s", execResp.Result.Content[0].Text)
	}
	if !strings.Contains(execResp.Result.Content[0].Text, `"10.0.0.1"`) {
		t.Fatalf("expected resolved group host in output, got: %s", execResp.Result.Content[0].Text)
	}

	// Verify read_only policy block (id=5)
	var roResp struct {
		ID     int            `json:"id"`
		Result callToolResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[4]), &roResp); err != nil {
		t.Fatalf("failed to unmarshal ssh_exec read_only response: %v", err)
	}
	if !roResp.Result.IsError || !strings.Contains(roResp.Result.Content[0].Text, "policy_blocked") {
		t.Fatalf("expected read_only ssh_exec to be blocked by policy, got: %s", roResp.Result.Content[0].Text)
	}
}
