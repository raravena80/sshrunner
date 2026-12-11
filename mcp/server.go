package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/raravena80/sshrunner/exec"
)

// TargetResolver resolves explicit machines and group names into target hosts and optional overrides.
type TargetResolver func(machines []string, groups []string) (resolved []string, user string, port int, key string, err error)

// InventoryProvider returns the current configured inventory.
type InventoryProvider func() any

// Defaults holds default SSH settings for the MCP server.
type Defaults struct {
	User           string
	Port           int
	Key            string
	UseAgent       bool
	AgentSocket    string
	ReadOnly       bool
	TimeoutSeconds int
	Concurrency    int
	MaxOutputBytes int
}

// Server implements a Model Context Protocol (MCP) server over stdio.
type Server struct {
	Version           string
	Defaults          Defaults
	ResolveTargets    TargetResolver
	LoadInventoryFunc InventoryProvider
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type callToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type contentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callToolResult struct {
	Content []contentBlock `json:"content"`
	IsError bool           `json:"isError,omitempty"`
}

type sshExecArgs struct {
	Machines       []string `json:"machines"`
	Groups         []string `json:"groups"`
	Command        string   `json:"command"`
	Script         string   `json:"script"`
	Stdin          string   `json:"stdin"`
	User           string   `json:"user"`
	Port           int      `json:"port"`
	Key            string   `json:"key"`
	UseAgent       *bool    `json:"use_agent"`
	AgentSocket    string   `json:"agent_socket"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	Concurrency    int      `json:"concurrency"`
	MaxOutputBytes int      `json:"max_output_bytes"`
	ReadOnly       *bool    `json:"read_only"`
	DryRun         bool     `json:"dry_run"`
	Canary         int      `json:"canary"`
}

type sshCheckArgs struct {
	Machines       []string `json:"machines"`
	Groups         []string `json:"groups"`
	User           string   `json:"user"`
	Port           int      `json:"port"`
	Key            string   `json:"key"`
	UseAgent       *bool    `json:"use_agent"`
	AgentSocket    string   `json:"agent_socket"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

// Serve reads newline-delimited JSON-RPC 2.0 MCP requests from r and writes responses to w.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	// Allow up to 4MB request lines
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 4*1024*1024)

	enc := json.NewEncoder(w)

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var req jsonRPCRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: -32700, Message: "Parse error: " + err.Error()},
			})
			continue
		}

		// Notifications have no ID and do not expect a response
		if len(req.ID) == 0 {
			continue
		}

		resp := s.handleRequest(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handleRequest(ctx context.Context, req jsonRPCRequest) jsonRPCResponse {
	switch req.Method {
	case "initialize":
		ver := s.Version
		if ver == "" {
			ver = "0.2.0"
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "sshrunner",
					"version": ver,
				},
			},
		}

	case "ping":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}

	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": s.toolDefinitions(),
			},
		}

	case "tools/call":
		var params callToolParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "Invalid params: " + err.Error()},
			}
		}
		res := s.callTool(ctx, params)
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		}

	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("Method not found: %s", req.Method)},
		}
	}
}

func (s *Server) toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "ssh_exec",
			"description": "Execute a shell command or local script across one or more SSH hosts or named inventory groups. Returns structured per-host stdout, stderr, exit code, duration, and error classification.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"machines":         map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "Target hosts (e.g. ['10.0.0.1', 'host2:2222'])"},
					"groups":           map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "Named host groups from ~/.sshrunner.yaml"},
					"command":          map[string]any{"type": "string", "description": "Shell command to run remotely"},
					"script":           map[string]any{"type": "string", "description": "Local script file path to run remotely"},
					"stdin":            map[string]any{"type": "string", "description": "Standard input string passed to remote command"},
					"user":             map[string]any{"type": "string", "description": "SSH username override"},
					"port":             map[string]any{"type": "integer", "description": "Default SSH port override"},
					"key":              map[string]any{"type": "string", "description": "Path to SSH private key override"},
					"use_agent":        map[string]any{"type": "boolean", "description": "Use SSH agent for authentication"},
					"timeout_seconds":  map[string]any{"type": "integer", "description": "Per-host timeout in seconds (default 10)"},
					"concurrency":      map[string]any{"type": "integer", "description": "Max parallel SSH connections (default 20)"},
					"max_output_bytes": map[string]any{"type": "integer", "description": "Max bytes captured per stream per host (default 65536)"},
					"read_only":        map[string]any{"type": "boolean", "description": "Block destructive commands (rm -rf, reboot, mkfs, systemctl stop, etc.)"},
					"dry_run":          map[string]any{"type": "boolean", "description": "Validate policy and resolve targets without connecting"},
					"canary":           map[string]any{"type": "integer", "description": "Run on N canary hosts first; abort remaining hosts if any canary fails"},
				},
			},
		},
		{
			"name":        "ssh_list_inventory",
			"description": "List configured default SSH settings, default machines, and named host groups from ~/.sshrunner.yaml.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "ssh_check_connectivity",
			"description": "Verify SSH connectivity and authentication across specified hosts or named groups by running a fast no-op probe ('true').",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"machines":        map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "Target hosts to check"},
					"groups":          map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "Named host groups to check"},
					"user":            map[string]any{"type": "string", "description": "SSH username override"},
					"port":            map[string]any{"type": "integer", "description": "Default SSH port override"},
					"key":             map[string]any{"type": "string", "description": "SSH private key path override"},
					"use_agent":       map[string]any{"type": "boolean", "description": "Use SSH agent"},
					"timeout_seconds": map[string]any{"type": "integer", "description": "Timeout in seconds (default 5)"},
				},
			},
		},
	}
}

func (s *Server) callTool(ctx context.Context, params callToolParams) callToolResult {
	switch params.Name {
	case "ssh_list_inventory":
		var inv any
		if s.LoadInventoryFunc != nil {
			inv = s.LoadInventoryFunc()
		} else {
			inv = map[string]any{}
		}
		data, _ := json.MarshalIndent(inv, "", "  ")
		return callToolResult{
			Content: []contentBlock{{Type: "text", Text: string(data)}},
		}

	case "ssh_exec":
		var args sshExecArgs
		if len(params.Arguments) > 0 {
			if err := json.Unmarshal(params.Arguments, &args); err != nil {
				return errorToolResult("invalid ssh_exec arguments: " + err.Error())
			}
		}
		return s.runSSHExec(ctx, args)

	case "ssh_check_connectivity":
		var args sshCheckArgs
		if len(params.Arguments) > 0 {
			if err := json.Unmarshal(params.Arguments, &args); err != nil {
				return errorToolResult("invalid ssh_check_connectivity arguments: " + err.Error())
			}
		}
		tSec := args.TimeoutSeconds
		if tSec <= 0 {
			tSec = 5
		}
		return s.runSSHExec(ctx, sshExecArgs{
			Machines:       args.Machines,
			Groups:         args.Groups,
			Command:        "true",
			User:           args.User,
			Port:           args.Port,
			Key:            args.Key,
			UseAgent:       args.UseAgent,
			AgentSocket:    args.AgentSocket,
			TimeoutSeconds: tSec,
		})

	default:
		return errorToolResult(fmt.Sprintf("unknown tool %q", params.Name))
	}
}

func (s *Server) runSSHExec(ctx context.Context, args sshExecArgs) callToolResult {
	u := s.Defaults.User
	p := s.Defaults.Port
	k := s.Defaults.Key
	useAg := s.Defaults.UseAgent
	agSock := s.Defaults.AgentSocket
	ro := s.Defaults.ReadOnly
	tSec := s.Defaults.TimeoutSeconds
	conc := s.Defaults.Concurrency
	maxBytes := s.Defaults.MaxOutputBytes

	var resolved []string
	if s.ResolveTargets != nil {
		var groupUser, groupKey string
		var groupPort int
		var err error
		resolved, groupUser, groupPort, groupKey, err = s.ResolveTargets(args.Machines, args.Groups)
		if err != nil {
			return errorToolResult(err.Error())
		}
		if groupUser != "" {
			u = groupUser
		}
		if groupPort > 0 {
			p = groupPort
		}
		if groupKey != "" {
			k = groupKey
		}
	} else {
		resolved = args.Machines
	}

	if args.User != "" {
		u = args.User
	}
	if args.Port > 0 {
		p = args.Port
	}
	if args.Key != "" {
		k = args.Key
	}
	if args.UseAgent != nil {
		useAg = *args.UseAgent
	}
	if args.AgentSocket != "" {
		agSock = args.AgentSocket
	}
	if args.ReadOnly != nil {
		ro = *args.ReadOnly
	}
	if args.TimeoutSeconds > 0 {
		tSec = args.TimeoutSeconds
	}
	if args.Concurrency > 0 {
		conc = args.Concurrency
	}
	if args.MaxOutputBytes > 0 {
		maxBytes = args.MaxOutputBytes
	}

	report := exec.Execute(ctx,
		exec.Machines(resolved),
		exec.User(u),
		exec.Port(p),
		exec.Cmd(args.Command),
		exec.Script(args.Script),
		exec.Stdin(args.Stdin),
		exec.Key(k),
		exec.UseAgent(useAg),
		exec.AgentSocket(agSock),
		exec.Timeout(time.Duration(tSec)*time.Second),
		exec.Concurrency(conc),
		exec.MaxOutputBytes(maxBytes),
		exec.ReadOnly(ro),
		exec.DryRun(args.DryRun),
		exec.Canary(args.Canary),
	)

	data, _ := json.MarshalIndent(report, "", "  ")
	return callToolResult{
		Content: []contentBlock{{Type: "text", Text: string(data)}},
		IsError: !report.OK,
	}
}

func errorToolResult(msg string) callToolResult {
	rep := exec.RunReport{
		OK:    false,
		Error: msg,
	}
	data, _ := json.MarshalIndent(rep, "", "  ")
	return callToolResult{
		Content: []contentBlock{{Type: "text", Text: string(data)}},
		IsError: true,
	}
}
