// Copyright © 2017-2026 Ricardo Aravena <raravena@branch.io>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package exec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// ErrorCategory classifies SSH execution failures for AI agents and automation.
type ErrorCategory string

const (
	ErrorNone              ErrorCategory = ""
	ErrorValidation        ErrorCategory = "validation_error"
	ErrorPolicyBlocked     ErrorCategory = "policy_blocked"
	ErrorAuthFailed        ErrorCategory = "auth_failed"
	ErrorHostKeyMismatch   ErrorCategory = "host_key_mismatch"
	ErrorConnectionRefused ErrorCategory = "connection_refused"
	ErrorHostUnreachable   ErrorCategory = "host_unreachable"
	ErrorTimeout           ErrorCategory = "timeout"
	ErrorSessionFailed     ErrorCategory = "session_failed"
	ErrorCommandFailed     ErrorCategory = "command_failed"
	ErrorSkippedCanary     ErrorCategory = "skipped_canary_failed"
)

// HostResult represents the structured execution outcome for a single target host.
type HostResult struct {
	Host          string        `json:"host"`
	ResolvedHost  string        `json:"resolved_host,omitempty"`
	Port          int           `json:"port"`
	OK            bool          `json:"ok"`
	Skipped       bool          `json:"skipped,omitempty"`
	DryRun        bool          `json:"dry_run,omitempty"`
	Attempts      int           `json:"attempts,omitempty"`
	ExitCode      int           `json:"exit_code"`
	Stdout        string        `json:"stdout"`
	Stderr        string        `json:"stderr"`
	Truncated     bool          `json:"truncated,omitempty"`
	DurationMs    int64         `json:"duration_ms"`
	Error         string        `json:"error,omitempty"`
	ErrorCategory ErrorCategory `json:"error_category,omitempty"`
}

// OutputGroup groups hosts that produced identical (exit_code, stdout, stderr) output so AI agents can spot fleet outliers.
type OutputGroup struct {
	Fingerprint string   `json:"fingerprint"`
	Count       int      `json:"count"`
	Hosts       []string `json:"hosts"`
	OK          bool     `json:"ok"`
	ExitCode    int      `json:"exit_code"`
	Stdout      string   `json:"stdout"`
	Stderr      string   `json:"stderr"`
	Diff        string   `json:"diff,omitempty"`
}

// Summary aggregates fleet-wide execution metrics.
type Summary struct {
	Total             int   `json:"total"`
	Succeeded         int   `json:"succeeded"`
	Failed            int   `json:"failed"`
	Skipped           int   `json:"skipped"`
	UniqueOutputCount int   `json:"unique_output_count,omitempty"`
	DurationMs        int64 `json:"duration_ms"`
	DryRun            bool  `json:"dry_run,omitempty"`
	ReadOnly          bool  `json:"read_only,omitempty"`
	CanaryCount       int   `json:"canary_count,omitempty"`
}

// RunReport is the top-level structured response returned by Execute and printed in JSON mode.
type RunReport struct {
	OK            bool          `json:"ok"`
	Command       string        `json:"command,omitempty"`
	Script        string        `json:"script,omitempty"`
	Upload        string        `json:"upload,omitempty"`
	User          string        `json:"user"`
	Summary       Summary       `json:"summary"`
	UniqueOutputs []OutputGroup `json:"unique_outputs,omitempty"`
	Results       []HostResult  `json:"results"`
	Error         string        `json:"error,omitempty"`
}

// Options holds all configuration for an sshrunner execution.
type Options struct {
	machines       []string
	port           int
	user           string
	cmd            string
	script         string
	upload         string // "local_path:remote_path"
	stdin          string
	key            string
	agentSocket    string
	useAgent       bool
	jumpHost       string
	sshConfigFile  string
	knownHostsFile string
	strictHostKey  bool
	retries        int
	retryDelay     time.Duration
	dedupe         bool
	diff           bool
	timeout        time.Duration
	concurrency    int
	maxOutputBytes int
	readOnly       bool
	dryRun         bool
	canary         int
	outputFormat   string
	stdoutWriter   io.Writer
}

// User sets the SSH username option.
func User(u string) func(*Options) {
	return func(e *Options) { e.user = u }
}

// Port sets the default SSH port option.
func Port(p int) func(*Options) {
	return func(e *Options) { e.port = p }
}

// Cmd sets the command to be run on target hosts.
func Cmd(c string) func(*Options) {
	return func(e *Options) { e.cmd = c }
}

// Script sets a local script file path whose contents will be executed on target hosts.
func Script(s string) func(*Options) {
	return func(e *Options) { e.script = s }
}

// Upload sets a "local_path:remote_path" specification to upload a local file to each target host.
func Upload(u string) func(*Options) {
	return func(e *Options) { e.upload = u }
}

// Stdin sets optional standard input data to pass to the remote command.
func Stdin(s string) func(*Options) {
	return func(e *Options) { e.stdin = s }
}

// Machines sets the list of machines where to run the command.
func Machines(m []string) func(*Options) {
	return func(e *Options) { e.machines = m }
}

// Key sets the SSH private key filename used to authenticate.
func Key(k string) func(*Options) {
	return func(e *Options) { e.key = k }
}

// UseAgent sets whether to use the SSH agent to authenticate.
func UseAgent(u bool) func(*Options) {
	return func(e *Options) { e.useAgent = u }
}

// AgentSocket sets the SSH agent unix socket file path.
func AgentSocket(s string) func(*Options) {
	return func(e *Options) { e.agentSocket = s }
}

// JumpHost sets an optional ProxyJump / bastion host ("[user@]host[:port]").
func JumpHost(j string) func(*Options) {
	return func(e *Options) { e.jumpHost = strings.TrimSpace(j) }
}

// SSHConfigFile sets a custom ssh_config path for resolving host aliases (defaults to ~/.ssh/config).
func SSHConfigFile(p string) func(*Options) {
	return func(e *Options) { e.sshConfigFile = p }
}

// KnownHostsFile sets the path to a known_hosts file for host key verification.
func KnownHostsFile(p string) func(*Options) {
	return func(e *Options) { e.knownHostsFile = p }
}

// StrictHostKey enables or disables strict host key verification via known_hosts.
func StrictHostKey(strict bool) func(*Options) {
	return func(e *Options) { e.strictHostKey = strict }
}

// Retries sets the number of additional retry attempts on transient connection/timeout failures.
func Retries(n int) func(*Options) {
	return func(e *Options) { e.retries = n }
}

// RetryDelay sets the initial backoff delay between retries.
func RetryDelay(d time.Duration) func(*Options) {
	return func(e *Options) { e.retryDelay = d }
}

// Dedupe enables grouping identical host outputs into UniqueOutputs (and collapsing text output).
func Dedupe(d bool) func(*Options) {
	return func(e *Options) { e.dedupe = d }
}

// Diff enables computing a unified line diff for outlier output groups against the majority baseline.
func Diff(d bool) func(*Options) {
	return func(e *Options) {
		e.diff = d
		if d {
			e.dedupe = true
		}
	}
}

// Timeout sets the per-host connection and command execution timeout.
func Timeout(d time.Duration) func(*Options) {
	return func(e *Options) { e.timeout = d }
}

// Concurrency sets the maximum number of parallel SSH connections.
func Concurrency(n int) func(*Options) {
	return func(e *Options) { e.concurrency = n }
}

// MaxOutputBytes sets the maximum bytes captured per stream (stdout/stderr) per host.
func MaxOutputBytes(n int) func(*Options) {
	return func(e *Options) { e.maxOutputBytes = n }
}

// ReadOnly enables or disables the agent safety guardrail against destructive commands.
func ReadOnly(ro bool) func(*Options) {
	return func(e *Options) { e.readOnly = ro }
}

// DryRun enables or disables dry-run mode (validates and resolves targets without connecting).
func DryRun(dr bool) func(*Options) {
	return func(e *Options) { e.dryRun = dr }
}

// Canary sets the number of canary hosts to execute on first before proceeding to the rest of the fleet.
func Canary(n int) func(*Options) {
	return func(e *Options) { e.canary = n }
}

// OutputFormat sets the output format ("text", "json", "jsonl").
func OutputFormat(f string) func(*Options) {
	return func(e *Options) { e.outputFormat = strings.ToLower(strings.TrimSpace(f)) }
}

// StdoutWriter overrides the output writer (defaults to os.Stdout).
func StdoutWriter(w io.Writer) func(*Options) {
	return func(e *Options) { e.stdoutWriter = w }
}

func makeSigner(keyname string) (ssh.Signer, error) {
	buf, err := os.ReadFile(keyname)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(buf)
	if err != nil {
		return nil, err
	}
	return signer, nil
}

func makeKeyring(key, socket string, useAgent bool) ssh.AuthMethod {
	signers := []ssh.Signer{}

	if useAgent && socket != "" {
		aConn, err := net.Dial("unix", socket)
		if err == nil && aConn != nil {
			sshAgent := agent.NewClient(aConn)
			aSigners, err := sshAgent.Signers()
			if err == nil {
				signers = append(signers, aSigners...)
			}
		}
	}

	if key != "" {
		signer, err := makeSigner(key)
		if err == nil && signer != nil {
			signers = append(signers, signer)
		}
	}
	return ssh.PublicKeys(signers...)
}

func buildHostKeyCallback(opt Options) (ssh.HostKeyCallback, error) {
	if !opt.strictHostKey && opt.knownHostsFile == "" {
		return ssh.InsecureIgnoreHostKey(), nil
	}
	khPath := opt.knownHostsFile
	if khPath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("cannot locate home directory for known_hosts: %w", err)
		}
		khPath = filepath.Join(home, ".ssh", "known_hosts")
	}
	cb, err := knownhosts.New(khPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load known_hosts from %q: %w", khPath, err)
	}
	return cb, nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	totalLen := len(p)
	if l.max <= 0 {
		return l.buf.Write(p)
	}
	remaining := l.max - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return totalLen, nil
	}
	if len(p) > remaining {
		l.truncated = true
		_, err := l.buf.Write(p[:remaining])
		return totalLen, err
	}
	return l.buf.Write(p)
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func resolveHostPort(machine string, defaultPort int) (string, int) {
	if h, pStr, err := net.SplitHostPort(machine); err == nil {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
			return h, p
		}
	}
	return machine, defaultPort
}

func parseJumpSpec(jump string, defaultUser string, defaultPort int) (user, host string, port int) {
	user = defaultUser
	port = defaultPort
	if port <= 0 {
		port = 22
	}
	rest := strings.TrimSpace(jump)
	if atIdx := strings.Index(rest, "@"); atIdx >= 0 {
		user = rest[:atIdx]
		rest = rest[atIdx+1:]
	}
	host, port = resolveHostPort(rest, port)
	return user, host, port
}

func classifyError(err error) (ErrorCategory, int) {
	if err == nil {
		return ErrorNone, 0
	}
	var keyErr *knownhosts.KeyError
	if errors.As(err, &keyErr) {
		return ErrorHostKeyMismatch, -1
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		return ErrorCommandFailed, exitErr.ExitStatus()
	}
	var exitMissing *ssh.ExitMissingError
	if errors.As(err, &exitMissing) {
		return ErrorCommandFailed, -1
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrorTimeout, -1
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrorTimeout, -1
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "key is unknown"),
		strings.Contains(msg, "key mismatch"),
		strings.Contains(msg, "host key"):
		return ErrorHostKeyMismatch, -1
	case strings.Contains(msg, "unable to authenticate"),
		strings.Contains(msg, "no supported methods remain"),
		strings.Contains(msg, "permission denied"):
		return ErrorAuthFailed, -1
	case strings.Contains(msg, "connection refused"):
		return ErrorConnectionRefused, -1
	case strings.Contains(msg, "i/o timeout"),
		strings.Contains(msg, "timed out"),
		strings.Contains(msg, "deadline exceeded"):
		return ErrorTimeout, -1
	case strings.Contains(msg, "no such host"),
		strings.Contains(msg, "network is unreachable"),
		strings.Contains(msg, "no route to host"):
		return ErrorHostUnreachable, -1
	default:
		return ErrorSessionFailed, -1
	}
}

func isTransientCategory(cat ErrorCategory) bool {
	return cat == ErrorConnectionRefused || cat == ErrorTimeout || cat == ErrorHostUnreachable || cat == ErrorSessionFailed
}

type uploadSpec struct {
	localPath  string
	remotePath string
	content    []byte
	mode       os.FileMode
}

func parseUploadSpec(spec string) (*uploadSpec, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	parts := strings.SplitN(spec, ":", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return nil, fmt.Errorf("invalid upload specification %q: expected local_path:remote_path", spec)
	}
	localPath := strings.TrimSpace(parts[0])
	remotePath := strings.TrimSpace(parts[1])
	info, err := os.Stat(localPath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat upload source %q: %w", localPath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("upload source %q is a directory (only files are supported)", localPath)
	}
	data, err := os.ReadFile(localPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read upload source %q: %w", localPath, err)
	}
	return &uploadSpec{
		localPath:  localPath,
		remotePath: remotePath,
		content:    data,
		mode:       info.Mode().Perm(),
	}, nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func executeHostOnce(ctx context.Context, opt Options, machine string, baseCallback ssh.HostKeyCallback, scriptContent string, upSpec *uploadSpec) HostResult {
	start := time.Now()
	rawHost, explicitPort := resolveHostPort(machine, 0)
	sshCfg := ResolveSSHConfig(rawHost, opt.sshConfigFile)

	targetHost := rawHost
	if sshCfg.HostName != "" {
		targetHost = sshCfg.HostName
	}

	port := opt.port
	if explicitPort > 0 {
		port = explicitPort
	} else if port <= 0 && sshCfg.Port > 0 {
		port = sshCfg.Port
	}
	if port <= 0 {
		port = 22
	}

	user := opt.user
	if user == "" && sshCfg.User != "" {
		user = sshCfg.User
	}

	keyPath := opt.key
	if keyPath == "" && sshCfg.IdentityFile != "" {
		if _, err := os.Stat(sshCfg.IdentityFile); err == nil {
			keyPath = sshCfg.IdentityFile
		}
	}

	jump := opt.jumpHost
	if jump == "" && sshCfg.ProxyJump != "" {
		jump = sshCfg.ProxyJump
	}

	res := HostResult{
		Host: machine,
		Port: port,
	}
	if targetHost != rawHost {
		res.ResolvedHost = targetHost
	}

	if opt.dryRun {
		res.OK = true
		res.DryRun = true
		res.ExitCode = 0
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	timeout := opt.timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	hostCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	clientConfig := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			makeKeyring(keyPath, opt.agentSocket, opt.useAgent),
		},
		HostKeyCallback: baseCallback,
		Timeout:         timeout,
	}

	addr := net.JoinHostPort(targetHost, strconv.Itoa(port))
	var client *ssh.Client
	var bastionClient *ssh.Client

	if jump != "" {
		jUser, jHost, jPort := parseJumpSpec(jump, user, 22)
		jAddr := net.JoinHostPort(jHost, strconv.Itoa(jPort))
		jConfig := &ssh.ClientConfig{
			User: jUser,
			Auth: []ssh.AuthMethod{
				makeKeyring(keyPath, opt.agentSocket, opt.useAgent),
			},
			HostKeyCallback: baseCallback,
			Timeout:         timeout,
		}
		dialer := net.Dialer{Timeout: timeout}
		jRawConn, err := dialer.DialContext(hostCtx, "tcp", jAddr)
		if err != nil {
			cat, code := classifyError(err)
			res.Error = fmt.Sprintf("bastion dial (%s): %v", jAddr, err)
			res.ErrorCategory = cat
			res.ExitCode = code
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		if dl, ok := hostCtx.Deadline(); ok {
			_ = jRawConn.SetDeadline(dl)
		}
		jSSHConn, jChans, jReqs, err := ssh.NewClientConn(jRawConn, jAddr, jConfig)
		if err != nil {
			_ = jRawConn.Close()
			cat, code := classifyError(err)
			res.Error = fmt.Sprintf("bastion ssh (%s): %v", jAddr, err)
			res.ErrorCategory = cat
			res.ExitCode = code
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		bastionClient = ssh.NewClient(jSSHConn, jChans, jReqs)
		defer func() { _ = bastionClient.Close() }()

		tunneledConn, err := bastionClient.Dial("tcp", addr)
		if err != nil {
			cat, code := classifyError(err)
			res.Error = fmt.Sprintf("bastion tunnel to %s: %v", addr, err)
			res.ErrorCategory = cat
			res.ExitCode = code
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		sshConn, chans, reqs, err := ssh.NewClientConn(tunneledConn, addr, clientConfig)
		if err != nil {
			_ = tunneledConn.Close()
			cat, code := classifyError(err)
			res.Error = err.Error()
			res.ErrorCategory = cat
			res.ExitCode = code
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		client = ssh.NewClient(sshConn, chans, reqs)
	} else {
		dialer := net.Dialer{Timeout: timeout}
		rawConn, err := dialer.DialContext(hostCtx, "tcp", addr)
		if err != nil {
			cat, code := classifyError(err)
			res.Error = err.Error()
			res.ErrorCategory = cat
			res.ExitCode = code
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		if dl, ok := hostCtx.Deadline(); ok {
			_ = rawConn.SetDeadline(dl)
		}
		sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, clientConfig)
		if err != nil {
			_ = rawConn.Close()
			cat, code := classifyError(err)
			res.Error = err.Error()
			res.ErrorCategory = cat
			res.ExitCode = code
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		client = ssh.NewClient(sshConn, chans, reqs)
	}
	defer func() { _ = client.Close() }()

	// Optional file upload step before running command/script
	if upSpec != nil {
		upSession, err := client.NewSession()
		if err != nil {
			cat, code := classifyError(err)
			res.Error = fmt.Sprintf("upload session failed: %v", err)
			res.ErrorCategory = cat
			res.ExitCode = code
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		var upStderr bytes.Buffer
		upSession.Stderr = &upStderr
		upSession.Stdin = bytes.NewReader(upSpec.content)
		quotedDst := shellQuote(upSpec.remotePath)
		upCmd := fmt.Sprintf("cat > %s && chmod %04o %s", quotedDst, upSpec.mode, quotedDst)
		err = upSession.Run(upCmd)
		_ = upSession.Close()
		if err != nil {
			cat, code := classifyError(err)
			res.Error = fmt.Sprintf("upload to %s failed: %v (%s)", upSpec.remotePath, err, strings.TrimSpace(upStderr.String()))
			res.ErrorCategory = cat
			res.ExitCode = code
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		if opt.cmd == "" && scriptContent == "" {
			res.OK = true
			res.ExitCode = 0
			res.Stdout = fmt.Sprintf("uploaded %d bytes to %s\n", len(upSpec.content), upSpec.remotePath)
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
	}

	session, err := client.NewSession()
	if err != nil {
		cat, code := classifyError(err)
		res.Error = err.Error()
		res.ErrorCategory = cat
		res.ExitCode = code
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	defer func() { _ = session.Close() }()

	stdoutBuf := &limitedBuffer{max: opt.maxOutputBytes}
	stderrBuf := &limitedBuffer{max: opt.maxOutputBytes}
	session.Stdout = stdoutBuf
	session.Stderr = stderrBuf

	remoteCmd := opt.cmd
	if scriptContent != "" {
		if remoteCmd == "" {
			remoteCmd = "sh -s"
		}
		if opt.stdin != "" {
			session.Stdin = strings.NewReader(scriptContent + "\n" + opt.stdin)
		} else {
			session.Stdin = strings.NewReader(scriptContent)
		}
	} else if opt.stdin != "" {
		session.Stdin = strings.NewReader(opt.stdin)
	}

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- session.Run(remoteCmd)
	}()

	select {
	case <-hostCtx.Done():
		_ = session.Close()
		_ = client.Close()
		err = hostCtx.Err()
	case err = <-doneCh:
	}

	res.Stdout = stdoutBuf.String()
	res.Stderr = stderrBuf.String()
	res.Truncated = stdoutBuf.truncated || stderrBuf.truncated
	res.DurationMs = time.Since(start).Milliseconds()

	if errors.Is(hostCtx.Err(), context.DeadlineExceeded) {
		err = hostCtx.Err()
	} else if dl, ok := hostCtx.Deadline(); ok && !time.Now().Before(dl) && err != nil {
		err = context.DeadlineExceeded
	}

	if err != nil {
		cat, code := classifyError(err)
		res.OK = false
		res.ExitCode = code
		res.Error = err.Error()
		res.ErrorCategory = cat
		return res
	}

	res.OK = true
	res.ExitCode = 0
	return res
}

func executeHostWithRetries(ctx context.Context, opt Options, machine string, baseCallback ssh.HostKeyCallback, scriptContent string, upSpec *uploadSpec) HostResult {
	maxAttempts := 1
	if opt.retries > 0 && !opt.dryRun {
		maxAttempts += opt.retries
	}
	delay := opt.retryDelay
	if delay <= 0 {
		delay = 250 * time.Millisecond
	}

	var last HostResult
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		last = executeHostOnce(ctx, opt, machine, baseCallback, scriptContent, upSpec)
		if maxAttempts > 1 {
			last.Attempts = attempt
		}
		if last.OK || !isTransientCategory(last.ErrorCategory) || attempt == maxAttempts {
			return last
		}
		select {
		case <-ctx.Done():
			return last
		case <-time.After(delay):
			delay *= 2
		}
	}
	return last
}

func computeUniqueOutputs(results []HostResult) []OutputGroup {
	type groupKey struct {
		ok       bool
		exitCode int
		stdout   string
		stderr   string
	}
	groupsMap := make(map[groupKey]*OutputGroup)
	var order []groupKey

	for _, r := range results {
		if r.Skipped {
			continue
		}
		k := groupKey{
			ok:       r.OK,
			exitCode: r.ExitCode,
			stdout:   r.Stdout,
			stderr:   r.Stderr,
		}
		g, exists := groupsMap[k]
		if !exists {
			h := sha256.Sum256([]byte(fmt.Sprintf("%v|%d|%s|%s", r.OK, r.ExitCode, r.Stdout, r.Stderr)))
			g = &OutputGroup{
				Fingerprint: hex.EncodeToString(h[:6]),
				OK:          r.OK,
				ExitCode:    r.ExitCode,
				Stdout:      r.Stdout,
				Stderr:      r.Stderr,
			}
			groupsMap[k] = g
			order = append(order, k)
		}
		g.Count++
		g.Hosts = append(g.Hosts, r.Host)
	}

	out := make([]OutputGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *groupsMap[k])
	}
	// Sort largest groups first so outliers appear clearly at the bottom
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Count > out[j].Count
	})
	return out
}

// Execute runs the configured SSH command, script, or upload across target machines and returns a structured RunReport.
func Execute(ctx context.Context, options ...func(*Options)) RunReport {
	start := time.Now()
	opt := Options{
		timeout:        10 * time.Second,
		concurrency:    20,
		maxOutputBytes: 64 * 1024,
	}
	for _, option := range options {
		option(&opt)
	}
	if opt.timeout <= 0 {
		opt.timeout = 10 * time.Second
	}

	report := RunReport{
		OK:      true,
		Command: opt.cmd,
		Script:  opt.script,
		Upload:  opt.upload,
		User:    opt.user,
		Results: make([]HostResult, len(opt.machines)),
		Summary: Summary{
			Total:       len(opt.machines),
			DryRun:      opt.dryRun,
			ReadOnly:    opt.readOnly,
			CanaryCount: opt.canary,
		},
	}

	failAll := func(errMsg string, cat ErrorCategory) RunReport {
		report.OK = false
		report.Error = errMsg
		report.Summary.Failed = len(opt.machines)
		for i, m := range opt.machines {
			_, p := resolveHostPort(m, opt.port)
			report.Results[i] = HostResult{
				Host:          m,
				Port:          p,
				OK:            false,
				ExitCode:      -1,
				Error:         errMsg,
				ErrorCategory: cat,
			}
		}
		return report
	}

	if opt.readOnly && opt.upload != "" {
		return failAll("blocked by read-only policy (file_upload): file uploads are not permitted in read-only mode", ErrorPolicyBlocked)
	}

	upSpec, err := parseUploadSpec(opt.upload)
	if err != nil {
		return failAll(err.Error(), ErrorValidation)
	}

	var scriptContent string
	if opt.script != "" {
		data, err := os.ReadFile(opt.script)
		if err != nil {
			return failAll(fmt.Sprintf("failed to read script %q: %v", opt.script, err), ErrorValidation)
		}
		scriptContent = string(data)
	}

	if opt.readOnly {
		if err := ValidateReadOnly(opt.cmd); err != nil {
			return failAll(err.Error(), ErrorPolicyBlocked)
		}
		if scriptContent != "" {
			if err := ValidateReadOnly(scriptContent); err != nil {
				return failAll(err.Error(), ErrorPolicyBlocked)
			}
		}
	}

	hostKeyCallback, err := buildHostKeyCallback(opt)
	if err != nil {
		return failAll(err.Error(), ErrorValidation)
	}

	if len(opt.machines) == 0 {
		report.Summary.DurationMs = time.Since(start).Milliseconds()
		return report
	}

	runBatch := func(indices []int) bool {
		concurrency := opt.concurrency
		if concurrency <= 0 || concurrency > len(indices) {
			concurrency = len(indices)
		}
		if concurrency == 0 {
			return true
		}
		sem := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		var mu sync.Mutex
		batchOK := true

		for _, idx := range indices {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				hr := executeHostWithRetries(ctx, opt, opt.machines[i], hostKeyCallback, scriptContent, upSpec)
				mu.Lock()
				report.Results[i] = hr
				if !hr.OK {
					batchOK = false
				}
				mu.Unlock()
			}(idx)
		}
		wg.Wait()
		return batchOK
	}

	allIndices := make([]int, len(opt.machines))
	for i := range opt.machines {
		allIndices[i] = i
	}

	if opt.canary > 0 && opt.canary < len(opt.machines) {
		canaryIndices := allIndices[:opt.canary]
		remainingIndices := allIndices[opt.canary:]
		canaryOK := runBatch(canaryIndices)
		if !canaryOK {
			for _, idx := range remainingIndices {
				m := opt.machines[idx]
				_, p := resolveHostPort(m, opt.port)
				report.Results[idx] = HostResult{
					Host:          m,
					Port:          p,
					OK:            false,
					Skipped:       true,
					ExitCode:      -1,
					Error:         "aborted remaining hosts because canary execution failed",
					ErrorCategory: ErrorSkippedCanary,
				}
			}
		} else {
			runBatch(remainingIndices)
		}
	} else {
		runBatch(allIndices)
	}

	for _, r := range report.Results {
		switch {
		case r.Skipped:
			report.Summary.Skipped++
			report.OK = false
		case r.OK:
			report.Summary.Succeeded++
		default:
			report.Summary.Failed++
			report.OK = false
		}
	}

	uniqueGroups := computeUniqueOutputs(report.Results)
	if opt.diff && len(uniqueGroups) > 1 {
		baseLines := splitLines(uniqueGroups[0].Stdout)
		baseLabel := fmt.Sprintf("baseline (%d hosts: %s)", uniqueGroups[0].Count, strings.Join(uniqueGroups[0].Hosts, ","))
		for i := 1; i < len(uniqueGroups); i++ {
			outLabel := fmt.Sprintf("outlier (%d hosts: %s)", uniqueGroups[i].Count, strings.Join(uniqueGroups[i].Hosts, ","))
			uniqueGroups[i].Diff = computeSimpleDiff(baseLabel, outLabel, baseLines, splitLines(uniqueGroups[i].Stdout))
		}
	}
	report.Summary.UniqueOutputCount = len(uniqueGroups)
	if opt.dedupe || opt.diff {
		report.UniqueOutputs = uniqueGroups
	}

	report.Summary.DurationMs = time.Since(start).Milliseconds()
	return report
}

// FormatReport writes the RunReport to w using the requested format ("text", "json", "jsonl").
func FormatReport(w io.Writer, report RunReport, format string) error {
	if w == nil {
		w = os.Stdout
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	case "jsonl", "ndjson":
		enc := json.NewEncoder(w)
		for _, r := range report.Results {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
		return nil
	default:
		if report.Error != "" && len(report.Results) == 0 {
			_, _ = fmt.Fprintln(w, "Error:", report.Error)
			return nil
		}
		if len(report.UniqueOutputs) > 0 {
			for _, g := range report.UniqueOutputs {
				_, _ = fmt.Fprintf(w, "=== [%d hosts: %s] (exit=%d) ===\n%s", g.Count, strings.Join(g.Hosts, ", "), g.ExitCode, g.Stdout)
				if g.Stderr != "" {
					_, _ = fmt.Fprintf(w, "--- stderr ---\n%s", g.Stderr)
				}
				if g.Diff != "" {
					_, _ = fmt.Fprintf(w, "--- drift diff vs baseline ---\n%s", g.Diff)
				}
			}
			return nil
		}
		for _, r := range report.Results {
			if r.DryRun {
				_, _ = fmt.Fprintf(w, "%s (port %d): [dry-run] user=%s cmd=%q\n", r.Host, r.Port, report.User, report.Command)
				continue
			}
			if r.OK {
				_, _ = fmt.Fprintf(w, "%s:\n%s", r.Host, r.Stdout)
				if r.Stderr != "" {
					_, _ = fmt.Fprintf(w, "%s (stderr):\n%s", r.Host, r.Stderr)
				}
			} else {
				if r.Stdout != "" {
					_, _ = fmt.Fprintf(w, "%s:\n%s\n", r.Host, r.Stdout)
				}
				if r.Stderr != "" {
					_, _ = fmt.Fprintf(w, "%s (stderr):\n%s\n", r.Host, r.Stderr)
				}
				_, _ = fmt.Fprintf(w, "%s [%s]: %s\n", r.Host, r.ErrorCategory, r.Error)
			}
		}
		return nil
	}
}

// Run executes the configured SSH command and prints results in the selected output format.
func Run(options ...func(*Options)) bool {
	opt := Options{}
	for _, option := range options {
		option(&opt)
	}
	w := opt.stdoutWriter
	if w == nil {
		w = os.Stdout
	}
	report := Execute(context.Background(), options...)
	_ = FormatReport(w, report, opt.outputFormat)
	return report.OK
}
