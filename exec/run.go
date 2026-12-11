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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// ErrorCategory classifies SSH execution failures for AI agents and automation.
type ErrorCategory string

const (
	ErrorNone              ErrorCategory = ""
	ErrorValidation        ErrorCategory = "validation_error"
	ErrorPolicyBlocked     ErrorCategory = "policy_blocked"
	ErrorAuthFailed        ErrorCategory = "auth_failed"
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
	Port          int           `json:"port"`
	OK            bool          `json:"ok"`
	Skipped       bool          `json:"skipped,omitempty"`
	DryRun        bool          `json:"dry_run,omitempty"`
	ExitCode      int           `json:"exit_code"`
	Stdout        string        `json:"stdout"`
	Stderr        string        `json:"stderr"`
	Truncated     bool          `json:"truncated,omitempty"`
	DurationMs    int64         `json:"duration_ms"`
	Error         string        `json:"error,omitempty"`
	ErrorCategory ErrorCategory `json:"error_category,omitempty"`
}

// Summary aggregates fleet-wide execution metrics.
type Summary struct {
	Total       int   `json:"total"`
	Succeeded   int   `json:"succeeded"`
	Failed      int   `json:"failed"`
	Skipped     int   `json:"skipped"`
	DurationMs  int64 `json:"duration_ms"`
	DryRun      bool  `json:"dry_run,omitempty"`
	ReadOnly    bool  `json:"read_only,omitempty"`
	CanaryCount int   `json:"canary_count,omitempty"`
}

// RunReport is the top-level structured response returned by Execute and printed in JSON mode.
type RunReport struct {
	OK      bool         `json:"ok"`
	Command string       `json:"command,omitempty"`
	Script  string       `json:"script,omitempty"`
	User    string       `json:"user"`
	Summary Summary      `json:"summary"`
	Results []HostResult `json:"results"`
	Error   string       `json:"error,omitempty"`
}

// Options holds all configuration for an sshrunner execution.
type Options struct {
	machines       []string
	port           int
	user           string
	cmd            string
	script         string
	stdin          string
	key            string
	agentSocket    string
	useAgent       bool
	timeout        time.Duration
	concurrency    int
	maxOutputBytes int
	readOnly       bool
	dryRun         bool
	canary         int
	outputFormat   string
	stdoutWriter   io.Writer
}

type executeResult struct {
	result string
	err    error
}

// User sets the SSH username option.
func User(u string) func(*Options) {
	return func(e *Options) {
		e.user = u
	}
}

// Port sets the default SSH port option.
func Port(p int) func(*Options) {
	return func(e *Options) {
		e.port = p
	}
}

// Cmd sets the command to be run on target hosts.
func Cmd(c string) func(*Options) {
	return func(e *Options) {
		e.cmd = c
	}
}

// Script sets a local script file path whose contents will be executed on target hosts.
func Script(s string) func(*Options) {
	return func(e *Options) {
		e.script = s
	}
}

// Stdin sets optional standard input data to pass to the remote command.
func Stdin(s string) func(*Options) {
	return func(e *Options) {
		e.stdin = s
	}
}

// Machines sets the list of machines where to run the command.
func Machines(m []string) func(*Options) {
	return func(e *Options) {
		e.machines = m
	}
}

// Key sets the SSH private key filename used to authenticate.
func Key(k string) func(*Options) {
	return func(e *Options) {
		e.key = k
	}
}

// UseAgent sets whether to use the SSH agent to authenticate.
func UseAgent(u bool) func(*Options) {
	return func(e *Options) {
		e.useAgent = u
	}
}

// AgentSocket sets the SSH agent unix socket file path.
func AgentSocket(s string) func(*Options) {
	return func(e *Options) {
		e.agentSocket = s
	}
}

// Timeout sets the per-host connection and command execution timeout.
func Timeout(d time.Duration) func(*Options) {
	return func(e *Options) {
		e.timeout = d
	}
}

// Concurrency sets the maximum number of parallel SSH connections.
func Concurrency(n int) func(*Options) {
	return func(e *Options) {
		e.concurrency = n
	}
}

// MaxOutputBytes sets the maximum bytes captured per stream (stdout/stderr) per host.
func MaxOutputBytes(n int) func(*Options) {
	return func(e *Options) {
		e.maxOutputBytes = n
	}
}

// ReadOnly enables or disables the agent safety guardrail against destructive commands.
func ReadOnly(ro bool) func(*Options) {
	return func(e *Options) {
		e.readOnly = ro
	}
}

// DryRun enables or disables dry-run mode (validates and resolves targets without connecting).
func DryRun(dr bool) func(*Options) {
	return func(e *Options) {
		e.dryRun = dr
	}
}

// Canary sets the number of canary hosts to execute on first before proceeding to the rest of the fleet.
func Canary(n int) func(*Options) {
	return func(e *Options) {
		e.canary = n
	}
}

// OutputFormat sets the output format ("text", "json", "jsonl").
func OutputFormat(f string) func(*Options) {
	return func(e *Options) {
		e.outputFormat = strings.ToLower(strings.TrimSpace(f))
	}
}

// StdoutWriter overrides the output writer (defaults to os.Stdout).
func StdoutWriter(w io.Writer) func(*Options) {
	return func(e *Options) {
		e.stdoutWriter = w
	}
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
	if defaultPort <= 0 {
		defaultPort = 22
	}
	if h, pStr, err := net.SplitHostPort(machine); err == nil {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
			return h, p
		}
	}
	return machine, defaultPort
}

func classifyError(err error) (ErrorCategory, int) {
	if err == nil {
		return ErrorNone, 0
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

func executeHost(ctx context.Context, opt Options, machine string, config *ssh.ClientConfig, scriptContent string) HostResult {
	start := time.Now()
	host, port := resolveHostPort(machine, opt.port)
	res := HostResult{
		Host: machine,
		Port: port,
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

	addr := net.JoinHostPort(host, strconv.Itoa(port))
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

	// Ensure deadline applies during SSH handshake and execution.
	if dl, ok := hostCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, config)
	if err != nil {
		_ = rawConn.Close()
		cat, code := classifyError(err)
		res.Error = err.Error()
		res.ErrorCategory = cat
		res.ExitCode = code
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		cat, code := classifyError(err)
		res.Error = err.Error()
		res.ErrorCategory = cat
		res.ExitCode = code
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	defer session.Close()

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

func executeCmd(opt Options, hostname string, config *ssh.ClientConfig) executeResult {
	hr := executeHost(context.Background(), opt, hostname, config, "")
	if hr.OK {
		return executeResult{
			result: hostname + ":\n" + hr.Stdout,
			err:    nil,
		}
	}
	if hr.ErrorCategory == ErrorConnectionRefused || hr.ErrorCategory == ErrorHostUnreachable || hr.ErrorCategory == ErrorAuthFailed || hr.ErrorCategory == ErrorTimeout {
		return executeResult{
			result: "Connection refused",
			err:    errors.New(hr.Error),
		}
	}
	return executeResult{
		result: hostname + ":\n" + hr.Stdout,
		err:    errors.New(hr.Error),
	}
}

// Execute runs the configured SSH command or script across target machines and returns a structured RunReport.
func Execute(ctx context.Context, options ...func(*Options)) RunReport {
	start := time.Now()
	opt := Options{
		port:           22,
		timeout:        10 * time.Second,
		concurrency:    20,
		maxOutputBytes: 64 * 1024,
	}
	for _, option := range options {
		option(&opt)
	}
	if opt.port <= 0 {
		opt.port = 22
	}
	if opt.timeout <= 0 {
		opt.timeout = 10 * time.Second
	}

	report := RunReport{
		OK:      true,
		Command: opt.cmd,
		Script:  opt.script,
		User:    opt.user,
		Results: make([]HostResult, len(opt.machines)),
		Summary: Summary{
			Total:       len(opt.machines),
			DryRun:      opt.dryRun,
			ReadOnly:    opt.readOnly,
			CanaryCount: opt.canary,
		},
	}

	var scriptContent string
	if opt.script != "" {
		data, err := os.ReadFile(opt.script)
		if err != nil {
			report.OK = false
			report.Error = fmt.Sprintf("failed to read script %q: %v", opt.script, err)
			report.Summary.Failed = len(opt.machines)
			for i, m := range opt.machines {
				_, p := resolveHostPort(m, opt.port)
				report.Results[i] = HostResult{
					Host:          m,
					Port:          p,
					OK:            false,
					ExitCode:      -1,
					Error:         report.Error,
					ErrorCategory: ErrorValidation,
				}
			}
			return report
		}
		scriptContent = string(data)
	}

	if opt.readOnly {
		if err := ValidateReadOnly(opt.cmd); err != nil {
			report.OK = false
			report.Error = err.Error()
			report.Summary.Failed = len(opt.machines)
			for i, m := range opt.machines {
				_, p := resolveHostPort(m, opt.port)
				report.Results[i] = HostResult{
					Host:          m,
					Port:          p,
					OK:            false,
					ExitCode:      -1,
					Error:         err.Error(),
					ErrorCategory: ErrorPolicyBlocked,
				}
			}
			return report
		}
		if scriptContent != "" {
			if err := ValidateReadOnly(scriptContent); err != nil {
				report.OK = false
				report.Error = err.Error()
				report.Summary.Failed = len(opt.machines)
				for i, m := range opt.machines {
					_, p := resolveHostPort(m, opt.port)
					report.Results[i] = HostResult{
						Host:          m,
						Port:          p,
						OK:            false,
						ExitCode:      -1,
						Error:         err.Error(),
						ErrorCategory: ErrorPolicyBlocked,
					}
				}
				return report
			}
		}
	}

	if len(opt.machines) == 0 {
		report.Summary.DurationMs = time.Since(start).Milliseconds()
		return report
	}

	config := &ssh.ClientConfig{
		User: opt.user,
		Auth: []ssh.AuthMethod{
			makeKeyring(
				opt.key,
				opt.agentSocket,
				opt.useAgent),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         opt.timeout,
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

				hr := executeHost(ctx, opt, opt.machines[i], config, scriptContent)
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
// Kept compatible with existing callers while supporting all new agentic options.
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
