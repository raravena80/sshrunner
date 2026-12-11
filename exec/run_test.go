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
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	glssh "github.com/gliderlabs/ssh"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/testdata"
)

type mockSSHKey struct {
	keyname string
	content []byte
	privkey agent.AddedKey
	pubkey  ssh.PublicKey
}

var (
	testPrivateKeys map[string]interface{}
	testSigners     map[string]ssh.Signer
	testPublicKeys  map[string]ssh.PublicKey
	sshAgentSocket  string
	testServerPort  int
)

func init() {
	var err error

	n := len(testdata.PEMBytes)
	testSigners = make(map[string]ssh.Signer, n)
	testPrivateKeys = make(map[string]interface{}, n)
	testPublicKeys = make(map[string]ssh.PublicKey, n)

	for t, k := range testdata.PEMBytes {
		if len(k) == 0 {
			continue
		}
		testPrivateKeys[t], err = ssh.ParseRawPrivateKey(k)
		if err != nil {
			continue
		}
		testSigners[t], err = ssh.NewSignerFromKey(testPrivateKeys[t])
		if err != nil {
			continue
		}
		testPublicKeys[t] = testSigners[t].PublicKey()
	}

	socketFile := filepath.Join(os.TempDir(), fmt.Sprintf("gosocket_%d.sock", os.Getpid()))
	_ = os.Remove(socketFile)
	setupSSHAgent(socketFile)
	testServerPort = startSSHServer()
}

func setupSSHAgent(socketFile string) {
	done := make(chan string, 1)
	a := agent.NewKeyring()
	go func(done chan<- string) {
		ln, err := net.Listen("unix", socketFile)
		if err != nil {
			panic(fmt.Sprintf("Couldn't create socket for tests %v", err))
		}
		defer func() { _ = ln.Close() }()
		done <- socketFile
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c io.ReadWriteCloser) {
				defer func() { _ = c.Close() }()
				_ = agent.ServeAgent(a, c)
			}(c)
		}
	}(done)
	sshAgentSocket = <-done
}

func addKeytoSSHAgent(key agent.AddedKey) {
	aConn, err := net.Dial("unix", sshAgentSocket)
	if err != nil {
		return
	}
	defer func() { _ = aConn.Close() }()
	sshAgent := agent.NewClient(aConn)
	_ = sshAgent.Add(key)
}

func removeKeyfromSSHAgent(key ssh.PublicKey) {
	aConn, err := net.Dial("unix", sshAgentSocket)
	if err != nil {
		return
	}
	defer func() { _ = aConn.Close() }()
	sshAgent := agent.NewClient(aConn)
	_ = sshAgent.Remove(key)
}

func startSSHServer() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(fmt.Sprintf("failed to listen on ephemeral port: %v", err))
	}
	port := ln.Addr().(*net.TCPAddr).Port

	srv := &glssh.Server{
		Handler: func(s glssh.Session) {
			rawCmd := s.RawCommand()
			switch {
			case rawCmd == "failcmd":
				_, _ = io.WriteString(s.Stderr(), "simulated error on stderr\n")
				_ = s.Exit(42)
				return
			case rawCmd == "slowcmd":
				time.Sleep(2 * time.Second)
				_, _ = io.WriteString(s, "finished slow\n")
				_ = s.Exit(0)
				return
			case rawCmd == "bigoutput":
				_, _ = io.WriteString(s, strings.Repeat("A", 1024))
				_ = s.Exit(0)
				return
			case rawCmd == "sh -s" || strings.HasPrefix(rawCmd, "cat"):
				inBytes, _ := io.ReadAll(s)
				_, _ = io.WriteString(s, "STDIN:"+string(inBytes))
				_ = s.Exit(0)
				return
			default:
				authorizedKey := ssh.MarshalAuthorizedKey(s.PublicKey())
				_, _ = io.WriteString(s, fmt.Sprintf("public key used by %s:\n", s.User()))
				_, _ = s.Write(authorizedKey)
				_ = s.Exit(0)
			}
		},
	}
	_ = srv.SetOption(glssh.PublicKeyAuth(func(ctx glssh.Context, key glssh.PublicKey) bool {
		for _, pubk := range testPublicKeys {
			if glssh.KeysEqual(key, pubk) {
				return true
			}
		}
		return false
	}))

	go func() {
		_ = srv.Serve(ln)
	}()
	return port
}

func TestMakeSigner(t *testing.T) {
	tmpDir := t.TempDir()
	tests := []struct {
		name     string
		keyType  string
		content  []byte
		expected ssh.Signer
	}{
		{name: "Basic key signer with valid rsa key", keyType: "rsa", content: testdata.PEMBytes["rsa"], expected: testSigners["rsa"]},
		{name: "Basic key signer with valid ed25519 key", keyType: "ed25519", content: testdata.PEMBytes["ed25519"], expected: testSigners["ed25519"]},
		{name: "Basic key signer with valid ecdsa key", keyType: "ecdsa", content: testdata.PEMBytes["ecdsa"], expected: testSigners["ecdsa"]},
		{name: "Basic key signer with valid user key", keyType: "user", content: testdata.PEMBytes["user"], expected: testSigners["user"]},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyFile := filepath.Join(tmpDir, "mockkey_"+tt.keyType)
			if err := os.WriteFile(keyFile, tt.content, 0600); err != nil {
				t.Fatalf("failed to write key file: %v", err)
			}
			returned, err := makeSigner(keyFile)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(returned, tt.expected) {
				t.Errorf("Value received: %v expected %v", returned, tt.expected)
			}
		})
	}
}

func TestMakeKeyring(t *testing.T) {
	tmpDir := t.TempDir()
	tests := []struct {
		name     string
		useagent bool
		key      mockSSHKey
		expected ssh.AuthMethod
	}{
		{
			name:     "Basic key ring with valid rsa key",
			useagent: false,
			key:      mockSSHKey{keyname: filepath.Join(tmpDir, "rsa"), content: testdata.PEMBytes["rsa"]},
			expected: ssh.PublicKeys(testSigners["rsa"]),
		},
		{
			name:     "Basic key ring with valid ecdsa key",
			useagent: false,
			key:      mockSSHKey{keyname: filepath.Join(tmpDir, "ecdsa"), content: testdata.PEMBytes["ecdsa"]},
			expected: ssh.PublicKeys(testSigners["ecdsa"]),
		},
		{
			name:     "Basic key ring agent with valid rsa key",
			useagent: true,
			key: mockSSHKey{
				content: testdata.PEMBytes["rsa"],
				privkey: agent.AddedKey{PrivateKey: testPrivateKeys["rsa"]},
				pubkey:  testPublicKeys["rsa"],
			},
			expected: ssh.PublicKeys(testSigners["rsa"]),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.useagent {
				addKeytoSSHAgent(tt.key.privkey)
				defer removeKeyfromSSHAgent(tt.key.pubkey)
			}
			if tt.key.keyname != "" {
				_ = os.WriteFile(tt.key.keyname, tt.key.content, 0600)
			}
			returned := makeKeyring(tt.key.keyname, sshAgentSocket, tt.useagent)
			check1 := reflect.ValueOf(returned).String()
			check2 := reflect.ValueOf(tt.expected).String()
			if !reflect.DeepEqual(check1, check2) {
				t.Errorf("Value received: %v expected %v", returned, tt.expected)
			}
		})
	}
}

func TestRun(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "id_rsa")
	if err := os.WriteFile(keyPath, testdata.PEMBytes["rsa"], 0600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		machines []string
		port     int
		cmd      string
		expected bool
	}{
		{
			name:     "Valid connection and command",
			machines: []string{"127.0.0.1"},
			port:     testServerPort,
			cmd:      "ls",
			expected: true,
		},
		{
			name:     "Wrong port returns false",
			machines: []string{"127.0.0.1"},
			port:     1,
			cmd:      "ls",
			expected: false,
		},
		{
			name:     "Non-zero remote exit code returns false",
			machines: []string{"127.0.0.1"},
			port:     testServerPort,
			cmd:      "failcmd",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			returned := Run(
				Machines(tt.machines),
				User("testuser"),
				Port(tt.port),
				Cmd(tt.cmd),
				Key(keyPath),
				UseAgent(false),
				AgentSocket(sshAgentSocket),
				Timeout(2*time.Second),
				StdoutWriter(&out),
			)
			if returned != tt.expected {
				t.Errorf("Value received: %v expected %v (out=%s)", returned, tt.expected, out.String())
			}
		})
	}
}

func TestExecuteStructuredAndGuardrails(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "id_rsa")
	_ = os.WriteFile(keyPath, testdata.PEMBytes["rsa"], 0600)

	t.Run("ReadOnly blocks destructive commands", func(t *testing.T) {
		destructiveCmds := []string{
			"sudo rm -rf /var/log/*",
			"mkfs.ext4 /dev/sdb1",
			"sudo reboot",
			"systemctl stop nginx",
			"kill -9 1234",
			"iptables -F",
			"chmod -R 777 /etc",
			"apt-get purge openssh-server",
		}
		for _, c := range destructiveCmds {
			if err := ValidateReadOnly(c); err == nil {
				t.Fatalf("expected ValidateReadOnly to block %q", c)
			}
		}

		rep := Execute(context.Background(),
			Machines([]string{"127.0.0.1"}),
			Port(testServerPort),
			User("testuser"),
			Key(keyPath),
			Cmd("sudo rm -rf /var/log/*"),
			ReadOnly(true),
		)
		if rep.OK {
			t.Fatal("expected read-only guardrail to block rm -rf")
		}
		if len(rep.Results) != 1 || rep.Results[0].ErrorCategory != ErrorPolicyBlocked {
			t.Fatalf("expected policy_blocked category, got %+v", rep.Results)
		}
	})

	t.Run("ReadOnly allows safe diagnostic commands", func(t *testing.T) {
		rep := Execute(context.Background(),
			Machines([]string{"127.0.0.1"}),
			Port(testServerPort),
			User("testuser"),
			Key(keyPath),
			Cmd("uptime && df -h"),
			ReadOnly(true),
		)
		if !rep.OK {
			t.Fatalf("expected safe command to succeed, got error: %v", rep.Error)
		}
	})

	t.Run("DryRun validates without connecting", func(t *testing.T) {
		rep := Execute(context.Background(),
			Machines([]string{"192.0.2.99:2222"}),
			User("ubuntu"),
			Cmd("uname -a"),
			DryRun(true),
		)
		if !rep.OK || !rep.Summary.DryRun || len(rep.Results) != 1 || !rep.Results[0].DryRun {
			t.Fatalf("unexpected dry-run report: %+v", rep)
		}
	})

	t.Run("Canary aborts remaining hosts when canary fails", func(t *testing.T) {
		hostOK := fmt.Sprintf("127.0.0.1:%d", testServerPort)
		hostBad := "127.0.0.1:1"
		rep := Execute(context.Background(),
			Machines([]string{hostBad, hostOK, hostOK}),
			User("testuser"),
			Key(keyPath),
			Cmd("ls"),
			Canary(1),
			Timeout(2*time.Second),
		)
		if rep.OK {
			t.Fatal("expected report.OK to be false when canary fails")
		}
		if rep.Summary.Failed != 1 || rep.Summary.Skipped != 2 {
			t.Fatalf("expected 1 failed and 2 skipped, got summary: %+v", rep.Summary)
		}
		if rep.Results[1].ErrorCategory != ErrorSkippedCanary || !rep.Results[1].Skipped {
			t.Fatalf("expected second host to be skipped due to canary, got %+v", rep.Results[1])
		}
	})

	t.Run("Script execution pipes local script to remote", func(t *testing.T) {
		scriptFile := filepath.Join(tmpDir, "check.sh")
		_ = os.WriteFile(scriptFile, []byte("echo hello from script"), 0600)

		rep := Execute(context.Background(),
			Machines([]string{"127.0.0.1"}),
			Port(testServerPort),
			User("testuser"),
			Key(keyPath),
			Script(scriptFile),
		)
		if !rep.OK || !strings.Contains(rep.Results[0].Stdout, "STDIN:echo hello from script") {
			t.Fatalf("expected script content on remote stdin, got: %+v", rep.Results[0])
		}
	})

	t.Run("Output truncation sets Truncated flag", func(t *testing.T) {
		rep := Execute(context.Background(),
			Machines([]string{"127.0.0.1"}),
			Port(testServerPort),
			User("testuser"),
			Key(keyPath),
			Cmd("bigoutput"),
			MaxOutputBytes(100),
		)
		if !rep.OK {
			t.Fatalf("expected OK, got %+v", rep)
		}
		if !rep.Results[0].Truncated || len(rep.Results[0].Stdout) != 100 {
			t.Fatalf("expected truncated stdout of len 100, got len=%d truncated=%v", len(rep.Results[0].Stdout), rep.Results[0].Truncated)
		}
	})

	t.Run("Timeout terminates slow command", func(t *testing.T) {
		rep := Execute(context.Background(),
			Machines([]string{"127.0.0.1"}),
			Port(testServerPort),
			User("testuser"),
			Key(keyPath),
			Cmd("slowcmd"),
			Timeout(200*time.Millisecond),
		)
		if rep.OK || rep.Results[0].ErrorCategory != ErrorTimeout {
			t.Fatalf("expected timeout error category, got %+v", rep.Results[0])
		}
	})

	t.Run("JSON and JSONL formatting", func(t *testing.T) {
		rep := Execute(context.Background(),
			Machines([]string{"127.0.0.1"}),
			Port(testServerPort),
			User("testuser"),
			Key(keyPath),
			Cmd("ls"),
		)
		var jsonBuf bytes.Buffer
		if err := FormatReport(&jsonBuf, rep, "json"); err != nil {
			t.Fatal(err)
		}
		var parsed RunReport
		if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
			t.Fatalf("invalid JSON output: %v", err)
		}
		if !parsed.OK || parsed.Summary.Succeeded != 1 {
			t.Fatalf("unexpected parsed report: %+v", parsed)
		}

		var jsonlBuf bytes.Buffer
		if err := FormatReport(&jsonlBuf, rep, "jsonl"); err != nil {
			t.Fatal(err)
		}
		var hostLine HostResult
		if err := json.Unmarshal(jsonlBuf.Bytes(), &hostLine); err != nil {
			t.Fatalf("invalid JSONL output: %v", err)
		}
		if !hostLine.OK {
			t.Fatalf("expected hostLine.OK true, got %+v", hostLine)
		}
	})

	t.Run("SSH config alias resolution", func(t *testing.T) {
		sshCfgFile := filepath.Join(tmpDir, "ssh_config")
		cfgContent := fmt.Sprintf(`
# Sample ssh_config
Host my-prod-alias prod-*
    HostName 127.0.0.1
    User aliasuser
    Port %d
    IdentityFile %s
`, testServerPort, keyPath)
		if err := os.WriteFile(sshCfgFile, []byte(cfgContent), 0600); err != nil {
			t.Fatal(err)
		}

		rep := Execute(context.Background(),
			Machines([]string{"my-prod-alias"}),
			SSHConfigFile(sshCfgFile),
			Cmd("ls"),
		)
		if !rep.OK {
			t.Fatalf("expected ssh_config alias execution to succeed, got %+v", rep)
		}
		if rep.Results[0].ResolvedHost != "127.0.0.1" || rep.Results[0].Port != testServerPort {
			t.Fatalf("unexpected resolved host/port: %+v", rep.Results[0])
		}
		if !strings.Contains(rep.Results[0].Stdout, "public key used by aliasuser") {
			t.Fatalf("expected user from ssh_config (aliasuser), got stdout: %s", rep.Results[0].Stdout)
		}
	})

	t.Run("KnownHosts verification blocks unknown host key", func(t *testing.T) {
		khFile := filepath.Join(tmpDir, "known_hosts")
		// Write a valid known_hosts entry for a different IP (192.0.2.1) so 127.0.0.1 is unknown
		pubLine := fmt.Sprintf("192.0.2.1 %s", string(ssh.MarshalAuthorizedKey(testPublicKeys["rsa"])))
		if err := os.WriteFile(khFile, []byte(pubLine), 0600); err != nil {
			t.Fatal(err)
		}

		rep := Execute(context.Background(),
			Machines([]string{"127.0.0.1"}),
			Port(testServerPort),
			User("testuser"),
			Key(keyPath),
			KnownHostsFile(khFile),
			StrictHostKey(true),
			Cmd("ls"),
		)
		if rep.OK || rep.Results[0].ErrorCategory != ErrorHostKeyMismatch {
			t.Fatalf("expected host_key_mismatch error category, got %+v", rep.Results[0])
		}
	})

	t.Run("Output deduplication groups identical outputs", func(t *testing.T) {
		hostOK := fmt.Sprintf("127.0.0.1:%d", testServerPort)
		rep := Execute(context.Background(),
			Machines([]string{hostOK, "localhost:" + fmt.Sprint(testServerPort)}),
			User("testuser"),
			Key(keyPath),
			Cmd("ls"),
			Dedupe(true),
		)
		if !rep.OK {
			t.Fatalf("expected OK, got %+v", rep)
		}
		if rep.Summary.UniqueOutputCount != 1 || len(rep.UniqueOutputs) != 1 || rep.UniqueOutputs[0].Count != 2 {
			t.Fatalf("expected 1 unique output group with count 2, got summary=%+v groups=%+v", rep.Summary, rep.UniqueOutputs)
		}
		var textBuf bytes.Buffer
		if err := FormatReport(&textBuf, rep, "text"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(textBuf.String(), "=== [2 hosts:") {
			t.Fatalf("expected deduplicated text header, got: %s", textBuf.String())
		}
	})

	t.Run("Upload local file to remote host and block in read-only mode", func(t *testing.T) {
		srcFile := filepath.Join(tmpDir, "upload_src.txt")
		dstFile := filepath.Join(tmpDir, "upload_dst.txt")
		if err := os.WriteFile(srcFile, []byte("uploaded payload"), 0640); err != nil {
			t.Fatal(err)
		}

		// Read-only should block upload
		roRep := Execute(context.Background(),
			Machines([]string{"127.0.0.1"}),
			Port(testServerPort),
			User("testuser"),
			Key(keyPath),
			Upload(srcFile+":"+dstFile),
			ReadOnly(true),
		)
		if roRep.OK || roRep.Results[0].ErrorCategory != ErrorPolicyBlocked {
			t.Fatalf("expected upload to be blocked in read-only mode, got %+v", roRep)
		}

		// Normal upload succeeds
		upRep := Execute(context.Background(),
			Machines([]string{"127.0.0.1"}),
			Port(testServerPort),
			User("testuser"),
			Key(keyPath),
			Upload(srcFile+":"+dstFile),
		)
		if !upRep.OK || !strings.Contains(upRep.Results[0].Stdout, "uploaded 16 bytes") {
			t.Fatalf("expected upload to succeed, got %+v", upRep.Results[0])
		}
	})

	t.Run("Retries record attempts on transient failure", func(t *testing.T) {
		rep := Execute(context.Background(),
			Machines([]string{"127.0.0.1:1"}),
			User("testuser"),
			Key(keyPath),
			Cmd("ls"),
			Retries(2),
			RetryDelay(10*time.Millisecond),
			Timeout(200*time.Millisecond),
		)
		if rep.OK || rep.Results[0].Attempts != 3 {
			t.Fatalf("expected 3 total attempts (1 + 2 retries), got %+v", rep.Results[0])
		}
	})
}
