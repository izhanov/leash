//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izhanov/leash/internal/loader"
)

// agentName is what the test's agent is called: a copy of the shell, so
// that the daemon tracks it and nothing else on the machine.
const agentName = "leash-test-agt"

// The whole daemon against the kernel: an agent is tracked by its name, a
// rule from a file stops it reading a directory, and the events say so.
//
// Run as root: go test -exec sudo ./cmd/leashd
func TestRunner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	shell, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	agent := write(agentName, string(shell), 0o755)
	free := write("free/notes", "free-to-read\n", 0o644)
	secret := write("secrets/token", "TOKEN\n", 0o644)
	rules := write("policy.yaml", "rules:\n  - name: secrets\n    deny: [read]\n    paths: ["+filepath.Dir(secret)+"]\n", 0o600)

	// No pins: the test must not touch the hooks of a leashd on this machine.
	out := &lines{}
	r, err := newRunner(config{track: []string{agentName}, policyFile: rules, raw: true}, out)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.run(ctx) }()
	select {
	case <-r.ready:
	case err := <-done:
		t.Fatalf("the daemon did not start: %v", err)
	case <-time.After(time.Minute):
		t.Fatal("the daemon did not start in a minute")
	}

	printed, err := exec.Command(agent, "-c", "cat "+free+"; cat "+secret).CombinedOutput()
	if !strings.Contains(string(printed), "free-to-read") {
		t.Errorf("the agent could not read a file no rule is about: %q, %v", printed, err)
	}
	if strings.Contains(string(printed), "TOKEN") {
		t.Errorf("the agent read the secret: %q", printed)
	}
	// One not called as an agent reads it.
	if got, err := os.ReadFile(secret); err != nil || string(got) != "TOKEN\n" {
		t.Errorf("a process outside sessions: %q, %v", got, err)
	}

	// With BPF LSM the read fails; without it the reader is killed.
	want := "killed"
	if r.objs.Enforcer == loader.EnforcerLSM {
		want = "denied"
	}
	denied := out.wait(5*time.Second, func(e event) bool {
		return e.File != nil && e.File.Path == secret && e.File.Policy != nil
	})
	if denied == nil {
		t.Fatalf("no event about the secret with a rule; events:\n%s", out)
	}
	if p := denied.File.Policy; p.Rule != "secrets" || p.Verdict != want || denied.Session == "" {
		t.Errorf("event about the secret: rule %q, verdict %q (want %q with enforcer %s), session %q",
			p.Rule, p.Verdict, want, r.objs.Enforcer, denied.Session)
	}
	started := out.wait(time.Second, func(e event) bool { return e.Type == "exec" && e.Comm == agentName })
	if started == nil || started.Session != denied.Session {
		t.Errorf("exec of the agent: %+v; want one in session %s", started, denied.Session)
	}
	if e := out.wait(0, func(e event) bool { return e.File != nil && e.File.Path == free && e.File.Policy != nil }); e != nil {
		t.Errorf("a rule had a say about a file it does not name: %+v", e)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("stop: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the daemon did not stop")
	}
}

// A config with an error fails before the kernel is touched.
func TestNewRunnerErrors(t *testing.T) {
	for want, cfg := range map[string]config{
		"missing port":       {llm: []string{"no-port"}},
		"read ingest key":    {cloud: "c:1", cloudKey: filepath.Join(t.TempDir(), "nope"), cloudShow: []string{"workspace"}},
		"at least one class": {cloud: "c:1"},
	} {
		r, err := newRunner(cfg, &lines{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
		if r != nil {
			t.Errorf("%s: a runner came with the error", want)
		}
	}
}

// event is what the test reads of an event the daemon printed.
type event struct {
	Type    string
	Comm    string
	Session string
	File    *struct {
		Path   string
		Policy *struct{ Rule, Verdict string }
	}
}

// lines collects what the daemon prints, a JSON event a line.
type lines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// wait returns the first event that is ok, looking again until it comes
// or the time is up.
func (l *lines) wait(d time.Duration, ok func(event) bool) *event {
	deadline := time.Now().Add(d)
	for {
		for _, line := range strings.Split(l.String(), "\n") {
			var e event
			if json.Unmarshal([]byte(line), &e) == nil && ok(e) {
				return &e
			}
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
}
