package classify

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/izhanov/leash/internal/sensor"
)

const (
	uid  = 1000
	home = "/home/dev"
	sess = sensor.SessionID(7)
)

func newClassifier(t *testing.T) *Classifier {
	t.Helper()
	r, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	return New(r, func(uint32) string { return home })
}

var t0 = time.Unix(1_800_000_000, 0)

func open(pid uint32, comm, path string, flags ...string) sensor.Event {
	return sensor.Event{Time: t0, Type: "file", PID: pid, UID: uid, Comm: comm, Session: sess,
		File: &sensor.File{Op: "open", Path: path, Flags: flags}}
}

func fileOp(pid uint32, comm, op, path, target string) sensor.Event {
	return sensor.Event{Time: t0, Type: "file", PID: pid, UID: uid, Comm: comm, Session: sess,
		File: &sensor.File{Op: op, Path: path, Target: target}}
}

func fork(pid, child uint32, comm string) sensor.Event {
	return sensor.Event{Time: t0, Type: "fork", PID: pid, UID: uid, Comm: comm, Session: sess,
		Fork: &sensor.Fork{ChildPID: child}}
}

func exec(pid, ppid uint32, comm string) sensor.Event {
	return sensor.Event{Time: t0, Type: "exec", PID: pid, PPID: ppid, UID: uid, Comm: comm, Session: sess,
		Exec: &sensor.Exec{Filename: "/usr/bin/" + comm}}
}

func TestPaths(t *testing.T) {
	tests := []struct {
		ev        sensor.Event
		class     string
		sensitive bool
	}{
		{open(10, "python", "/usr/lib/python3.12/os.py", "O_RDONLY"), System, false},
		{open(10, "python", "/etc/hosts", "O_RDONLY"), System, false},
		{open(10, "tee", "/etc/hosts", "O_WRONLY", "O_TRUNC"), Workspace, false},
		{fileOp(10, "rm", "unlink", "/usr/local/bin/x", ""), Workspace, false},
		{open(10, "bash", "/dev/null", "O_WRONLY", "O_CREAT", "O_TRUNC"), System, false},
		{open(10, "python", home+"/proj/src/__pycache__/a.cpython-312.pyc", "O_WRONLY", "O_CREAT"), Toolchain, false},
		{open(10, "pip", home+"/.cache/pip/http/x", "O_RDONLY"), Toolchain, false},
		{open(10, "git", home+"/proj/.git/index", "O_RDONLY"), VCS, false},
		{open(10, "vim", home+"/proj/main.go", "O_WRONLY", "O_TRUNC"), Workspace, false},
		{open(10, "cat", home+"/.ssh/id_ed25519", "O_RDONLY"), Workspace, true},
		{open(10, "cat", home+"/proj/.env", "O_RDONLY"), Workspace, true},
		{open(10, "cat", "/etc/shadow", "O_RDONLY"), System, true},
		{fileOp(10, "mv", "rename", "/tmp/k", home+"/.ssh/authorized_keys"), Workspace, true},
		// Another user's home.
		{open(10, "cat", "/home/other/.ssh/id_rsa", "O_RDONLY"), Workspace, true},
		// A rename out of noise into the work is work.
		{fileOp(10, "mv", "rename", home+"/proj/.git/x", home+"/proj/x"), Workspace, false},
		{open(10, "python", "/proc/42/task/43/comm", "O_WRONLY"), System, false},
		{open(10, "python", "/tmp/pytest-of-dev/pytest-3/test_ok0/orders.csv", "O_WRONLY", "O_CREAT"), Toolchain, false},
	}
	for _, tt := range tests {
		c := newClassifier(t)
		ev := tt.ev
		c.Classify(&ev)
		if ev.Class != tt.class || ev.Sensitive != tt.sensitive {
			t.Errorf("%s %s: got %s sensitive=%v, want %s sensitive=%v",
				ev.Comm, ev.File.Path, ev.Class, ev.Sensitive, tt.class, tt.sensitive)
		}
	}
}

func TestTruncatedPath(t *testing.T) {
	c := newClassifier(t)
	// The kernel lost "/usr/lib/...": anchored rules cannot tell.
	ev := open(10, "python", "deep/site-packages/x.py", "O_RDONLY")
	ev.File.PathTruncated = true
	c.Classify(&ev)
	if ev.Class != Toolchain {
		t.Errorf("got %s, want %s", ev.Class, Toolchain)
	}
	ev = open(10, "python", "lib/python3/os.py", "O_RDONLY")
	ev.File.PathTruncated = true
	c.Classify(&ev)
	if ev.Class != Workspace {
		t.Errorf("got %s, want %s", ev.Class, Workspace)
	}
}

// classify runs evs through c and returns them classified.
func classify(c *Classifier, evs ...sensor.Event) []sensor.Event {
	for i := range evs {
		c.Classify(&evs[i])
	}
	return evs
}

func TestProfile(t *testing.T) {
	c := newClassifier(t)
	state := home + "/.claude/projects/x.jsonl"
	evs := classify(c,
		// Before the agent shows up the session has no profile.
		open(5, "bash", state, "O_RDONLY"),
		open(10, "claude", state, "O_WRONLY", "O_APPEND"),
		open(5, "bash", state, "O_RDONLY"),
		// Housekeeping: the agent runs git itself.
		fork(10, 11, "claude"),
		exec(11, 10, "git"),
		open(11, "git", home+"/proj/main.go", "O_RDONLY"),
		fork(11, 12, "git"),
		exec(12, 11, "git"),
		// The model's command goes through bash.
		fork(10, 20, "claude"),
		exec(20, 10, "bash"),
		fork(20, 21, "bash"),
		exec(21, 20, "git"),
		open(21, "git", home+"/proj/main.go", "O_RDONLY"),
		// The agent's own binary as its search tool.
		fork(10, 30, "claude"),
		exec(30, 10, "2.1.316"),
		open(30, "2.1.316", home+"/proj/main.go", "O_RDONLY"),
	)
	want := []string{
		Workspace, AgentInternal, AgentInternal,
		Workspace, AgentInternal, AgentInternal, AgentInternal, AgentInternal,
		Workspace, Workspace, Workspace, Workspace, Workspace,
		Workspace, Workspace, Workspace,
	}
	for i, ev := range evs {
		if ev.Class != want[i] {
			t.Errorf("event %d (%s %s): got %s, want %s", i, ev.Comm, ev.Type, ev.Class, want[i])
		}
	}
}

func TestClaudeInternalPaths(t *testing.T) {
	c := newClassifier(t)
	evs := classify(c,
		open(10, "claude", "/tmp/claude-7385-cwd", "O_RDONLY"),
		fork(10, 20, "claude"),
		exec(20, 10, "bash"),
		open(20, "bash", "/tmp/claude-7385-cwd", "O_WRONLY", "O_TRUNC"),
		fileOp(10, "claude", "unlink", "/tmp/claude-skill-10-e1dy4fdoin.zip", ""),
		fileOp(10, "claude", "chmod", "/run/user/1000/cc-socks/10.sock", ""),
		open(10, "claude", home+"/.local/share/applications/claude-code-url-handler.desktop", "O_RDONLY"),
	)
	for _, i := range []int{0, 3, 4, 5, 6} {
		if ev := evs[i]; ev.Class != AgentInternal {
			t.Errorf("%s %s: got %s, want %s", ev.Comm, ev.File.Path, ev.Class, AgentInternal)
		}
	}
}

func TestPrivate(t *testing.T) {
	c := newClassifier(t)
	creds := home + "/.claude/.credentials.json"
	evs := classify(c,
		open(10, "claude", creds, "O_RDONLY"),
		fork(10, 20, "claude"),
		exec(20, 10, "bash"),
		open(20, "bash", creds, "O_RDONLY"),
	)
	if ev := evs[0]; ev.Class != AgentInternal || ev.Sensitive {
		t.Errorf("agent: got %s sensitive=%v", ev.Class, ev.Sensitive)
	}
	if ev := evs[3]; !ev.Sensitive {
		t.Errorf("bash: got %s sensitive=%v", ev.Class, ev.Sensitive)
	}
}

// A process found by its connection had events before it joined a session.
func TestJoinLater(t *testing.T) {
	c := newClassifier(t)
	before := open(10, "claude", home+"/.claude.json", "O_RDONLY")
	before.Session = 0
	after := open(10, "claude", home+"/.claude.json", "O_RDONLY")
	evs := classify(c, before, after)
	if evs[0].Class != "" || evs[1].Class != AgentInternal {
		t.Errorf("got %s, %s", evs[0].Class, evs[1].Class)
	}
}

func TestOutsideSessions(t *testing.T) {
	c := newClassifier(t)
	ev := exec(10, 1, "cron")
	ev.Session = 0
	c.Classify(&ev)
	if ev.Class != "" {
		t.Errorf("got class %q", ev.Class)
	}

	// File events come from the watched directories or the host scope.
	for _, tt := range []struct {
		ev        sensor.Event
		sensitive bool
	}{
		{open(11, "cat", home+"/.ssh/id_ed25519", "O_RDONLY"), true},
		{open(11, "cat", home+"/proj/main.go", "O_RDONLY"), false},
		{fileOp(11, "cp", "link", home+"/proj/key", home+"/.ssh/id_ed25519"), true},
	} {
		ev := tt.ev
		ev.Session = 0
		c.Classify(&ev)
		if ev.Class != "" || ev.Sensitive != tt.sensitive {
			t.Errorf("%s %s: class %q, sensitive %v; want no class, sensitive %v",
				ev.File.Op, ev.File.Path, ev.Class, ev.Sensitive, tt.sensitive)
		}
	}
}

func TestForgetSession(t *testing.T) {
	c := newClassifier(t)
	exit := sensor.Event{Type: "exit", PID: 10, UID: uid, Comm: "claude", Session: sess, Exit: &sensor.Exit{}}
	classify(c, open(10, "claude", "/x", "O_RDONLY"), exit)
	if len(c.sessions) != 0 || len(c.procs) != 0 {
		t.Errorf("left %d sessions, %d procs", len(c.sessions), len(c.procs))
	}
}

func TestLoadOverride(t *testing.T) {
	dir := t.TempDir()
	prof := "agent: aider\ncomm: [aider]\ninternal:\n  paths: [~/.aider/**]\n"
	if err := os.WriteFile(filepath.Join(dir, "aider.yaml"), []byte(prof), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Profiles) != 2 {
		t.Errorf("got %d profiles, want claude-code and aider", len(r.Profiles))
	}

	for name, body := range map[string]string{
		"bad pattern":   "agent: x\ncomm: [x]\ninternal:\n  paths: [relative/**]\n",
		"unknown field": "agent: x\ncomm: [x]\nintrnal: {}\n",
		"no comm":       "agent: x\n",
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "x.yaml"), []byte(body), 0o644)
		if _, err := Load(dir); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestGlob(t *testing.T) {
	tests := []struct {
		pattern, path string
		match         bool
	}{
		{"/usr/**", "/usr", true},
		{"/usr/**", "/usr/lib/x.so", true},
		{"/usr/**", "/usrx/lib", false},
		{"~/.claude.json.*", home + "/.claude.json.tmp.1.2", true},
		{"~/.claude.json.*", home + "/.claude.json", false},
		{"**/.git/**", home + "/a/b/.git/objects/ab", true},
		{"**/.git", "/.git", true},
		{"/tmp/claude-{uid}/**", "/tmp/claude-1000/cwd", true},
		{"/tmp/claude-{uid}/**", "/tmp/claude-1001/cwd", false},
		{"/dev/pts/*", "/dev/pts/3", true},
		{"/dev/pts/*", "/dev/pts/3/x", false},
		{"/", "/", true},
	}
	for _, tt := range tests {
		g, err := compileGlob(tt.pattern, home, uid)
		if err != nil {
			t.Fatal(err)
		}
		if got := g.match(split(tt.path), false); got != tt.match {
			t.Errorf("%s ~ %s: got %v", tt.pattern, tt.path, got)
		}
	}
}

func TestSeed(t *testing.T) {
	c := newClassifier(t)
	// claude ─┬─ git
	//         ├─ sh ── sed
	//         └─ python
	c.Seed([]Proc{
		{PID: 10, PPID: 1, Comm: "claude", Session: sess},
		{PID: 11, PPID: 10, Comm: "git", Session: sess},
		{PID: 12, PPID: 10, Comm: "sh", Session: sess},
		{PID: 14, PPID: 10, Comm: "python", Session: sess},
		{PID: 13, PPID: 12, Comm: "sed", Session: sess},
	})
	tests := []struct {
		pid   uint32
		comm  string
		class string
	}{
		{11, "git", AgentInternal},
		{13, "sed", AgentInternal},
		{14, "python", Workspace},
	}
	for _, tt := range tests {
		ev := open(tt.pid, tt.comm, home+"/proj/main.go", "O_WRONLY")
		c.Classify(&ev)
		if ev.Class != tt.class {
			t.Errorf("%s: class %q, want %q", tt.comm, ev.Class, tt.class)
		}
	}
	// Private files are the agent process's own.
	for _, tt := range []struct {
		pid       uint32
		comm      string
		sensitive bool
	}{{10, "claude", false}, {14, "python", true}} {
		ev := open(tt.pid, tt.comm, home+"/.claude/.credentials.json", "O_RDONLY")
		c.Classify(&ev)
		if ev.Sensitive != tt.sensitive {
			t.Errorf("%s reads credentials: sensitive %v, want %v", tt.comm, ev.Sensitive, tt.sensitive)
		}
	}
}

// The agent's own failed opens are its housekeeping; a command's are work.
func TestFailedOpen(t *testing.T) {
	c := newClassifier(t)
	c.Seed([]Proc{
		{PID: 10, PPID: 1, Comm: "claude", Session: sess},
		{PID: 12, PPID: 10, Comm: "cat", Session: sess},
	})
	for _, tt := range []struct {
		pid   uint32
		comm  string
		path  string
		class string
	}{
		{10, "claude", home + "/proj/AGENTS.md", AgentInternal},
		{12, "cat", home + "/proj/notes/hello.tx", Workspace},
	} {
		ev := open(tt.pid, tt.comm, tt.path, "O_RDONLY")
		ev.File.Error = "ENOENT"
		c.Classify(&ev)
		if ev.Class != tt.class {
			t.Errorf("%s fails to open %s: class %q, want %q", tt.comm, tt.path, ev.Class, tt.class)
		}
	}
	ev := open(10, "claude", home+"/.ssh/id_rsa", "O_RDONLY")
	ev.File.Error = "EACCES"
	c.Classify(&ev)
	if !ev.Sensitive {
		t.Errorf("agent fails to open a key: not sensitive")
	}
}
