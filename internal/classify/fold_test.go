package classify

import (
	"slices"
	"testing"
	"time"

	"github.com/izhanov/leash/internal/sensor"
)

// folder returns a Folder and the events it emitted so far.
func folder(t *testing.T) (*Folder, *[]sensor.Event) {
	var out []sensor.Event
	return NewFolder(newClassifier(t), func(ev sensor.Event) { out = append(out, ev) }), &out
}

func at(ev sensor.Event, ms int) sensor.Event {
	ev.Time = t0.Add(time.Duration(ms) * time.Millisecond)
	return ev
}

func push(f *Folder, evs ...sensor.Event) {
	for _, ev := range evs {
		f.c.Classify(&ev)
		f.Push(ev, ev.Time)
	}
}

func ops(evs []sensor.Event) []string {
	var s []string
	for _, ev := range evs {
		if ev.File != nil {
			s = append(s, ev.File.Op)
		} else {
			s = append(s, ev.Type)
		}
	}
	return s
}

func TestFoldWrite(t *testing.T) {
	f, out := folder(t)
	tmp, dst := home+"/proj/main.go.tmp.1", home+"/proj/main.go"
	push(f,
		at(open(10, "claude", tmp, "O_WRONLY", "O_CREAT", "O_EXCL"), 0),
		at(open(10, "claude", dst, "O_RDONLY"), 1),
		at(fileOp(10, "claude", "chmod", tmp, ""), 2),
		at(fileOp(10, "claude", "rename", tmp, dst), 3),
	)
	if got := ops(*out); !slices.Equal(got, []string{"open", "write"}) {
		t.Fatalf("got %v", got)
	}
	w := (*out)[1]
	if w.File.Path != dst || w.File.Via != tmp || w.File.Folded != 3 || w.Class != Workspace {
		t.Errorf("got %+v class %s", *w.File, w.Class)
	}
}

func TestFoldWriteSensitive(t *testing.T) {
	f, out := folder(t)
	tmp, dst := "/tmp/k", home+"/.ssh/authorized_keys"
	push(f,
		at(open(10, "sh", tmp, "O_WRONLY", "O_CREAT"), 0),
		at(fileOp(10, "sh", "rename", tmp, dst), 1),
	)
	if w := (*out)[0]; w.File.Op != "write" || !w.Sensitive {
		t.Errorf("got %s sensitive=%v", w.File.Op, w.Sensitive)
	}
}

func TestCreateWithoutRename(t *testing.T) {
	f, out := folder(t)
	push(f, at(open(10, "bash", home+"/proj/hello.txt", "O_WRONLY", "O_CREAT", "O_TRUNC"), 0))
	if len(*out) != 0 {
		t.Fatalf("emitted before hold: %v", ops(*out))
	}
	f.Tick(t0.Add(writeHold))
	if got := ops(*out); !slices.Equal(got, []string{"open"}) {
		t.Errorf("got %v", got)
	}
}

// A failed open is reported as it is: the file was not created and the
// directory was not read, so there is nothing to fold.
func TestFailedOpenNotFolded(t *testing.T) {
	f, out := folder(t)
	failed := func(ev sensor.Event) sensor.Event {
		ev.File.Error = "ENOENT"
		return ev
	}
	push(f,
		at(failed(open(10, "bash", home+"/proj/ro/out.txt", "O_WRONLY", "O_CREAT", "O_TRUNC")), 0),
		at(failed(open(10, "rg", home+"/proj/gone", "O_RDONLY", "O_DIRECTORY")), 1),
	)
	if got := ops(*out); !slices.Equal(got, []string{"open", "open"}) {
		t.Errorf("got %v", got)
	}
}

func TestFoldScan(t *testing.T) {
	f, out := folder(t)
	for i, d := range []string{"/proj", "/proj/a", "/proj/a/b", "/proj/c", "/proj/c/d"} {
		push(f, at(open(10, "rg", home+d, "O_RDONLY", "O_DIRECTORY"), i))
	}
	push(f, at(open(10, "rg", home+"/proj/a/x.go", "O_RDONLY"), 5))
	f.Tick(t0.Add(time.Second))
	if got := ops(*out); !slices.Equal(got, []string{"open", "scan"}) {
		t.Fatalf("got %v", got)
	}
	if s := (*out)[1]; s.File.Path != home+"/proj" || s.File.Folded != 5 {
		t.Errorf("got %+v", *s.File)
	}
}

func TestShortScan(t *testing.T) {
	f, out := folder(t)
	push(f,
		at(open(10, "ls", home+"/proj", "O_RDONLY", "O_DIRECTORY"), 0),
		at(open(10, "ls", home+"/proj/a", "O_RDONLY", "O_DIRECTORY"), 1),
	)
	f.Tick(t0.Add(time.Second))
	if got := ops(*out); !slices.Equal(got, []string{"open", "open"}) {
		t.Errorf("got %v", got)
	}
}

func TestFoldFork(t *testing.T) {
	f, out := folder(t)
	push(f,
		at(fork(10, 11, "bash"), 0),
		at(exec(11, 10, "ls"), 1),
		// A redirection before exec.
		at(fork(10, 12, "bash"), 2),
		at(open(12, "bash", home+"/proj/out", "O_WRONLY", "O_TRUNC"), 3),
		at(exec(12, 10, "make"), 4),
		// A subshell: no exec.
		at(fork(10, 13, "bash"), 5),
		at(open(13, "bash", home+"/proj/x", "O_RDONLY"), 6),
	)
	if got := ops(*out); !slices.Equal(got, []string{"exec", "open", "exec"}) {
		t.Fatalf("got %v", got)
	}
	f.Tick(t0.Add(time.Second))
	if got := ops(*out); !slices.Equal(got, []string{"exec", "open", "exec", "fork", "open"}) {
		t.Errorf("got %v", got)
	}
}

func TestExitWaitsForHeld(t *testing.T) {
	f, out := folder(t)
	exit := sensor.Event{Type: "exit", PID: 10, UID: uid, Comm: "bash", Session: sess, Exit: &sensor.Exit{}}
	push(f,
		at(open(10, "bash", home+"/proj/out.txt", "O_WRONLY", "O_CREAT"), 0),
		at(exit, 1),
	)
	if got := ops(*out); !slices.Equal(got, []string{"open", "exit"}) {
		t.Errorf("got %v", got)
	}
}

func TestPipelineOutputs(t *testing.T) {
	r, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	var all, work []sensor.Event
	allOut, err := NewOutput(nil, func(ev sensor.Event) { all = append(all, ev) })
	if err != nil {
		t.Fatal(err)
	}
	workOut, err := NewOutput([]string{Workspace}, func(ev sensor.Event) { work = append(work, ev) })
	if err != nil {
		t.Fatal(err)
	}
	p := NewPipeline(r, true, allOut, workOut)
	p.c.home = func(uint32) string { return home }
	p.Push(open(10, "python", "/usr/lib/x.py", "O_RDONLY"))
	p.Push(open(10, "python", "/usr/lib/y.py", "O_RDONLY"))
	p.Push(open(10, "cat", "/etc/shadow", "O_RDONLY"))
	p.Push(open(10, "vim", home+"/proj/a", "O_RDWR"))
	p.Push(exec(20, 1, "claude"))
	p.Push(exec(21, 20, "git")) // the agent's own: agent_internal
	host := exec(99, 1, "cron")
	host.Session = 0
	p.Push(host)
	p.Close()
	if got := ops(all); !slices.Equal(got, []string{"open", "open", "open", "open", "exec", "exec", "exec"}) {
		t.Errorf("all: got %v", got)
	}
	// Process events of any class pass; host-wide ones do not.
	if got := ops(work); !slices.Equal(got, []string{"open", "open", "exec", "exec", "summary"}) {
		t.Fatalf("workspace: got %v", got)
	}
	if work[3].Class != AgentInternal {
		t.Errorf("git exec: class %q", work[3].Class)
	}
	if h := work[4].Summary.Hidden; h[System] != 2 || work[4].Session != sess {
		t.Errorf("got %v in %v", h, work[4].Session)
	}
	if _, err := NewOutput([]string{"noise"}, nil); err == nil {
		t.Error("unknown class: no error")
	}
}
