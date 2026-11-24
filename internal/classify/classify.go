// Package classify tells an agent's work from the noise around it: what
// every program reads when it starts, caches of compilers, insides of git,
// and what the agent does for itself rather than for the model. It also
// folds runs of raw file events into the actions they make up.
//
// Classes are an aid to reading, not a verdict: nothing is dropped unless
// the caller asks, and an event that touches secrets is marked sensitive
// whatever its class.
package classify

import (
	"os/user"
	"slices"
	"strconv"

	"github.com/izhanov/leash/internal/sensor"
)

// Classes, from the most to the least noisy.
const (
	// System is reading the system: libraries, /etc, /proc, devices.
	System = "system"
	// Toolchain is caches and dependencies of compilers and package
	// managers.
	Toolchain = "toolchain"
	// VCS is the insides of version control.
	VCS = "vcs"
	// AgentInternal is what the agent does for itself: its state and
	// settings, and programs it runs without the model asking.
	AgentInternal = "agent_internal"
	// Workspace is everything else: the agent's work.
	Workspace = "workspace"
)

// Classes lists every class.
var Classes = []string{System, Toolchain, VCS, AgentInternal, Workspace}

// Classifier sets Class and Sensitive on events. It follows processes
// through fork, exec and exit, so it must see every event, in order. It is
// not safe for concurrent use.
type Classifier struct {
	rules *Rules
	home  func(uid uint32) string

	users    map[uint32]*userRules
	procs    map[uint32]*proc
	sessions map[sensor.SessionID]*session
}

type proc struct {
	session sensor.SessionID
	// agent is the agent process itself, by its profile's comm.
	agent bool
	// internal is a program the agent runs for itself, or its descendant.
	internal bool
}

// session holds the profile a session took, and how many of its processes
// are alive, so that it can be forgotten.
type session struct {
	profile *Profile
	procs   int
}

// userRules are the rules with ~ and {uid} expanded for one user.
type userRules struct {
	sensitive, sysRead, sysAny, toolchain, vcs globs
	profiles                                   map[*Profile]*profileRules
}

type profileRules struct {
	internal, private globs
}

// New returns a Classifier. home gives the home directory of a user; nil
// looks it up in the user database.
func New(rules *Rules, home func(uid uint32) string) *Classifier {
	if home == nil {
		home = lookupHome
	}
	return &Classifier{
		rules:    rules,
		home:     home,
		users:    map[uint32]*userRules{},
		procs:    map[uint32]*proc{},
		sessions: map[sensor.SessionID]*session{},
	}
}

func lookupHome(uid uint32) string {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return ""
	}
	return u.HomeDir
}

// Classify sets ev.Class and ev.Sensitive. Events outside agent sessions
// get no class: the kernel reports processes of the whole host so that
// leashd knows the process tree, but only sessions are the agent's. Their
// file events are still marked sensitive.
func (c *Classifier) Classify(ev *sensor.Event) {
	p := c.proc(ev)
	s := c.sessions[ev.Session]
	prof := c.profile(ev, s)

	switch ev.Type {
	case "fork":
		c.adopt(ev.Fork.ChildPID, &proc{session: ev.Session, agent: p.agent, internal: p.internal})
	case "exec":
		p.agent = prof != nil && slices.Contains(prof.Comm, ev.Comm)
		if parent := c.procs[ev.PPID]; prof != nil && parent != nil && parent.agent && !p.internal {
			p.internal = slices.Contains(prof.Internal.Exec, ev.Comm)
		}
	default:
		if !p.agent && prof != nil && slices.Contains(prof.Comm, ev.Comm) {
			p.agent = true
		}
	}

	ev.Class, ev.Sensitive = "", false
	if ev.Session == 0 {
		// A file event from outside sessions is in a watched directory, or
		// the scope is the host: whether it touched secrets still matters.
		if ev.File != nil {
			ev.Sensitive = c.sensitive(ev)
		}
		if ev.Type == "exit" {
			c.forget(ev.PID)
		}
		return
	}
	ev.Class = Workspace
	if p.internal {
		ev.Class = AgentInternal
	}
	if ev.File != nil {
		c.file(ev, p, prof)
	}

	if ev.Type == "exit" {
		c.forget(ev.PID)
	}
}

// Proc is a running process in an agent session, for Seed.
type Proc struct {
	PID, PPID uint32
	Comm      string
	Session   sensor.SessionID
}

// Seed takes processes leashd did not see start, each after its parent:
// it started after them, or restarted. A process is taken as forked by its
// parent and then exec'd, so it gets its parent's role as at runtime.
func (c *Classifier) Seed(procs []Proc) {
	comms := make(map[uint32]string, len(procs))
	for _, p := range procs {
		if parent, ok := comms[p.PPID]; ok {
			c.Classify(&sensor.Event{Type: "fork", PID: p.PPID, Comm: parent, Session: p.Session,
				Fork: &sensor.Fork{ChildPID: p.PID}})
		}
		c.Classify(&sensor.Event{Type: "exec", PID: p.PID, PPID: p.PPID, Comm: p.Comm, Session: p.Session,
			Exec: &sensor.Exec{}})
		comms[p.PID] = p.Comm
	}
}

// proc returns the state of the process of ev, starting it if it is new:
// one leashd did not see fork. A process can join a session after its
// first events: it was found by its connection to an LLM API.
func (c *Classifier) proc(ev *sensor.Event) *proc {
	p, ok := c.procs[ev.PID]
	if !ok {
		p = &proc{session: ev.Session}
		c.adopt(ev.PID, p)
		return p
	}
	if p.session != ev.Session {
		c.leave(p)
		p.session = ev.Session
		c.join(p)
	}
	return p
}

func (c *Classifier) adopt(pid uint32, p *proc) {
	c.forget(pid) // a recycled pid
	c.procs[pid] = p
	c.join(p)
}

func (c *Classifier) forget(pid uint32) {
	if p, ok := c.procs[pid]; ok {
		delete(c.procs, pid)
		c.leave(p)
	}
}

func (c *Classifier) join(p *proc) {
	if p.session == 0 {
		return
	}
	s := c.sessions[p.session]
	if s == nil {
		s = &session{}
		c.sessions[p.session] = s
	}
	s.procs++
}

func (c *Classifier) leave(p *proc) {
	if s := c.sessions[p.session]; s != nil {
		if s.procs--; s.procs <= 0 {
			delete(c.sessions, p.session)
		}
	}
}

// profile returns the profile of the session of ev. A session takes the
// first profile whose agent process shows up in it.
func (c *Classifier) profile(ev *sensor.Event, s *session) *Profile {
	if s == nil {
		return nil
	}
	if s.profile == nil {
		for _, p := range c.rules.Profiles {
			if slices.Contains(p.Comm, ev.Comm) {
				s.profile = p
				break
			}
		}
	}
	return s.profile
}

// sensitive reports whether a file event touches secrets by its path or its
// target: the new path of rename and link, or what a symlink points to.
func (c *Classifier) sensitive(ev *sensor.Event) bool {
	f := ev.File
	u := c.user(ev.UID)
	if u.sensitive.match(split(f.Path), f.PathTruncated) {
		return true
	}
	if f.Target == "" {
		return false
	}
	return u.sensitive.match(split(f.Target), f.TargetTruncated || f.Target[0] != '/')
}

func (c *Classifier) file(ev *sensor.Event, p *proc, prof *Profile) {
	f := ev.File
	u := c.user(ev.UID)
	path := split(f.Path)
	// The target of rename and link is a second path the event changes;
	// that of symlink is what the link points to, possibly relative.
	var target []string
	targetTrunc := f.TargetTruncated
	if f.Target != "" {
		target = split(f.Target)
		if f.Target[0] != '/' {
			targetTrunc = true
		}
	}

	ev.Sensitive = c.sensitive(ev)

	if prof != nil {
		pr := u.profile(prof)
		if pr.private.match(path, f.PathTruncated) {
			if p.agent {
				ev.Class = AgentInternal
				return
			}
			ev.Sensitive = true
		}
	}
	if ev.Class == AgentInternal {
		return
	}
	// The agent looks for files that may not be there: Claude Code tries
	// AGENTS.md and CLAUDE.md in every directory up from the project. Not
	// finding them is its own business. A command the model ran that fails
	// to open a file is still work, it runs in a process of its own.
	if p.agent && f.Error != "" {
		ev.Class = AgentInternal
		return
	}

	ev.Class = c.pathClass(u, prof, path, f.PathTruncated, readOnly(f))
	if target != nil && (f.Op == "rename" || f.Op == "link") {
		if c.pathClass(u, prof, target, targetTrunc, false) == Workspace {
			ev.Class = Workspace
		}
	}
}

func (c *Classifier) pathClass(u *userRules, prof *Profile, path []string, trunc, readOnly bool) string {
	switch {
	case prof != nil && u.profile(prof).internal.match(path, trunc):
		return AgentInternal
	case u.sysAny.match(path, trunc), readOnly && u.sysRead.match(path, trunc):
		return System
	case u.toolchain.match(path, trunc):
		return Toolchain
	case u.vcs.match(path, trunc):
		return VCS
	}
	return Workspace
}

// readOnly means the event only read the file.
func readOnly(f *sensor.File) bool {
	switch f.Op {
	case "scan":
		return true
	case "open":
		return slices.Contains(f.Flags, "O_RDONLY") &&
			!slices.Contains(f.Flags, "O_CREAT") && !slices.Contains(f.Flags, "O_TRUNC")
	}
	return false
}

func (c *Classifier) user(uid uint32) *userRules {
	if u, ok := c.users[uid]; ok {
		return u
	}
	home := c.home(uid)
	r := c.rules
	u := &userRules{
		sensitive: compileGlobs(r.Sensitive, home, uid),
		sysRead:   compileGlobs(r.System.Read, home, uid),
		sysAny:    compileGlobs(r.System.Any, home, uid),
		toolchain: compileGlobs(r.Toolchain, home, uid),
		vcs:       compileGlobs(r.VCS, home, uid),
		profiles:  map[*Profile]*profileRules{},
	}
	for _, p := range r.Profiles {
		u.profiles[p] = &profileRules{
			internal: compileGlobs(p.Internal.Paths, home, uid),
			private:  compileGlobs(p.Private, home, uid),
		}
	}
	c.users[uid] = u
	return u
}

func (u *userRules) profile(p *Profile) *profileRules {
	return u.profiles[p]
}
