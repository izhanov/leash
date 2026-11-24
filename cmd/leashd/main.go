//go:build linux

// Command leashd is the leash node daemon. It loads the sensors and prints
// events to stdout as JSON lines, classified and folded, and sends them to a
// collector if given one; stats go to stderr.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/izhanov/leash/internal/classify"
	"github.com/izhanov/leash/internal/detect"
	"github.com/izhanov/leash/internal/export"
	"github.com/izhanov/leash/internal/loader"
	"github.com/izhanov/leash/internal/policy"
	"github.com/izhanov/leash/internal/sensor"
)

// version is set at build time: -ldflags "-X main.version=v0.1.0".
var version = "dev"

const statsInterval = 10 * time.Second

// tickEvery is how often to release folded events: folding delays an event
// by at most its hold plus this.
const tickEvery = 100 * time.Millisecond

// rewatchEvery is how long a watched directory that was made again goes
// unwatched at most.
const rewatchEvery = 5 * time.Second

// policyPoll is how soon a change of the policy file takes effect, and
// cloudPolicyPoll one made at the collector.
const (
	policyPoll      = 500 * time.Millisecond
	cloudPolicyPoll = time.Second
)

// sweepAfter are the delays at which to look again for clients connected to
// a newly added endpoint: one may have connected while it was resolved, and
// an LLM request keeps its connection open for seconds.
var sweepAfter = []time.Duration{0, time.Second, 3 * time.Second}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "leashd:", err)
		os.Exit(1)
	}
}

func run() error {
	track := flag.String("track", "claude", "comma-separated process names to track from exec, with their descendants")
	llm := flag.String("llm", detect.DefaultEndpoints, "comma-separated LLM API host:port; a process that connects to one is tracked as an agent")
	llmEnv := flag.String("llm-env", detect.DefaultEnvVars, "comma-separated environment variables with LLM API base URLs; their hosts are added to -llm")
	watch := flag.String("watch", "", "comma-separated directories: file actions in them and below are reported whoever does them, not only agents")
	scope := flag.String("scope", "session", "what to report besides agent sessions: session reports process starts and exits of the whole host and file actions in -watch; host also reports every file action and connection on the host, which is a lot of events")
	policyFile := flag.String("policy", "", "YAML file with rules on what agents may not read or write, read again when it changes. Empty takes the rules from the collector of -cloud; with neither, the rules in the kernel stay as they are")
	show := flag.String("show", "", "comma-separated classes to print: system, toolchain, vcs, agent_internal, workspace; empty prints all. Sensitive events are always printed")
	raw := flag.Bool("raw", false, "print raw events: do not fold writes, scans and forks")
	profiles := flag.String("profiles", "", "directory with YAML rules that replace or add to the built-in ones")
	cloud := flag.String("cloud", "", "collector host:port to send agent sessions to; empty sends nothing")
	cloudKey := flag.String("cloud-key-file", "/etc/leash/key", "file with the account's ingest key")
	cloudCA := flag.String("cloud-ca", "", "PEM file with the CA of the collector's certificate; empty uses the system's")
	cloudShow := flag.String("cloud-show", "workspace", "comma-separated classes to send in full; the rest go as summaries. Sensitive events are always sent")
	protect := flag.Bool("protect", true, "with rules on, keep agent sessions from leash itself (its hooks, files, key and process) and from the disks and memory of the machine; most of it needs BPF LSM")
	pin := flag.String("pin", "/sys/fs/bpf/leash", "bpffs directory to pin the hooks and their state in, so that they outlive leashd; empty pins nothing")
	unpin := flag.Bool("unpin", false, "remove what is pinned in -pin, which detaches the hooks, and exit; stop leashd first")
	flag.Parse()

	if *unpin {
		if *pin == "" {
			return fmt.Errorf("-unpin: -pin is empty")
		}
		err := loader.Unpin(*pin)
		if errors.Is(err, loader.ErrBusy) {
			return fmt.Errorf("%w; stop it first", err)
		}
		return err
	}

	if *scope != "session" && *scope != "host" {
		return fmt.Errorf("-scope: %q is not session or host", *scope)
	}

	endpoints, err := detect.ParseEndpoints(splitList(*llm))
	if err != nil {
		return err
	}
	reg := detect.NewRegistry(endpoints)

	rules, err := classify.Load(*profiles)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	stdout, err := classify.NewOutput(splitList(*show), func(ev sensor.Event) {
		if err := enc.Encode(ev); err != nil {
			slog.Error("write event", "err", err)
		}
	})
	if err != nil {
		return err
	}
	outs := []*classify.Output{stdout}

	// s counts kernel losses for the collector once it exists.
	var s *sensor.Sensor
	var exp *export.Exporter
	if *cloud != "" {
		exp, err = newExporter(*cloud, *cloudKey, *cloudCA, splitList(*cloudShow), func() uint64 {
			st, _ := s.Stats()
			return st.Drops
		})
		if err != nil {
			return err
		}
		o, err := classify.NewOutput(splitList(*cloudShow), exp.Send)
		if err != nil {
			return fmt.Errorf("-cloud-show: %w", err)
		}
		outs = append(outs, o)
	}
	pipe := classify.NewPipeline(rules, *raw, outs...)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	objs, err := loader.Load(*pin)
	if errors.Is(err, loader.ErrBusy) {
		return fmt.Errorf(`%w; to run one more, pass -pin ""`, err)
	}
	if err != nil {
		return err
	}
	defer objs.Close()
	if objs.Restored {
		slog.Info("replaced the pinned hooks of an earlier leashd", "dir", *pin)
	}

	if err := objs.Track(splitList(*track)); err != nil {
		return err
	}

	watched := splitList(*watch)
	missing, err := objs.SetScope(*scope == "host", watched)
	if err != nil {
		return err
	}
	for _, d := range missing {
		slog.Warn("watched directory does not exist yet", "dir", d)
	}
	if len(watched) > 0 {
		go rewatch(ctx, objs, *scope == "host", watched)
	}

	// denials names the rules in events; nil until a policy is loaded.
	var denials atomic.Pointer[policy.Policy]
	pol := &policyLoader{objs: objs, current: &denials}
	if *protect {
		objs.Protect = true
		pol.own = ownRules(*pin, *policyFile, *cloudKey)
		if objs.Enforcer != loader.EnforcerLSM {
			slog.Warn("no BPF LSM: a session that reaches for leash itself is killed after the fact, and its use of bpf(2), signals to leashd and raw disks are not stopped")
		}
		// Now, not when the rules come: the collector may be down, or
		// there may be no source of rules at all.
		if err := pol.guard(); err != nil {
			return err
		}
	}
	switch {
	case *policyFile != "":
		pol.source, pol.every = fileSource(*policyFile), policyPoll
		slog.Info("enforcing rules", "by", objs.Enforcer, "from", *policyFile)
		// A broken file at start is an error; later it leaves the rules be.
		if err := pol.load(ctx); err != nil {
			return err
		}
		go pol.run(ctx)
	case exp != nil:
		pol.source, pol.every = cloudSource(exp, objs.Enforcer, pol), cloudPolicyPoll
		slog.Info("enforcing rules", "by", objs.Enforcer, "from", *cloud)
		// The collector may be down: the rules in the kernel stay meanwhile.
		if err := pol.load(ctx); err != nil {
			slog.Warn("policy not loaded yet, the rules in the kernel stay", "err", err)
		}
		go pol.run(ctx)
	case *protect:
		// No rules to ask for: run only keeps the guard on its paths.
		pol.source, pol.every = func(context.Context) (*policy.Policy, error) { return nil, nil }, time.Hour
		go pol.run(ctx)
	}

	r := detect.NewResolver(reg, objs.LLMEndpoints)
	if err := r.Adopt(); err != nil {
		return err
	}
	envs := detect.NewEnvScanner(splitList(*llmEnv), reg, r, func() {
		for _, d := range sweepAfter {
			time.AfterFunc(d, func() {
				if err := trackConnected(objs, reg); err != nil {
					slog.Error("find connected agents", "err", err)
				}
			})
		}
	})
	envs.Scan(ctx)
	r.Refresh(ctx)
	if err := trackConnected(objs, reg); err != nil {
		return err
	}
	go r.Run(ctx)
	go envs.Run(ctx)

	if err := seed(pipe, objs); err != nil {
		return err
	}

	s, err = sensor.New(objs, reg.Name, pol.name)
	if err != nil {
		return err
	}
	defer s.Close()

	go reportStats(ctx, s)
	go tick(ctx, pipe)

	// The exporter outlives ctx to send what the pipeline flushes at stop.
	expCtx, stopExp := context.WithCancel(context.Background())
	expDone := make(chan struct{})
	if exp != nil {
		go func() {
			exp.Run(expCtx)
			close(expDone)
		}()
		slog.Info("sending agent sessions", "collector", *cloud, "classes", *cloudShow)
	} else {
		close(expDone)
	}

	err = s.Run(ctx, func(ev sensor.Event) {
		if ev.Exec != nil {
			envs.Exec(ev.PID)
		}
		if ev.Connect != nil && ev.Connect.Detected {
			slog.Info("agent detected", "pid", ev.PID, "comm", ev.Comm,
				"endpoint", ev.Connect.Endpoint, "session", ev.Session)
			// Children forked before the connect are not in the session yet.
			go func() {
				if err := objs.Adopt(ev.PID, uint64(ev.Session)); err != nil {
					slog.Error("adopt children", "pid", ev.PID, "err", err)
				}
			}()
		}
		pipe.Push(ev)
	})
	pipe.Close()
	stopExp()
	<-expDone
	logStats(s)
	return err
}

// seed tells the pipeline about the processes already in sessions.
func seed(pipe *classify.Pipeline, objs *loader.Objects) error {
	procs, err := objs.Sessions()
	if err != nil {
		return err
	}
	seeds := make([]classify.Proc, len(procs))
	for i, p := range procs {
		seeds[i] = classify.Proc{PID: p.PID, PPID: p.PPID, Comm: p.Comm, Session: sensor.SessionID(p.Session)}
	}
	pipe.Seed(seeds)
	if len(seeds) > 0 {
		slog.Info("found processes in agent sessions", "count", len(seeds))
	}
	return nil
}

func newExporter(addr, keyFile, ca string, classes []string, lost func() uint64) (*export.Exporter, error) {
	if len(classes) == 0 {
		return nil, fmt.Errorf("-cloud-show: name at least one class")
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read ingest key: %w", err)
	}
	k := strings.TrimSpace(string(key))
	if k == "" {
		return nil, fmt.Errorf("read ingest key: %s is empty", keyFile)
	}
	return export.New(export.Config{
		Addr:    addr,
		Key:     k,
		CAFile:  ca,
		Host:    export.LocalHost(version),
		Classes: classes,
		Lost:    lost,
	})
}

// ownRule is a rule leash adds to the policy by itself, see -protect. Its
// ids count down from the top, away from those of the policy's rules.
type ownRule struct {
	id    uint32
	name  string
	read  bool
	globs []string
}

const ruleOwnFiles = ^uint32(0)

// ownRules are the rules that keep sessions from undoing the others, and
// from reading what leash is made of: its binary, its hooks and maps, its
// rules file and its key. Not reading is no secrecy to rely on, the name
// of the process and the hooks in the kernel still show; it only saves
// the agent's time from being spent on leash.
func ownRules(pin, policyFile, key string) []ownRule {
	files := []string{pin, policyFile, key, "/etc/leash"}
	if exe, err := os.Executable(); err == nil {
		files = append(files, exe)
	}
	return []ownRule{{id: ruleOwnFiles, name: "leash: its own files", read: true, globs: files}}
}

// resolve gives the rule with the paths that exist now: what is not there
// is no news, unlike a missing path of a rule someone wrote.
func (o ownRule) resolve() loader.Rule {
	r := loader.Rule{ID: o.id, Read: o.read, Write: true, Enforce: true}
	for _, g := range o.globs {
		if g == "" {
			continue
		}
		found, _ := filepath.Glob(g)
		r.Paths = append(r.Paths, found...)
	}
	return r
}

// name is the name of rule id in events and its id at the collector.
func (l *policyLoader) name(id uint32) (string, uint64) {
	for _, o := range l.own {
		if o.id == id {
			return o.name, 0
		}
	}
	return l.current.Load().Name(id)
}

// policySource returns the rules if they changed since it last returned
// some, else nil.
type policySource func(ctx context.Context) (*policy.Policy, error)

// fileSource reads the rules from a YAML file when it changes.
func fileSource(path string) policySource {
	var stamp string
	return func(context.Context) (*policy.Policy, error) {
		st, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("policy: %w", err)
		}
		now := fmt.Sprint(st.ModTime().UnixNano(), st.Size())
		if now == stamp {
			return nil, nil
		}
		// A broken file is reported once, not on every poll.
		stamp = now
		return policy.Load(path)
	}
}

// cloudSource asks the collector for the rules set in its admin panel.
func cloudSource(exp *export.Exporter, enforcer string, l *policyLoader) policySource {
	var (
		told   *policy.Status // what the collector heard last
		toldAt time.Time
	)
	return func(ctx context.Context) (*policy.Policy, error) {
		// The version in the kernel, not the one last received: rules that
		// could not be applied are asked for again.
		var have string
		if p := l.current.Load(); p != nil {
			have = p.Version
		}
		status := l.status
		if status == told && time.Since(toldAt) < statusEvery {
			status = nil
		}
		p, err := exp.Policy(ctx, have, enforcer, status)
		if err != nil {
			return nil, fmt.Errorf("policy from the collector: %w", err)
		}
		if status != nil {
			told, toldAt = status, time.Now()
		}
		return p, nil
	}
}

// statusEvery is how often the collector hears what became of the rules
// when nothing changed: it may have lost the earlier word.
const statusEvery = time.Minute

// policyLoader keeps the rules in the kernel as their source says.
type policyLoader struct {
	source  policySource
	every   time.Duration // how often to ask the source
	objs    *loader.Objects
	current *atomic.Pointer[policy.Policy]

	missing map[string]bool // paths not found at the last load
	failed  bool            // the last load failed: say so once
	said    map[string]bool // unsupported rules already warned about
	own     []ownRule       // leash's own rules, after the source's
	// status is what became of the rules at the last apply; replaced
	// only when it changes.
	status *policy.Status
}

// guard puts leash's own rules into the kernel next to whatever rules are
// there, and turns the protection of leash itself on.
func (l *policyLoader) guard() error {
	rules := make([]loader.Rule, len(l.own))
	for i, o := range l.own {
		rules[i] = o.resolve()
	}
	if _, err := l.objs.AddPolicy(rules); err != nil {
		return fmt.Errorf("protect leash itself: %w", err)
	}
	return nil
}

// load takes the rules from the source and, if they changed, writes them
// to the kernel.
func (l *policyLoader) load(ctx context.Context) error {
	p, err := l.source(ctx)
	if err != nil || p == nil {
		return err
	}
	if err := l.apply(p); err != nil {
		return err
	}
	l.current.Store(p)
	slog.Info("policy loaded", "rules", len(p.Rules))
	return nil
}

// apply writes the rules of p to the kernel, resolving their paths anew.
func (l *policyLoader) apply(p *policy.Policy) error {
	var rules []loader.Rule
	resolved := make([][]string, len(p.Rules))
	for i, r := range p.Rules {
		if r.Unsupported != "" {
			continue
		}
		resolved[i] = r.Resolve()
		rules = append(rules, loader.Rule{ID: policy.ID(i), Paths: resolved[i], Read: r.Read(), Write: r.Write(), Enforce: r.Enforce()})
	}
	for _, o := range l.own {
		rules = append(rules, o.resolve())
	}
	missing, err := l.objs.SetPolicy(rules)
	status := &policy.Status{Version: p.Version}
	now := map[string]bool{}
	for _, m := range missing {
		now[m] = true
	}
	for i, r := range p.Rules {
		st := policy.RuleStatus{ID: r.ID, Name: r.Name, State: policy.Applied}
		switch {
		case r.Unsupported != "":
			st.State, st.Detail = policy.Unsupported, r.Unsupported
		case err != nil:
			st.State, st.Detail = policy.Failed, err.Error()
		default:
			for _, path := range resolved[i] {
				if now[path] {
					st.Missing = append(st.Missing, path)
				}
			}
			// A pattern that matches nothing leaves no path to miss.
			if len(st.Missing) == len(resolved[i]) {
				st.State = policy.Waiting
			}
		}
		status.Rules = append(status.Rules, st)
	}
	for _, st := range status.Rules {
		if st.State == policy.Unsupported && !l.said[st.Name+st.Detail] {
			slog.Warn("policy: rule not applied: it "+st.Detail, "rule", st.Name)
			if l.said == nil {
				l.said = map[string]bool{}
			}
			l.said[st.Name+st.Detail] = true
		}
	}
	if l.status == nil || !reflect.DeepEqual(l.status, status) {
		l.status = status
	}
	if err != nil {
		return err
	}
	for m := range now {
		if !l.missing[m] {
			slog.Warn("policy: path does not exist, its rule waits for it", "path", m)
		}
	}
	l.missing = now
	return nil
}

// run asks the source again every l.every and resolves the paths again
// every rewatchEvery: one that was removed and made again is a new inode.
// A source that fails or has an error in its rules leaves them as they are.
func (l *policyLoader) run(ctx context.Context) {
	poll := time.NewTicker(l.every)
	defer poll.Stop()
	resolve := time.NewTicker(rewatchEvery)
	defer resolve.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			err := l.load(ctx)
			if err != nil && !l.failed && ctx.Err() == nil {
				slog.Error("policy not reloaded, the earlier rules stay", "err", err)
			}
			if err == nil && l.failed {
				slog.Info("policy source back")
			}
			l.failed = err != nil
		case <-resolve.C:
			if p := l.current.Load(); p != nil {
				if err := l.apply(p); err != nil {
					slog.Error("policy: resolve paths", "err", err)
				}
			} else if len(l.own) > 0 {
				// No rules yet, or ever: leash's own still follow
				// their paths.
				if err := l.guard(); err != nil {
					slog.Error("policy", "err", err)
				}
			}
		}
	}
}

// rewatch resolves the watched directories again every rewatchEvery: one
// that was removed and made again is a new inode.
func rewatch(ctx context.Context, objs *loader.Objects, host bool, dirs []string) {
	t := time.NewTicker(rewatchEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := objs.SetScope(host, dirs); err != nil {
				slog.Error("watch directories", "err", err)
			}
		}
	}
}

func tick(ctx context.Context, p *classify.Pipeline) {
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.Tick()
		}
	}
}

// trackConnected starts sessions for processes connected to an LLM endpoint
// that the kernel could not catch at connect: agents started before leashd,
// or ones that connected before their endpoint was added.
func trackConnected(objs *loader.Objects, reg *detect.Registry) error {
	found, err := detect.Established(objs.LLMEndpoints)
	if err != nil {
		return fmt.Errorf("find connected agents: %w", err)
	}
	for pid, ep := range found {
		sid, started, err := objs.StartSession(pid)
		if err != nil {
			return err
		}
		if started {
			slog.Info("agent found by open connection", "pid", pid,
				"endpoint", reg.Name(ep), "session", sensor.SessionID(sid))
		}
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// reportStats logs loss counters whenever they change.
func reportStats(ctx context.Context, s *sensor.Sensor) {
	t := time.NewTicker(statsInterval)
	defer t.Stop()
	var last sensor.Stats
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			st, err := s.Stats()
			if err != nil {
				slog.Error("read stats", "err", err)
				continue
			}
			if st != last {
				slog.Warn("events lost", "drops", st.Drops, "malformed", st.Malformed)
				last = st
			}
		}
	}
}

func logStats(s *sensor.Sensor) {
	st, err := s.Stats()
	if err != nil {
		slog.Error("read stats", "err", err)
		return
	}
	slog.Info("stopped", "drops", st.Drops, "malformed", st.Malformed)
}
