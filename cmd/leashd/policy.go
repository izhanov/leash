//go:build linux

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"github.com/izhanov/leash/internal/export"
	"github.com/izhanov/leash/internal/loader"
	"github.com/izhanov/leash/internal/policy"
)

// policyPoll is how soon a change of the policy file takes effect, and
// cloudPolicyPoll one made at the collector.
const (
	policyPoll      = 500 * time.Millisecond
	cloudPolicyPoll = time.Second
)

// startPolicy puts the rules into the kernel and keeps them as their source
// says: the file of -policy, else the collector of -cloud. With neither the
// rules in the kernel stay as they are. With -protect leash's own rules go
// in first, whatever the source.
func startPolicy(ctx context.Context, cfg config, objs *loader.Objects, exp *export.Exporter) (*policyLoader, error) {
	pol := &policyLoader{objs: objs, current: new(policyPointer)}
	if cfg.protect {
		objs.Protect = true
		pol.own = ownRules(cfg.pin, cfg.policyFile, cfg.cloudKey)
		if objs.Enforcer != loader.EnforcerLSM {
			slog.Warn("no BPF LSM: a session that reaches for leash itself is killed after the fact, and its use of bpf(2), signals to leashd and raw disks are not stopped")
		}
		// Now, not when the rules come: the collector may be down, or
		// there may be no source of rules at all.
		if err := pol.guard(); err != nil {
			return nil, err
		}
	}
	switch {
	case cfg.policyFile != "":
		pol.source, pol.every = fileSource(cfg.policyFile), policyPoll
		slog.Info("enforcing rules", "by", objs.Enforcer, "from", cfg.policyFile)
		// A broken file at start is an error; later it leaves the rules be.
		if err := pol.load(ctx); err != nil {
			return nil, err
		}
	case exp != nil:
		pol.source, pol.every = cloudSource(exp, objs.Enforcer, pol), cloudPolicyPoll
		slog.Info("enforcing rules", "by", objs.Enforcer, "from", cfg.cloud)
		// The collector may be down: the rules in the kernel stay meanwhile.
		if err := pol.load(ctx); err != nil {
			slog.Warn("policy not loaded yet, the rules in the kernel stay", "err", err)
		}
	case cfg.protect:
		// No rules to ask for: run only keeps the guard on its paths.
		pol.source, pol.every = func(context.Context) (*policy.Policy, error) { return nil, nil }, time.Hour
	default:
		return pol, nil
	}
	go pol.run(ctx)
	return pol, nil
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

// policyPointer is the policy in the kernel, read by the sensor to name
// the rules in events while the loader replaces it.
type policyPointer = atomic.Pointer[policy.Policy]

// policyLoader keeps the rules in the kernel as their source says.
type policyLoader struct {
	source  policySource
	every   time.Duration // how often to ask the source
	objs    *loader.Objects
	current *policyPointer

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
	unmatched := make([][]string, len(p.Rules))
	over := make([][]string, len(p.Rules))
	for i, r := range p.Rules {
		if r.Unsupported != "" {
			continue
		}
		resolved[i], unmatched[i], over[i] = r.Resolve()
		rules = append(rules, loader.Rule{ID: policy.ID(i), Paths: resolved[i], Read: r.Read(), Write: r.Write(), Enforce: r.Enforce()})
	}
	for _, o := range l.own {
		rules = append(rules, o.resolve())
	}
	missing, err := l.objs.SetPolicy(rules)
	now := map[string]bool{}
	for _, m := range missing {
		now[m] = true
	}

	status := ruleStatuses(p, resolved, unmatched, over, now, err)
	l.warnUnsupported(status)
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
	for i, patterns := range unmatched {
		for _, m := range patterns {
			if !l.missing[m] {
				slog.Warn("policy: pattern matches nothing on the host, its rule waits for it", "pattern", m, "rule", p.Rules[i].Name)
			}
			now[m] = true
		}
	}
	for i, patterns := range over {
		for _, m := range patterns {
			if !l.missing[m] {
				slog.Warn("policy: pattern matches more than a rule can hold, only a part is covered: use a rule on the directory",
					"pattern", m, "rule", p.Rules[i].Name, "limit", policy.MaxMatches)
			}
			now[m] = true
		}
	}
	l.missing = now
	return nil
}

// ruleStatuses says what became of each rule of p: resolved are the paths
// its rules had on the host, unmatched their patterns that matched
// nothing and over the ones that matched more than a rule holds, missing the paths that do not exist, err what writing them to
// the kernel returned.
func ruleStatuses(p *policy.Policy, resolved, unmatched, over [][]string, missing map[string]bool, err error) *policy.Status {
	status := &policy.Status{Version: p.Version}
	for i, r := range p.Rules {
		st := policy.RuleStatus{ID: r.ID, Name: r.Name, State: policy.Applied}
		switch {
		case r.Unsupported != "":
			st.State, st.Detail = policy.Unsupported, r.Unsupported
		case err != nil:
			st.State, st.Detail = policy.Failed, err.Error()
		default:
			covered := 0
			for _, path := range resolved[i] {
				if missing[path] {
					st.Missing = append(st.Missing, path)
				} else {
					covered++
				}
			}
			// A pattern that matches nothing is missing as it is written.
			st.Missing = append(st.Missing, unmatched[i]...)
			if covered == 0 {
				st.State = policy.Waiting
			}
			if len(over[i]) > 0 {
				st.Detail = fmt.Sprintf("%s matches more than %d files: only a part of them is covered. Use a rule on the directory",
					strings.Join(over[i], ", "), policy.MaxMatches)
			}
		}
		status.Rules = append(status.Rules, st)
	}
	return status
}

// warnUnsupported logs each rule this leashd cannot apply, once.
func (l *policyLoader) warnUnsupported(status *policy.Status) {
	for _, st := range status.Rules {
		if st.State != policy.Unsupported || l.said[st.Name+st.Detail] {
			continue
		}
		slog.Warn("policy: rule not applied: it "+st.Detail, "rule", st.Name)
		if l.said == nil {
			l.said = map[string]bool{}
		}
		l.said[st.Name+st.Detail] = true
	}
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
