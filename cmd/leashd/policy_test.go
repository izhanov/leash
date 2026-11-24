//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/izhanov/leash/internal/loader"
	"github.com/izhanov/leash/internal/policy"
)

func TestRuleStatuses(t *testing.T) {
	p := &policy.Policy{Version: "v7", Rules: []policy.Rule{
		{ID: 1, Name: "all there"},
		{ID: 2, Name: "one missing"},
		{ID: 3, Name: "none there"},
		{ID: 4, Name: "pattern matches nothing"},
		{ID: 5, Name: "from the future", Unsupported: `needs "net"`},
	}}
	resolved := [][]string{{"/a", "/b"}, {"/a", "/gone"}, {"/gone", "/gone2"}, nil, nil}
	unmatched := [][]string{nil, nil, nil, {"/none/*"}, nil}
	over := [][]string{{"/a/**"}, nil, nil, nil, nil}
	missing := map[string]bool{"/gone": true, "/gone2": true}

	got := ruleStatuses(p, resolved, unmatched, over, missing, nil)
	if got.Version != "v7" || len(got.Rules) != 5 {
		t.Fatalf("got %+v", got)
	}
	want := []policy.RuleStatus{
		{ID: 1, Name: "all there", State: policy.Applied, Detail: "/a/** matches more than 1000 files: only a part of them is covered. Use a rule on the directory"},
		{ID: 2, Name: "one missing", State: policy.Applied, Missing: []string{"/gone"}},
		{ID: 3, Name: "none there", State: policy.Waiting, Missing: []string{"/gone", "/gone2"}},
		{ID: 4, Name: "pattern matches nothing", State: policy.Waiting, Missing: []string{"/none/*"}},
		{ID: 5, Name: "from the future", State: policy.Unsupported, Detail: `needs "net"`},
	}
	for i, w := range want {
		g := got.Rules[i]
		if g.ID != w.ID || g.State != w.State || g.Detail != w.Detail || !slices.Equal(g.Missing, w.Missing) {
			t.Errorf("rule %q: got %+v, want %+v", w.Name, g, w)
		}
	}

	// The kernel refused the rules: none of them holds, but a rule that
	// was not sent there is still only unsupported.
	failed := ruleStatuses(p, resolved, unmatched, over, nil, errors.New("map full"))
	if s := failed.Rules[0]; s.State != policy.Failed || s.Detail != "map full" {
		t.Errorf("after a failure: %+v", s)
	}
	if s := failed.Rules[4]; s.State != policy.Unsupported {
		t.Errorf("unsupported after a failure: %+v", s)
	}
}

func TestOwnRules(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := ownRules(dir, "", key)
	if len(rules) != 1 {
		t.Fatalf("got %d rules", len(rules))
	}
	r := rules[0].resolve()
	if r.ID != ruleOwnFiles || !r.Read || !r.Write || !r.Enforce {
		t.Errorf("leash's own files must be closed for reading and writing: %+v", r)
	}
	exe, _ := os.Executable()
	for _, p := range []string{dir, key, exe} {
		if !slices.Contains(r.Paths, p) {
			t.Errorf("%s is not among the paths: %v", p, r.Paths)
		}
	}
	if slices.Contains(r.Paths, "") {
		t.Errorf("an empty path, of the policy file that is not set: %v", r.Paths)
	}

	l := &policyLoader{own: rules, current: new(policyPointer)}
	if name, id := l.name(ruleOwnFiles); name != "leash: its own files" || id != 0 {
		t.Errorf("name of leash's own rule: %q, %d", name, id)
	}
	if name, _ := l.name(1); name != "rule 1" {
		t.Errorf("name of a rule before any policy: %q", name)
	}
}

func TestFileSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	write := func(s string, age time.Duration) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	src := fileSource(path)
	ctx := context.Background()

	if _, err := src(ctx); err == nil {
		t.Error("no file: want an error")
	}
	write("rules: [{name: a, deny: [read], paths: [/a]}]", 3*time.Second)
	p, err := src(ctx)
	if err != nil || p == nil || len(p.Rules) != 1 {
		t.Fatalf("first read: %+v, %v", p, err)
	}
	if p, err := src(ctx); p != nil || err != nil {
		t.Errorf("unchanged file: %+v, %v; want nothing", p, err)
	}
	write("rules: [{name: a, deny: [read], paths: [/a]}, {name: b, deny: [write], paths: [/b]}]", 2*time.Second)
	if p, err := src(ctx); err != nil || p == nil || len(p.Rules) != 2 {
		t.Errorf("changed file: %+v, %v", p, err)
	}
	// A broken file is an error once; the rules in the kernel stay.
	write("rules: [{name: a}]", time.Second)
	if _, err := src(ctx); err == nil {
		t.Error("broken file: want an error")
	}
	if p, err := src(ctx); p != nil || err != nil {
		t.Errorf("broken file, asked again: %+v, %v; want nothing", p, err)
	}
}

// Run as root: go test -exec sudo ./cmd/leashd
func TestPolicyLoader(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	objs, err := loader.Load("")
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()

	dir := t.TempDir()
	there := filepath.Join(dir, "there")
	if err := os.Mkdir(there, 0o755); err != nil {
		t.Fatal(err)
	}
	next := &policy.Policy{Version: "v1", Rules: []policy.Rule{
		{ID: 10, Name: "there", Deny: []string{"read"}, Paths: []string{there}},
		{ID: 11, Name: "later", Deny: []string{"write"}, Paths: []string{filepath.Join(dir, "later")}},
		{ID: 12, Name: "future", Unsupported: "is about a kind of resource this leashd does not know"},
	}}
	var fail error
	l := &policyLoader{objs: objs, current: new(policyPointer)}
	l.source = func(context.Context) (*policy.Policy, error) {
		p := next
		next = nil
		return p, fail
	}

	if err := l.load(context.Background()); err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, s := range l.status.Rules {
		states[s.Name] = s.State
	}
	if l.status.Version != "v1" || states["there"] != policy.Applied || states["later"] != policy.Waiting || states["future"] != policy.Unsupported {
		t.Errorf("status: %+v", l.status)
	}
	// The kernel's id of a rule is its place in the policy; events name
	// it by the collector's.
	if name, id := l.name(policy.ID(1)); name != "later" || id != 11 {
		t.Errorf("name of the second rule: %q, %d", name, id)
	}

	// Nothing new from the source, or an error: the rules stay.
	before := l.status
	if err := l.load(context.Background()); err != nil || l.status != before {
		t.Errorf("no news: err=%v, status replaced=%v", err, l.status != before)
	}
	fail = errors.New("collector down")
	if err := l.load(context.Background()); err == nil || l.current.Load().Version != "v1" {
		t.Errorf("source failed: err=%v, policy=%+v", err, l.current.Load())
	}

	// The path of the waiting rule appears: the next resolve applies it.
	if err := os.Mkdir(filepath.Join(dir, "later"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := l.apply(l.current.Load()); err != nil {
		t.Fatal(err)
	}
	if s := l.status.Rules[1]; s.State != policy.Applied || len(s.Missing) != 0 {
		t.Errorf("after the path appeared: %+v", s)
	}
}
