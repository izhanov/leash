// Package policy reads the rules that say what agents may not do: for now,
// which directories and files they may not read or write (D3, D20).
//
// The rules are a YAML file:
//
//	rules:
//	  - name: secrets
//	    deny: [read, write]
//	    mode: enforce        # or audit: only mark the events
//	    paths:
//	      - /home/dev/.ssh
//	      - /srv/app/.env
//
// A rule on a directory covers everything below it. Rules apply to the
// processes of every agent session on the host.
package policy

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Modes of a rule.
const (
	// Enforce stops the action.
	Enforce = "enforce"
	// Audit lets it through and marks the event.
	Audit = "audit"
)

// Capabilities are what this leashd can apply of the collector's rules:
// see Rule.requires in api/v1/ingest.proto.
var Capabilities = []string{"file", "file.glob", "file.globstar"}

// What one pattern may take. A rule holds every path a pattern matches in
// the kernel, where there is room for a few thousand, and the patterns
// are matched again every few seconds.
const (
	// MaxMatches is how many paths one pattern covers at most.
	MaxMatches = 1000
	// maxWalk is how many directories ** looks into at most.
	maxWalk = 20000
)

// States of a rule on the host.
const (
	Applied     = "applied"     // in the kernel, on at least one path
	Waiting     = "waiting"     // none of its paths exists yet
	Unsupported = "unsupported" // this leashd cannot apply it as written
	Failed      = "failed"
)

// Status is what became of the rules of one version on this host.
type Status struct {
	Version string
	Rules   []RuleStatus
}

type RuleStatus struct {
	ID      uint64
	Name    string
	State   string
	Missing []string
	Detail  string
}

// Rule denies agents some access to some paths.
type Rule struct {
	// ID is the collector's id of a rule that came from it; 0 in a file.
	ID uint64 `yaml:"-"`
	// Unsupported says why this leashd cannot apply a rule of the
	// collector as written; nothing of such a rule is applied.
	Unsupported string `yaml:"-"`
	Name        string `yaml:"name"`
	// Deny lists read, write or both.
	Deny []string `yaml:"deny"`
	// Mode is Enforce, the default, or Audit.
	Mode string `yaml:"mode"`
	// Paths are absolute; with *, ? or [] in them they are patterns for
	// what exists on the host. ** as a whole component is any number of
	// directories, none too: /srv/app/**/*.rb.
	Paths []string `yaml:"paths"`
}

// Policy is a set of rules, in the order of the file: where two rules name
// the same path, the first wins.
type Policy struct {
	// Version is the collector's version of the rules; empty for a file.
	Version string `yaml:"-"`
	Rules   []Rule `yaml:"rules"`
}

// Resolve gives the paths of the rule that may exist now: a plain path
// stays, a pattern turns into what it matches. unmatched are the patterns
// that match nothing: such a one covers nothing until something appears.
// over are the patterns that match more than a rule can hold: only a part
// of what they match is covered.
func (r Rule) Resolve() (paths, unmatched, over []string) {
	for _, p := range r.Paths {
		if !strings.ContainsAny(p, "*?[") {
			paths = append(paths, p)
			continue
		}
		g := globber{left: MaxMatches, walk: maxWalk}
		found := g.expand(p)
		slices.Sort(found)
		found = slices.Compact(found)
		switch {
		case g.over:
			over = append(over, p)
		case len(found) == 0:
			unmatched = append(unmatched, p)
		}
		paths = append(paths, found...)
	}
	return paths, unmatched, over
}

// globber matches one pattern against the files of the host, within
// limits: over is set when it ran into one.
type globber struct {
	left int // paths it may still return
	walk int // directories ** may still look into
	over bool
}

// expand is filepath.Glob with ** for any number of directories. Symbolic
// links to directories are not followed.
func (g *globber) expand(pattern string) []string {
	segs := strings.Split(pattern, "/")
	star := slices.Index(segs, "**")
	if star < 0 {
		found, _ := filepath.Glob(pattern)
		return g.take(found)
	}
	base := strings.Join(segs[:star], "/")
	if base == "" {
		base = "/"
	}
	rest := strings.Join(segs[star+1:], "/")

	bases := []string{base}
	if strings.ContainsAny(base, "*?[") {
		bases, _ = filepath.Glob(base)
	}
	var out []string
	for _, b := range bases {
		_ = filepath.WalkDir(b, func(dir string, d os.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil // unreadable, or a file: nothing to look into
			}
			if g.over || g.walk == 0 {
				g.over = true
				return filepath.SkipAll
			}
			g.walk--
			if rest == "" {
				out = append(out, g.take([]string{dir})...)
			} else {
				out = append(out, g.expand(filepath.Join(dir, rest))...)
			}
			return nil
		})
	}
	return out
}

// take returns as many of found as the limit still allows.
func (g *globber) take(found []string) []string {
	if len(found) > g.left {
		found, g.over = found[:g.left], true
	}
	g.left -= len(found)
	return found
}

func (r Rule) Read() bool    { return slices.Contains(r.Deny, "read") }
func (r Rule) Write() bool   { return slices.Contains(r.Deny, "write") }
func (r Rule) Enforce() bool { return r.Mode != Audit }

// Load reads the rules from a file.
func Load(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	return p, nil
}

// Parse reads the rules from YAML and checks them. Unknown keys are
// errors: a typo must not turn a rule off silently.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil && len(bytes.TrimSpace(data)) > 0 {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks the rules: a broken one must not be half applied.
func (p *Policy) Validate() error {
	names := map[string]bool{}
	for i, r := range p.Rules {
		if r.Name == "" {
			return fmt.Errorf("rule %d: no name", i+1)
		}
		if names[r.Name] {
			return fmt.Errorf("rule %q: the name is used twice", r.Name)
		}
		names[r.Name] = true
		if r.Unsupported != "" {
			continue
		}
		if len(r.Deny) == 0 {
			return fmt.Errorf("rule %q: deny is empty, want read, write or both", r.Name)
		}
		for _, d := range r.Deny {
			if d != "read" && d != "write" {
				return fmt.Errorf("rule %q: deny %q, want read or write", r.Name, d)
			}
		}
		if r.Mode != "" && r.Mode != Enforce && r.Mode != Audit {
			return fmt.Errorf("rule %q: mode %q, want %s or %s", r.Name, r.Mode, Enforce, Audit)
		}
		if len(r.Paths) == 0 {
			return fmt.Errorf("rule %q: no paths", r.Name)
		}
		for _, path := range r.Paths {
			if !filepath.IsAbs(path) {
				return fmt.Errorf("rule %q: %q is not an absolute path", r.Name, path)
			}
		}
	}
	return nil
}

// Name returns the name of the rule with the id ID gives it and its id at
// the collector; for a rule that is no longer in the policy, the id as text.
func (p *Policy) Name(id uint32) (string, uint64) {
	if p != nil && id >= 1 && int(id) <= len(p.Rules) {
		r := p.Rules[id-1]
		return r.Name, r.ID
	}
	return fmt.Sprintf("rule %d", id), 0
}

// ID is the id of rule i for the kernel: its place in the file, from 1.
func ID(i int) uint32 { return uint32(i + 1) }
