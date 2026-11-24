package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	p, err := Parse([]byte(`
rules:
  - name: secrets
    deny: [read, write]
    paths: [/home/dev/.ssh, /srv/app/.env]
  - name: no-writes
    deny: [write]
    mode: audit
    paths: [/etc]
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 2 {
		t.Fatalf("got %d rules", len(p.Rules))
	}
	s, w := p.Rules[0], p.Rules[1]
	if !s.Read() || !s.Write() || !s.Enforce() {
		t.Errorf("secrets: %+v", s)
	}
	if w.Read() || !w.Write() || w.Enforce() {
		t.Errorf("no-writes: %+v", w)
	}
	if got, _ := p.Name(ID(1)); got != "no-writes" {
		t.Errorf("name of rule 2: %q", got)
	}
	if got, _ := p.Name(9); got != "rule 9" {
		t.Errorf("name of a rule that is gone: %q", got)
	}

	if p, err := Parse(nil); err != nil || len(p.Rules) != 0 {
		t.Errorf("empty file: %v, %v", p, err)
	}
}

func TestParseErrors(t *testing.T) {
	for want, src := range map[string]string{
		"no name":         "rules: [{deny: [read], paths: [/a]}]",
		"used twice":      "rules: [{name: a, deny: [read], paths: [/a]}, {name: a, deny: [read], paths: [/b]}]",
		"deny is empty":   "rules: [{name: a, paths: [/a]}]",
		`deny "exec"`:     "rules: [{name: a, deny: [exec], paths: [/a]}]",
		`mode "block"`:    "rules: [{name: a, deny: [read], mode: block, paths: [/a]}]",
		"no paths":        "rules: [{name: a, deny: [read]}]",
		"not an absolute": "rules: [{name: a, deny: [read], paths: [~/x]}]",
		"field path not":  "rules: [{name: a, deny: [read], path: [/a]}]",
	} {
		if _, err := Parse([]byte(src)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want an error with %q", src, err, want)
		}
	}
}

func TestResolve(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"1000", "1001"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r := Rule{Paths: []string{"/not/there", filepath.Join(dir, "*"), filepath.Join(dir, "none-*")}}
	want := []string{"/not/there", filepath.Join(dir, "1000"), filepath.Join(dir, "1001")}
	got, unmatched, over := r.Resolve()
	if len(over) != 0 {
		t.Errorf("over: %v", over)
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if !slices.Equal(unmatched, []string{filepath.Join(dir, "none-*")}) {
		t.Errorf("unmatched: %v", unmatched)
	}
}

func TestResolveGlobstar(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"top.rb", "top.txt", "lib/a.rb", "lib/models/b.rb", "lib/models/deep/c.rb", "test/d.rb", "test/e.txt"} {
		p := filepath.Join(dir, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A link to a directory is not followed: it would loop.
	if err := os.Symlink(dir, filepath.Join(dir, "lib", "loop")); err != nil {
		t.Fatal(err)
	}
	rel := func(paths []string) []string {
		out := make([]string, len(paths))
		for i, p := range paths {
			out[i], _ = filepath.Rel(dir, p)
		}
		return out
	}

	for pattern, want := range map[string][]string{
		// Any number of directories, none too.
		"**/*.rb":           {"lib/a.rb", "lib/models/b.rb", "lib/models/deep/c.rb", "test/d.rb", "top.rb"},
		"lib/**/*.rb":       {"lib/a.rb", "lib/models/b.rb", "lib/models/deep/c.rb"},
		"**/models/*.rb":    {"lib/models/b.rb"},
		"lib/**":            {"lib", "lib/models", "lib/models/deep"},
		"*/**/c.rb":         {"lib/models/deep/c.rb"},
		"**/models/**/*.rb": {"lib/models/b.rb", "lib/models/deep/c.rb"},
	} {
		got, unmatched, over := Rule{Paths: []string{filepath.Join(dir, pattern)}}.Resolve()
		if !slices.Equal(rel(got), want) || len(unmatched) != 0 || len(over) != 0 {
			t.Errorf("%s: got %v (unmatched %v, over %v), want %v", pattern, rel(got), unmatched, over, want)
		}
	}

	_, unmatched, _ := Rule{Paths: []string{filepath.Join(dir, "**/*.py")}}.Resolve()
	if len(unmatched) != 1 {
		t.Errorf("a pattern that matches nothing: unmatched %v", unmatched)
	}
}

func TestResolveLimit(t *testing.T) {
	dir := t.TempDir()
	for i := range MaxMatches + 5 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d.rb", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, pattern := range []string{"*.rb", "**/*.rb"} {
		got, _, over := Rule{Paths: []string{filepath.Join(dir, pattern)}}.Resolve()
		if len(got) != MaxMatches || len(over) != 1 {
			t.Errorf("%s: %d paths, over %v; want %d and the pattern", pattern, len(got), over, MaxMatches)
		}
	}
}
