package policy

import (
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
	got, unmatched := r.Resolve()
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if !slices.Equal(unmatched, []string{filepath.Join(dir, "none-*")}) {
		t.Errorf("unmatched: %v", unmatched)
	}
}
