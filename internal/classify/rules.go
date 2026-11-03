package classify

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

//go:embed profiles/*.yaml
var builtin embed.FS

// commonFile holds the rules for every session; every other file is an
// agent profile.
const commonFile = "common.yaml"

// Rules are the common rules and the agent profiles, as loaded.
type Rules struct {
	Sensitive []string `yaml:"sensitive"`
	System    struct {
		Read []string `yaml:"read"`
		Any  []string `yaml:"any"`
	} `yaml:"system"`
	Toolchain []string `yaml:"toolchain"`
	VCS       []string `yaml:"vcs"`

	Profiles []*Profile `yaml:"-"`
}

// Profile describes one agent: how to know its process, and what it does
// for itself rather than for the model.
type Profile struct {
	Agent    string   `yaml:"agent"`
	Comm     []string `yaml:"comm"`
	Internal struct {
		Paths []string `yaml:"paths"`
		Exec  []string `yaml:"exec"`
	} `yaml:"internal"`
	Private []string `yaml:"private"`
}

// Load reads the built-in rules, then the YAML files in dir, if any: a file
// there replaces the built-in one of the same name.
func Load(dir string) (*Rules, error) {
	files := map[string][]byte{}
	if err := readDir(builtin, "profiles", files); err != nil {
		return nil, err
	}
	if dir != "" {
		if err := readDir(os.DirFS(dir), ".", files); err != nil {
			return nil, err
		}
	}

	common, ok := files[commonFile]
	if !ok {
		return nil, fmt.Errorf("no %s", commonFile)
	}
	r := &Rules{}
	if err := decode(commonFile, common, r); err != nil {
		return nil, err
	}
	for name, b := range files {
		if name == commonFile {
			continue
		}
		p := &Profile{}
		if err := decode(name, b, p); err != nil {
			return nil, err
		}
		if p.Agent == "" || len(p.Comm) == 0 {
			return nil, fmt.Errorf("%s: agent and comm are required", name)
		}
		r.Profiles = append(r.Profiles, p)
	}
	return r, r.check()
}

func readDir(fsys fs.FS, dir string, files map[string][]byte) error {
	names, err := fs.Glob(fsys, path.Join(dir, "*.yaml"))
	if err != nil {
		return err
	}
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return err
		}
		files[path.Base(n)] = b
	}
	return nil
}

func decode(name string, b []byte, v any) error {
	d := yaml.NewDecoder(strings.NewReader(string(b)))
	d.KnownFields(true)
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// check compiles every pattern once, so a bad one fails at start.
func (r *Rules) check() error {
	lists := [][]string{r.Sensitive, r.System.Read, r.System.Any, r.Toolchain, r.VCS}
	for _, p := range r.Profiles {
		lists = append(lists, p.Internal.Paths, p.Private)
	}
	for _, l := range lists {
		for _, p := range l {
			if _, err := compileGlob(p, "/home", 0); err != nil {
				return err
			}
		}
	}
	return nil
}

// glob is a pattern split into path components. Unanchored ones start with
// ** and so still apply to a path that lost its leading components.
type glob struct {
	segs     []string
	anchored bool
	never    bool
}

// compileGlob expands ~ to home and {uid} to uid.
func compileGlob(p, home string, uid uint32) (glob, error) {
	switch {
	case strings.HasPrefix(p, "~/"):
		if home == "" {
			return glob{never: true}, nil // the user has no home
		}
		p = home + p[1:]
	case strings.HasPrefix(p, "/"), strings.HasPrefix(p, "**/"):
	default:
		return glob{}, fmt.Errorf("pattern %q: start it with /, ~/ or **/", p)
	}
	p = strings.ReplaceAll(p, "{uid}", strconv.FormatUint(uint64(uid), 10))
	p = filepath.Clean(p)
	g := glob{segs: split(p), anchored: !strings.HasPrefix(p, "**")}
	for _, s := range g.segs {
		if _, err := path.Match(s, ""); err != nil {
			return glob{}, fmt.Errorf("pattern %q: %w", p, err)
		}
	}
	return g, nil
}

// split turns an absolute path into its components; "/" has none.
func split(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func (g glob) match(segs []string, truncated bool) bool {
	if g.never || truncated && g.anchored {
		return false
	}
	return matchSegs(g.segs, segs)
}

func matchSegs(g, s []string) bool {
	for len(g) > 0 {
		if g[0] == "**" {
			for i := 0; i <= len(s); i++ {
				if matchSegs(g[1:], s[i:]) {
					return true
				}
			}
			return false
		}
		if len(s) == 0 {
			return false
		}
		if ok, _ := path.Match(g[0], s[0]); !ok {
			return false
		}
		g, s = g[1:], s[1:]
	}
	return len(s) == 0
}

type globs []glob

func compileGlobs(ps []string, home string, uid uint32) globs {
	gs := make(globs, 0, len(ps))
	for _, p := range ps {
		g, _ := compileGlob(p, home, uid) // checked at Load
		gs = append(gs, g)
	}
	return gs
}

func (gs globs) match(segs []string, truncated bool) bool {
	for _, g := range gs {
		if g.match(segs, truncated) {
			return true
		}
	}
	return false
}
