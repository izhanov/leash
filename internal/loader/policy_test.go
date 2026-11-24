//go:build linux

package loader

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Run as root: go test -exec sudo ./internal/loader
func TestSetPolicy(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	o, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()

	root := t.TempDir()
	secrets, later := filepath.Join(root, "demo", "secrets"), filepath.Join(root, "later")
	if err := os.MkdirAll(secrets, 0o755); err != nil {
		t.Fatal(err)
	}
	key := func(path string) DirKey {
		t.Helper()
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			t.Fatal(err)
		}
		return DirKey{Ino: st.Ino, Dev: kernelDev(uint64(st.Dev))}
	}
	rule := func(k DirKey) (filePolicyRule, bool) {
		t.Helper()
		var v filePolicyRule
		err := o.file.PolicyDirs.Lookup(k, &v)
		return v, err == nil
	}
	// A second name of a file under the rule, made before the rule.
	if err := os.WriteFile(filepath.Join(secrets, "token"), []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(secrets, "token"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	rules := []Rule{
		{ID: 1, Paths: []string{secrets, later}, Read: true, Write: true, Enforce: true},
		{ID: 2, Paths: []string{secrets}, Write: true},
	}

	missing, err := o.SetPolicy(rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 1 || missing[0] != later {
		t.Errorf("missing: %v, want %s", missing, later)
	}
	if v, ok := rule(key(filepath.Join(root, "alias"))); !ok || v.Id != 1 {
		t.Errorf("a file with a second name outside the rule's directory: %+v, %v; want rule 1 on the file", v, ok)
	}
	original := key(secrets)
	if v, ok := rule(original); !ok || v.Id != 1 || v.Deny != accessRead|accessWrite || v.Enforce != 1 {
		t.Errorf("rule on secrets: %+v, %v; want the first rule that names it", v, ok)
	}
	var conf filePolicyOpts
	if err := o.file.PolicyConf.Lookup(uint32(0), &conf); err != nil || conf.Active != 1 {
		t.Errorf("conf: %+v, %v", conf, err)
	}

	// The directory above is moved away and an empty one takes the place:
	// both the original and the new one are covered.
	moved := filepath.Join(root, "x")
	if err := os.Rename(filepath.Join(root, "demo"), moved); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(secrets, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := o.SetPolicy(rules); err != nil {
		t.Fatal(err)
	}
	if _, ok := rule(original); !ok {
		t.Error("the moved directory lost its rule")
	}
	if replacement := key(secrets); replacement == original {
		t.Fatal("the new directory has the inode of the moved one")
	} else if _, ok := rule(replacement); !ok {
		t.Error("the new directory at the path has no rule")
	}

	// Removed for real: its rule goes.
	if err := os.RemoveAll(moved); err != nil {
		t.Fatal(err)
	}
	if _, err := o.SetPolicy(rules); err != nil {
		t.Fatal(err)
	}
	if _, ok := rule(original); ok {
		t.Error("a removed directory kept its rule")
	}

	// Added at start, before the rules are known: what an earlier leashd
	// left stays, and protection is on.
	guarded := filepath.Join(root, "guarded")
	if err := os.Mkdir(guarded, 0o755); err != nil {
		t.Fatal(err)
	}
	o.Protect = true
	if _, err := o.AddPolicy([]Rule{{ID: 9, Paths: []string{guarded}, Read: true, Write: true, Enforce: true}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := rule(key(secrets)); !ok {
		t.Error("adding a rule dropped the ones in the kernel")
	}
	if v, ok := rule(key(guarded)); !ok || v.Id != 9 {
		t.Errorf("the added rule: %+v, %v", v, ok)
	}
	if err := o.file.PolicyConf.Lookup(uint32(0), &conf); err != nil || conf.Protect != 1 || conf.Active != 1 || conf.Self != uint32(os.Getpid()) {
		t.Errorf("conf after adding: %+v, %v", conf, err)
	}
	o.Protect = false

	// No rule names the path any more.
	current := key(secrets)
	if _, err := o.SetPolicy(nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := rule(current); ok {
		t.Error("rule left after the policy was emptied")
	}
	if err := o.file.PolicyConf.Lookup(uint32(0), &conf); err != nil || conf.Active != 0 {
		t.Errorf("conf after emptying: %+v, %v", conf, err)
	}
}
