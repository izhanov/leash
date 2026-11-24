//go:build linux

package loader

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// Run as root: go test -exec sudo ./internal/loader
func TestSetScope(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	o, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()

	root := t.TempDir()
	a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
	file, gone := filepath.Join(root, "file"), filepath.Join(root, "gone")
	for _, d := range []string{a, b} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	key := func(dir string) DirKey {
		t.Helper()
		var st unix.Stat_t
		if err := unix.Stat(dir, &st); err != nil {
			t.Fatal(err)
		}
		return DirKey{Ino: st.Ino, Dev: kernelDev(uint64(st.Dev))}
	}
	watched := func() []DirKey {
		t.Helper()
		var (
			k    DirKey
			v    uint8
			keys []DirKey
		)
		it := o.file.WatchedDirs.Iterate()
		for it.Next(&k, &v) {
			keys = append(keys, k)
		}
		if err := it.Err(); err != nil {
			t.Fatal(err)
		}
		return keys
	}
	settings := func() fileScopeSettings {
		t.Helper()
		var s fileScopeSettings
		if err := o.file.Scope.Lookup(uint32(0), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	missing, err := o.SetScope(false, []string{a, b, file, gone})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{file, gone}; !slices.Equal(missing, want) {
		t.Errorf("missing: %v, want %v", missing, want)
	}
	if got := watched(); len(got) != 2 || !slices.Contains(got, key(a)) || !slices.Contains(got, key(b)) {
		t.Errorf("watched: %v, want %v and %v", got, key(a), key(b))
	}
	if s := settings(); s.Host != 0 || s.Watching != 1 || s.Self != uint32(os.Getpid()) {
		t.Errorf("settings: %+v", s)
	}

	// A directory made again is another inode; one no longer named goes.
	if err := os.Mkdir(gone, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := o.SetScope(false, []string{gone}); err != nil {
		t.Fatal(err)
	}
	if got := watched(); !slices.Equal(got, []DirKey{key(gone)}) {
		t.Errorf("watched: %v, want %v", got, key(gone))
	}

	if _, err := o.SetScope(true, nil); err != nil {
		t.Fatal(err)
	}
	if got := watched(); len(got) != 0 {
		t.Errorf("watched: %v, want none", got)
	}
	if s := settings(); s.Host != 1 || s.Watching != 0 {
		t.Errorf("settings: %+v", s)
	}

	if _, err := o.SetScope(false, []string{"relative"}); err == nil {
		t.Error("relative path: no error")
	}
}
