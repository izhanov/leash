//go:build linux

package loader

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// SetScope says what to report about processes outside agent sessions
// (D25): file events in the directories dirs and below, or with host every
// file event and connect. leashd's own actions are left out. Process events
// come for the whole host in any scope.
//
// dirs are absolute paths as leashd sees them. Each is resolved to its
// inode now, so a directory that is removed and made again is watched only
// after the next call: call it again from time to time. It returns the
// paths that are not directories at the moment. Directories an earlier
// call or an earlier leashd watched and dirs does not name are dropped.
//
// The kernel compares inodes with the superblock's device, which stat(2)
// does not report for btrfs subvolumes and some overlayfs setups: a
// directory there is never matched.
func (o *Objects) SetScope(host bool, dirs []string) (missing []string, err error) {
	want := map[DirKey]bool{}
	for _, d := range dirs {
		if !filepath.IsAbs(d) {
			return nil, fmt.Errorf("watch %q: not an absolute path", d)
		}
		var st unix.Stat_t
		err := unix.Stat(d, &st)
		if errors.Is(err, os.ErrNotExist) || err == nil && st.Mode&unix.S_IFMT != unix.S_IFDIR {
			missing = append(missing, d)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("watch %q: %w", d, err)
		}
		k := DirKey{Ino: st.Ino, Dev: kernelDev(uint64(st.Dev))}
		if err := o.file.WatchedDirs.Put(k, uint8(1)); err != nil {
			return nil, fmt.Errorf("watch %q: %w", d, err)
		}
		want[k] = true
	}

	// The pid is the one the kernel knows only if leashd runs in the
	// host's pid namespace, which it needs to read /proc anyway.
	s := fileScopeSettings{Self: uint32(os.Getpid())}
	if host {
		s.Host = 1
	}
	if len(want) > 0 {
		s.Watching = 1
	}
	if err := o.file.Scope.Put(uint32(0), s); err != nil {
		return nil, fmt.Errorf("set scope: %w", err)
	}

	var (
		key   DirKey
		v     uint8
		stale []DirKey
	)
	it := o.file.WatchedDirs.Iterate()
	for it.Next(&key, &v) {
		if !want[key] {
			stale = append(stale, key)
		}
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("read watched directories: %w", err)
	}
	for _, k := range stale {
		if err := o.file.WatchedDirs.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, fmt.Errorf("unwatch inode %d: %w", k.Ino, err)
		}
	}
	return missing, nil
}

// kernelDev turns a dev_t from stat(2) into the kernel's own encoding,
// major << 20 | minor, which the BPF programs read from the superblock.
func kernelDev(dev uint64) uint32 {
	return unix.Major(dev)<<20 | unix.Minor(dev)
}
