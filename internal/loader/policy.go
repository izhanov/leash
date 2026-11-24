//go:build linux

package loader

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Rule denies the processes of agent sessions reading or writing some
// directories and files.
type Rule struct {
	// ID comes back in the events the rule has a say about; not 0.
	ID uint32
	// Paths are absolute, as leashd sees them. A directory covers
	// everything below it.
	Paths       []string
	Read, Write bool
	// Enforce stops the action; without it the rule only marks events.
	Enforce bool
}

// SetPolicy replaces the rules in the kernel with rules. Paths are resolved
// to inodes now, so one that is removed and made again is covered only
// after the next call: call it again from time to time. It returns the
// paths that do not exist at the moment. Where a path is named by several
// rules, the first one that denies anything there wins.
//
// What a path named at an earlier call stays covered for as long as a rule
// names the path and the file or directory exists, wherever it is moved:
// else an agent could rename the directory above a protected one, make an
// empty one in its place for the rule to move to, and read the original.
// leashd keeps such files open to tell, so this holds until it restarts.
//
// The rules outlive leashd when pinned (D23), with the enforcer. The same
// limits apply as in SetScope: the kernel walks up one filesystem, and
// stat(2) must report the superblock's device.
func (o *Objects) SetPolicy(rules []Rule) (missing []string, err error) {
	return o.setPolicy(rules, false)
}

// AddPolicy writes rules next to the ones in the kernel, which an earlier
// leashd left there, and turns Protect on if set: what must hold from the
// first moment, before the rules are known. The next SetPolicy drops what
// it does not name.
func (o *Objects) AddPolicy(rules []Rule) (missing []string, err error) {
	return o.setPolicy(rules, true)
}

func (o *Objects) setPolicy(rules []Rule, keep bool) (missing []string, err error) {
	want := map[DirKey]filePolicyRule{}
	byPath := map[string]filePolicyRule{}
	if o.held == nil {
		o.held = map[DirKey]*heldPath{}
	}
	for _, r := range rules {
		if r.ID == 0 {
			return nil, fmt.Errorf("policy: a rule without an id")
		}
		v := filePolicyRule{Id: r.ID}
		if r.Read {
			v.Deny |= accessRead
		}
		if r.Write {
			v.Deny |= accessWrite
		}
		if r.Enforce {
			v.Enforce = 1
		}
		if v.Deny == 0 {
			continue
		}
		for _, p := range r.Paths {
			if !filepath.IsAbs(p) {
				return nil, fmt.Errorf("policy: %q is not an absolute path", p)
			}
			if _, ok := byPath[p]; !ok {
				byPath[p] = v
			}
			// O_PATH takes no permission on the file and reads nothing.
			fd, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
			if errors.Is(err, os.ErrNotExist) {
				missing = append(missing, p)
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("policy: %q: %w", p, err)
			}
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				unix.Close(fd)
				return nil, fmt.Errorf("policy: %q: %w", p, err)
			}
			k := DirKey{Ino: st.Ino, Dev: kernelDev(uint64(st.Dev))}
			if _, ok := want[k]; !ok {
				want[k] = v
			}
			if _, ok := o.held[k]; ok {
				unix.Close(fd)
			} else {
				o.held[k] = &heldPath{fd: fd, path: p}
			}
		}
	}
	// Files with a second name: by a name outside the rule's directory
	// the walk up from the file would never meet the rule.
	for k, p := range o.hardLinks(byPath) {
		if _, ok := want[k]; !ok {
			want[k] = byPath[p]
		}
	}
	// What earlier calls found at a path a rule still names, and that
	// still exists: moved away, but not free.
	for k, h := range o.held {
		if _, ok := want[k]; ok {
			continue
		}
		var st unix.Stat_t
		v, named := byPath[h.path]
		if !named || unix.Fstat(h.fd, &st) != nil || st.Nlink == 0 {
			unix.Close(h.fd)
			delete(o.held, k)
			continue
		}
		want[k] = v
	}

	for k, v := range want {
		if err := o.file.PolicyDirs.Put(k, v); err != nil {
			return nil, fmt.Errorf("policy: write rule %d: %w", v.Id, err)
		}
	}
	// The pid is the one the kernel knows: see SetScope.
	conf := filePolicyOpts{Enforcer: enforcerKill, Self: uint32(os.Getpid())}
	if o.Protect {
		conf.Protect = 1
	}
	if o.Enforcer == EnforcerLSM {
		conf.Enforcer = enforcerLSM
	}
	// With keep there may be rules in the map that are not in want: the
	// walk for nothing costs less than a rule left off.
	if len(want) > 0 || keep {
		conf.Active = 1
	}
	if err := o.file.PolicyConf.Put(uint32(0), conf); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if keep {
		return missing, nil
	}

	var (
		key   DirKey
		v     filePolicyRule
		stale []DirKey
	)
	it := o.file.PolicyDirs.Iterate()
	for it.Next(&key, &v) {
		if _, ok := want[key]; !ok {
			stale = append(stale, key)
		}
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("policy: read rules: %w", err)
	}
	for _, k := range stale {
		if err := o.file.PolicyDirs.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, fmt.Errorf("policy: drop the rule on inode %d: %w", k.Ino, err)
		}
	}
	return missing, nil
}

// How often the directories under rules are searched for files with more
// than one name, and how much of them at most: a rule on / must not have
// leashd read the whole disk every few seconds.
const (
	linkScanEvery = 30 * time.Second
	linkScanFiles = 200_000
	linkScanKeep  = 1024
)

// hardLinks returns the regular files under the rule paths that have more
// than one name, with the rule path each is under. A process cannot give a
// file under a rule a new name, but one made before the rule, or by a
// process outside sessions, would let it be read by that name. Found by a
// search that runs when the paths change and every linkScanEvery, so such
// a link is covered that long after it is made.
func (o *Objects) hardLinks(byPath map[string]filePolicyRule) map[DirKey]string {
	paths := make([]string, 0, len(byPath))
	for p := range byPath {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	set := strings.Join(paths, "\x00")
	if set == o.linkedFor && time.Since(o.linkedScan) < linkScanEvery {
		return o.linked
	}
	found := map[DirKey]string{}
	seen := 0
	for _, p := range paths {
		filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // gone meanwhile, or not ours to read: the rest still counts
			}
			if seen++; seen > linkScanFiles || len(found) >= linkScanKeep {
				return filepath.SkipAll
			}
			if !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
				found[DirKey{Ino: st.Ino, Dev: kernelDev(uint64(st.Dev))}] = p
			}
			return nil
		})
	}
	if seen > linkScanFiles || len(found) >= linkScanKeep {
		slog.Warn("policy: too many files under the rules to look at each for a second name; some hard links may stay readable",
			"looked_at", min(seen, linkScanFiles), "kept", len(found))
	}
	o.linked, o.linkedScan, o.linkedFor = found, time.Now(), set
	return found
}

// heldPath is a file or directory a rule covers, kept open so that it can
// be told whether it still exists after it is moved, and so that its inode
// number is not given to another file meanwhile.
type heldPath struct {
	fd   int
	path string // the rule path it was found at
}

// From bpf/common.h.
const (
	accessRead  = 1
	accessWrite = 2

	enforcerLSM  = 1
	enforcerKill = 2
)
