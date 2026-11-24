//go:build linux

package loader

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// ErrBusy means another leashd holds the pin directory.
var ErrBusy = errors.New("another leashd uses it")

// pinnedMaps are the maps whose state outlives leashd. The per-CPU buffers
// are scratch space and start empty each time.
var pinnedMaps = []string{
	"events", "drops", "tracked", "track_comms", "exit_reported",
	"opens_seen", "llm_endpoints", "scope", "watched_dirs",
	"policy_dirs", "policy_conf",
}

// pins is a bpffs directory with the hooks in links/ and the maps in maps/,
// locked by one leashd at a time. bpffs refuses dots in names.
type pins struct {
	dir   string
	maps  string
	links string
	lock  *os.File
}

func openPins(dir string) (*pins, error) {
	p := &pins{dir: dir, maps: filepath.Join(dir, "maps"), links: filepath.Join(dir, "links")}
	for _, d := range []string{p.dir, p.maps, p.links} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("pin: %w", err)
		}
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil {
		return nil, fmt.Errorf("pin: %w", err)
	}
	if fs.Type != unix.BPF_FS_MAGIC {
		return nil, fmt.Errorf("pin: %s is not on bpffs; mount it with: mount -t bpf bpf /sys/fs/bpf", dir)
	}
	lock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}
	p.lock = lock
	return p, nil
}

// lockDir takes the lock of a pin directory, which leashd holds while it
// runs.
func lockDir(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("pin: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("pin %s: %w", dir, ErrBusy)
		}
		return nil, fmt.Errorf("pin: lock %s: %w", dir, err)
	}
	return f, nil
}

// prepare marks the maps of spec to pin, except the ones replaced by maps
// of another object. A pinned map whose layout changed in this version is
// unpinned, so a new one replaces it: its state is lost.
func (p *pins) prepare(spec *ebpf.CollectionSpec, replaced map[string]*ebpf.Map) error {
	if p == nil {
		return nil
	}
	for name, ms := range spec.Maps {
		if _, ok := replaced[name]; ok || !slices.Contains(pinnedMaps, name) {
			continue
		}
		ms.Pinning = ebpf.PinByName
		path := filepath.Join(p.maps, name)
		m, err := ebpf.LoadPinnedMap(path, nil)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("open pinned map %s: %w", name, err)
		}
		err = ms.Compatible(m)
		m.Close()
		if err != nil {
			slog.Warn("pinned map changed layout, starting it empty", "map", name, "err", err)
			if err := os.Remove(path); err != nil {
				return fmt.Errorf("unpin map %s: %w", name, err)
			}
		}
	}
	return nil
}

// replaceLinks pins links, attached to the hooks names, in place of the
// pinned ones. The old link of a hook detaches as the new one, already
// attached, takes its pin, so the hook is never left without a program.
// Pins of hooks not in names are removed. Reports whether there were old
// links.
func (p *pins) replaceLinks(names []string, links []link.Link) (bool, error) {
	old, err := os.ReadDir(p.links)
	if err != nil {
		return false, fmt.Errorf("pin: %w", err)
	}
	for i, l := range links {
		path := filepath.Join(p.links, names[i])
		tmp := path + "_new"
		os.Remove(tmp) // left by a leashd killed here
		if err := l.Pin(tmp); err != nil {
			return false, fmt.Errorf("pin %s: %w", names[i], err)
		}
		if err := os.Rename(tmp, path); err != nil {
			return false, fmt.Errorf("pin %s: %w", names[i], err)
		}
	}
	restored := false
	for _, e := range old {
		if slices.Contains(names, e.Name()) {
			restored = true
			continue
		}
		if err := os.Remove(filepath.Join(p.links, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("unpin %s: %w", e.Name(), err)
		}
	}
	return restored, nil
}

func (p *pins) close() error {
	return p.lock.Close()
}

// Unpin removes the pinned hooks and maps in dir, which detaches the hooks.
// It fails while a leashd uses dir.
func Unpin(dir string) error {
	lock, err := lockDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	return os.RemoveAll(dir)
}
