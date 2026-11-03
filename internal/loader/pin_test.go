//go:build linux

package loader

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Run as root: go test -exec sudo ./internal/loader
func TestPin(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := fmt.Sprintf("/sys/fs/bpf/leash-test-%d", os.Getpid())
	t.Cleanup(func() { os.RemoveAll(dir) })

	// A map pinned by an older version with another layout.
	if err := os.MkdirAll(filepath.Join(dir, "maps"), 0o700); err != nil {
		t.Fatal(err)
	}
	stale, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := stale.Pin(filepath.Join(dir, "maps", "track_comms")); err != nil {
		t.Fatal(err)
	}
	stale.Close()

	first, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.Restored {
		t.Error("first load: restored")
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("second leashd on the same pins: no error")
	}
	const pid, sid = uint32(4_000_000), uint64(42)
	if err := first.process.Tracked.Put(pid, sid); err != nil {
		t.Fatal(err)
	}
	oldIDs := linkIDs(t, first.links)
	first.Close()

	// The hooks outlive the process that attached them.
	for _, id := range oldIDs {
		l, err := link.NewFromID(id)
		if err != nil {
			t.Fatalf("link %d after close: %v", id, err)
		}
		l.Close()
	}

	second, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Restored {
		t.Error("second load: not restored")
	}
	var got uint64
	if err := second.process.Tracked.Lookup(pid, &got); err != nil || got != sid {
		t.Errorf("tracked after restart: %d, %v; want %d", got, err, sid)
	}
	// The new links took the pins and the old ones detached.
	for _, id := range oldIDs {
		if l, err := link.NewFromID(id); err == nil {
			l.Close()
			t.Errorf("old link %d still attached", id)
		}
	}
	newIDs := linkIDs(t, second.links)
	second.Close()

	if err := Unpin(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s after unpin: %v", dir, err)
	}
	for _, id := range newIDs {
		if l, err := link.NewFromID(id); err == nil {
			l.Close()
			t.Errorf("link %d attached after unpin", id)
		}
	}
}

func linkIDs(t *testing.T, links []link.Link) []link.ID {
	t.Helper()
	var ids []link.ID
	for _, l := range links {
		info, err := l.Info()
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, info.ID)
	}
	return ids
}
