//go:build linux

package loader

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
)

const commLen = 16 // LEASH_COMM_LEN

// Track watches processes named one of names (as in /proc/<pid>/comm, at
// most 15 bytes) and all their descendants, each such process in its own
// session. Processes already running are found in /proc; new ones are
// picked up at exec.
func (o *Objects) Track(names []string) error {
	want := make(map[string]bool, len(names))
	for _, n := range names {
		if len(n) >= commLen {
			n = n[:commLen-1]
		}
		var key [commLen]byte
		copy(key[:], n)
		if err := o.process.TrackComms.Put(key, uint8(1)); err != nil {
			return fmt.Errorf("track %q: %w", n, err)
		}
		want[n] = true
	}

	t, err := readProcs()
	if err != nil {
		return err
	}
	for pid, p := range t.procs {
		// A wanted process under another one joins that one's session, as
		// at exec.
		if want[p.comm] && !t.hasAncestor(pid, want) {
			if _, err := o.join(t, pid, newSessionID()); err != nil {
				return err
			}
		}
	}
	return nil
}

// StartSession puts a running process and its descendants in a new session.
// A process already in a session keeps it, and so do its descendants.
// Returns the process's session and whether it is new.
func (o *Objects) StartSession(pid uint32) (uint64, bool, error) {
	t, err := readProcs()
	if err != nil {
		return 0, false, err
	}
	sid := newSessionID()
	got, err := o.join(t, pid, sid)
	return got, got == sid, err
}

// Adopt puts the descendants of pid that were forked before pid joined
// session sid into it; the ones forked later inherit it in the kernel.
// A process that forks during the scan may be missed.
func (o *Objects) Adopt(pid uint32, sid uint64) error {
	t, err := readProcs()
	if err != nil {
		return err
	}
	_, err = o.join(t, pid, sid)
	return err
}

// join puts pid and its descendants in session sid unless pid has a session
// already; then they get that one. Returns pid's session.
func (o *Objects) join(t procTree, pid uint32, sid uint64) (uint64, error) {
	err := o.process.Tracked.Update(pid, sid, ebpf.UpdateNoExist)
	if errors.Is(err, ebpf.ErrKeyExist) {
		err = o.process.Tracked.Lookup(pid, &sid)
	}
	if err != nil {
		return 0, fmt.Errorf("track pid %d: %w", pid, err)
	}

	queue := append([]uint32(nil), t.children[pid]...)
	for len(queue) > 0 {
		child := queue[0]
		queue = queue[1:]
		err := o.process.Tracked.Update(child, sid, ebpf.UpdateNoExist)
		if errors.Is(err, ebpf.ErrKeyExist) {
			continue // in a session of its own, and so are its descendants
		}
		if err != nil {
			return 0, fmt.Errorf("track pid %d: %w", child, err)
		}
		queue = append(queue, t.children[child]...)
	}
	return sid, nil
}

// newSessionID returns 63 random bits, never 0, like new_session_id in BPF.
func newSessionID() uint64 {
	var b [8]byte
	rand.Read(b[:])
	if id := binary.NativeEndian.Uint64(b[:]) >> 1; id != 0 {
		return id
	}
	return 1
}

type proc struct {
	comm string
	ppid uint32
}

// procTree is a snapshot of /proc.
type procTree struct {
	procs    map[uint32]proc
	children map[uint32][]uint32
}

func readProcs() (procTree, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return procTree{}, err
	}
	t := procTree{procs: map[uint32]proc{}, children: map[uint32][]uint32{}}
	for _, ent := range entries {
		pid, err := strconv.ParseUint(ent.Name(), 10, 32)
		if err != nil {
			continue
		}
		comm, ppid, err := readStat(ent.Name())
		if err != nil {
			continue // exited
		}
		t.procs[uint32(pid)] = proc{comm, ppid}
		t.children[ppid] = append(t.children[ppid], uint32(pid))
	}
	return t, nil
}

// hasAncestor reports whether a process above pid has a name in want.
func (t procTree) hasAncestor(pid uint32, want map[string]bool) bool {
	for seen := 0; seen < len(t.procs); seen++ {
		p, ok := t.procs[pid]
		if !ok || p.ppid == 0 {
			return false
		}
		parent, ok := t.procs[p.ppid]
		if !ok {
			return false
		}
		if want[parent.comm] {
			return true
		}
		pid = p.ppid
	}
	return false
}

// readStat returns comm and ppid from /proc/<pid>/stat. comm may contain
// spaces and parentheses, so it ends at the last ')'.
func readStat(pid string) (string, uint32, error) {
	data, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		return "", 0, err
	}
	open, end := bytes.IndexByte(data, '('), bytes.LastIndexByte(data, ')')
	if open < 0 || end < open {
		return "", 0, fmt.Errorf("parse /proc/%s/stat", pid)
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 2 {
		return "", 0, fmt.Errorf("parse /proc/%s/stat", pid)
	}
	ppid, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return "", 0, fmt.Errorf("parse /proc/%s/stat: %w", pid, err)
	}
	return string(data[open+1 : end]), uint32(ppid), nil
}
