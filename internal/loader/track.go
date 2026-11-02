//go:build linux

package loader

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const commLen = 16 // LEASH_COMM_LEN

// Track watches processes named one of names (as in /proc/<pid>/comm, at
// most 15 bytes) and all their descendants. Processes already running are
// found in /proc; new ones are picked up at exec.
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
	return o.seedTracked(want)
}

// seedTracked marks running processes with a wanted name and their
// descendants. A process that forks during the scan may be missed.
func (o *Objects) seedTracked(want map[string]bool) error {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	children := map[uint32][]uint32{}
	var queue []uint32
	for _, ent := range entries {
		pid, err := strconv.ParseUint(ent.Name(), 10, 32)
		if err != nil {
			continue
		}
		comm, ppid, err := readStat(ent.Name())
		if err != nil {
			continue // exited
		}
		children[ppid] = append(children[ppid], uint32(pid))
		if want[comm] {
			queue = append(queue, uint32(pid))
		}
	}

	seen := map[uint32]bool{}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if seen[pid] {
			continue
		}
		seen[pid] = true
		if err := o.process.Tracked.Put(pid, uint8(1)); err != nil {
			return fmt.Errorf("track pid %d: %w", pid, err)
		}
		queue = append(queue, children[pid]...)
	}
	return nil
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
