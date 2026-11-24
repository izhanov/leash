package classify

import (
	"slices"
	"strings"
	"time"

	"github.com/izhanov/leash/internal/sensor"
)

const (
	// forkHold is how long a fork waits for its child to exec.
	forkHold = 500 * time.Millisecond
	// writeHold is how long a created file waits to be renamed over another.
	writeHold = 2 * time.Second
	// A scan ends when its process opens no directory for scanIdle, or
	// after scanHold, and takes at least scanMin directories.
	scanIdle = 300 * time.Millisecond
	scanHold = 2 * time.Second
	scanMin  = 4
)

// Folder holds file events for a moment to fold runs of them into one:
//
//   - a process that creates a file and renames it over another writes the
//     other: editors, sed -i, package managers and agents save files so;
//   - a process that opens directory after directory scans them: find, rg,
//     ls -R, git status;
//   - a fork whose child execs says nothing the exec does not: the exec has
//     the parent in ppid. A fork stays when the child runs without exec, as
//     subshells do. What the child does before exec, such as opening files
//     for redirection, waits with its fork.
//
// Held events come out after later ones, with the times of the raw events;
// exec, exit and connect of a process wait for what it holds. A Folder is
// not safe for concurrent use.
type Folder struct {
	c    *Classifier
	emit func(sensor.Event)

	writes map[writeKey]*held
	scans  map[scanKey]*held
	forks  map[uint32]*held // by child: the fork, then what the child did
}

type writeKey struct {
	pid  uint32
	path string
}

// scanKey keeps a scan within one class, so that it hides no more than its
// directories would.
type scanKey struct {
	pid   uint32
	class string
}

type held struct {
	evs         []sensor.Event
	since, last time.Time
}

// NewFolder passes events to emit, folded; c classifies the folded ones.
func NewFolder(c *Classifier, emit func(sensor.Event)) *Folder {
	return &Folder{
		c:      c,
		emit:   emit,
		writes: map[writeKey]*held{},
		scans:  map[scanKey]*held{},
		forks:  map[uint32]*held{},
	}
}

// Push takes a classified event that arrived at now.
func (f *Folder) Push(ev sensor.Event, now time.Time) {
	if fk := f.forks[ev.PID]; fk != nil {
		if ev.Type != "exec" && ev.Type != "exit" {
			fk.evs = append(fk.evs, ev)
			return
		}
		delete(f.forks, ev.PID)
		evs := fk.evs
		if ev.Type == "exec" {
			evs = evs[1:]
		}
		for _, e := range evs {
			f.emit(e)
		}
	}
	fl := ev.File
	if fl == nil {
		switch ev.Type {
		case "fork":
			f.forks[ev.Fork.ChildPID] = &held{evs: []sensor.Event{ev}, since: now}
		default:
			f.release(func(pid uint32) bool { return pid == ev.PID })
			f.emit(ev)
		}
		return
	}

	// What a rule had a say about is never folded away.
	if fl.Policy != nil {
		f.emit(ev)
		return
	}

	wk := writeKey{ev.PID, fl.Path}
	if w := f.writes[wk]; w != nil {
		if fl.Op == "rename" && renameOver(fl) {
			delete(f.writes, wk)
			f.emit(f.write(w.evs, ev))
			return
		}
		w.evs = append(w.evs, ev)
		return
	}
	if fl.Op == "open" && fl.Error == "" && slices.Contains(fl.Flags, "O_CREAT") && !fl.PathTruncated {
		f.writes[wk] = &held{evs: []sensor.Event{ev}, since: now}
		return
	}

	if fl.Op == "open" && fl.Error == "" && slices.Contains(fl.Flags, "O_DIRECTORY") && !fl.PathTruncated && !ev.Sensitive {
		sk := scanKey{ev.PID, ev.Class}
		s := f.scans[sk]
		if s == nil {
			s = &held{since: now}
			f.scans[sk] = s
		}
		s.evs = append(s.evs, ev)
		s.last = now
		return
	}
	f.emit(ev)
}

// renameOver means a plain rename: not an exchange of two files.
func renameOver(fl *sensor.File) bool {
	return fl.Target != "" && !fl.TargetTruncated &&
		!slices.Contains(fl.Flags, "RENAME_EXCHANGE") && !slices.Contains(fl.Flags, "RENAME_WHITEOUT")
}

// write folds the events on a temporary file and its rename into a write of
// the rename's target.
func (f *Folder) write(evs []sensor.Event, rename sensor.Event) sensor.Event {
	fl := rename.File
	w := rename
	w.File = &sensor.File{
		Op:     "write",
		Path:   fl.Target,
		Via:    fl.Path,
		Dev:    fl.Dev,
		Ino:    fl.Ino,
		Folded: len(evs) + 1,
	}
	f.c.Classify(&w)
	for _, e := range evs {
		w.Sensitive = w.Sensitive || e.Sensitive
	}
	return w
}

// Tick releases what has waited long enough.
func (f *Folder) Tick(now time.Time) {
	var out []*held
	for k, w := range f.writes {
		if now.Sub(w.since) >= writeHold {
			delete(f.writes, k)
			out = append(out, w)
		}
	}
	for k, s := range f.scans {
		if now.Sub(s.last) >= scanIdle || now.Sub(s.since) >= scanHold {
			delete(f.scans, k)
			out = append(out, f.scan(s))
		}
	}
	for k, fk := range f.forks {
		if now.Sub(fk.since) >= forkHold {
			delete(f.forks, k)
			out = append(out, fk)
		}
	}
	f.emitHeld(out)
}

// Flush releases everything held.
func (f *Folder) Flush() {
	f.release(func(uint32) bool { return true })
}

// release lets out what processes picked by pick hold.
func (f *Folder) release(pick func(pid uint32) bool) {
	var out []*held
	for k, fk := range f.forks {
		if pick(fk.evs[0].PID) {
			delete(f.forks, k)
			out = append(out, fk)
		}
	}
	for k, w := range f.writes {
		if pick(k.pid) {
			delete(f.writes, k)
			out = append(out, w)
		}
	}
	for k, s := range f.scans {
		if pick(k.pid) {
			delete(f.scans, k)
			out = append(out, f.scan(s))
		}
	}
	f.emitHeld(out)
}

// scan folds the directory opens of s into one event, if there are enough.
func (f *Folder) scan(s *held) *held {
	if len(s.evs) < scanMin {
		return s
	}
	first := s.evs[0]
	paths := make([]string, len(s.evs))
	for i, e := range s.evs {
		paths[i] = e.File.Path
	}
	ev := first
	ev.File = &sensor.File{
		Op:     "scan",
		Path:   commonDir(paths),
		Dev:    first.File.Dev,
		Folded: len(s.evs),
	}
	return &held{evs: []sensor.Event{ev}}
}

// emitHeld emits held events in the order they happened.
func (f *Folder) emitHeld(hs []*held) {
	var evs []sensor.Event
	for _, h := range hs {
		evs = append(evs, h.evs...)
	}
	slices.SortStableFunc(evs, func(a, b sensor.Event) int { return a.Time.Compare(b.Time) })
	for _, e := range evs {
		f.emit(e)
	}
}

// commonDir is the longest directory path every path starts with.
func commonDir(paths []string) string {
	common := split(paths[0])
	for _, p := range paths[1:] {
		segs := split(p)
		n := 0
		for n < len(common) && n < len(segs) && common[n] == segs[n] {
			n++
		}
		common = common[:n]
	}
	return "/" + strings.Join(common, "/")
}
