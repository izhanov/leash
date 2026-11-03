package classify

import (
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/izhanov/leash/internal/sensor"
)

// summaryEvery is how often a Pipeline reports what it hid.
const summaryEvery = 10 * time.Second

// Pipeline classifies events, folds them unless raw, and passes on those
// of the classes it shows and every sensitive one. It counts the rest by
// session and class, and passes on the counts as summary events. When it
// shows only some classes, it drops events outside sessions. It is safe for
// concurrent use.
type Pipeline struct {
	mu   sync.Mutex
	c    *Classifier
	f    *Folder         // nil when raw
	show map[string]bool // nil shows everything
	out  func(sensor.Event)

	hidden      map[sensor.SessionID]map[string]int
	lastSummary time.Time
}

// NewPipeline passes events to out. show lists classes, or is empty for
// all of them.
func NewPipeline(rules *Rules, raw bool, show []string, out func(sensor.Event)) (*Pipeline, error) {
	p := &Pipeline{
		c:           New(rules, nil),
		out:         out,
		hidden:      map[sensor.SessionID]map[string]int{},
		lastSummary: time.Now(),
	}
	if !raw {
		p.f = NewFolder(p.c, p.pass)
	}
	if len(show) > 0 {
		p.show = map[string]bool{}
		for _, s := range show {
			if !slices.Contains(Classes, s) {
				return nil, fmt.Errorf("unknown class %q, want one of %v", s, Classes)
			}
			p.show[s] = true
		}
	}
	return p, nil
}

func (p *Pipeline) Push(ev sensor.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.c.Classify(&ev)
	if p.f == nil {
		p.pass(ev)
		return
	}
	p.f.Push(ev, time.Now())
}

// Tick releases held events that waited long enough, and reports hidden
// ones every summaryEvery. Call it a few times a second.
func (p *Pipeline) Tick() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.f != nil {
		p.f.Tick(now)
	}
	if now.Sub(p.lastSummary) >= summaryEvery {
		p.summarize(now)
	}
}

// Close releases everything held and reports what was hidden.
func (p *Pipeline) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.f != nil {
		p.f.Flush()
	}
	p.summarize(time.Now())
}

func (p *Pipeline) pass(ev sensor.Event) {
	if p.show != nil && ev.Session == 0 {
		return
	}
	if p.show == nil || p.show[ev.Class] || ev.Sensitive {
		p.out(ev)
		return
	}
	n := 1
	if ev.File != nil && ev.File.Folded > 0 {
		n = ev.File.Folded
	}
	h := p.hidden[ev.Session]
	if h == nil {
		h = map[string]int{}
		p.hidden[ev.Session] = h
	}
	h[ev.Class] += n
}

func (p *Pipeline) summarize(now time.Time) {
	p.lastSummary = now
	for _, s := range slices.Sorted(maps.Keys(p.hidden)) {
		p.out(sensor.Event{
			Time:    now,
			Type:    "summary",
			Session: s,
			Summary: &sensor.Summary{Hidden: p.hidden[s]},
		})
	}
	clear(p.hidden)
}
