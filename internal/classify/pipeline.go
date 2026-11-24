package classify

import (
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/izhanov/leash/internal/sensor"
)

// summaryEvery is how often an Output reports what it hid.
const summaryEvery = 10 * time.Second

// Pipeline classifies events, folds them unless raw, and passes them to
// its outputs. It is safe for concurrent use.
type Pipeline struct {
	mu   sync.Mutex
	c    *Classifier
	f    *Folder // nil when raw
	outs []*Output

	lastSummary time.Time
}

// Output passes on the events of the classes it shows, every sensitive one,
// every one a policy rule had a say about, and the process events (exec, fork, exit) of all classes: they are few,
// and they show every command the agent ran. It counts the rest by session
// and class, and passes on the counts as summary events. When it shows
// only some classes, it drops events outside sessions.
type Output struct {
	show   map[string]bool // nil shows everything
	out    func(sensor.Event)
	hidden map[sensor.SessionID]map[string]int
}

// NewOutput passes events to out. show lists classes, or is empty for all
// of them.
func NewOutput(show []string, out func(sensor.Event)) (*Output, error) {
	o := &Output{out: out, hidden: map[sensor.SessionID]map[string]int{}}
	if len(show) > 0 {
		o.show = map[string]bool{}
		for _, s := range show {
			if !slices.Contains(Classes, s) {
				return nil, fmt.Errorf("unknown class %q, want one of %v", s, Classes)
			}
			o.show[s] = true
		}
	}
	return o, nil
}

func NewPipeline(rules *Rules, raw bool, outs ...*Output) *Pipeline {
	p := &Pipeline{c: New(rules, nil), outs: outs, lastSummary: time.Now()}
	if !raw {
		p.f = NewFolder(p.c, p.pass)
	}
	return p
}

// Seed passes procs to the classifier; nothing reaches the outputs.
func (p *Pipeline) Seed(procs []Proc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.c.Seed(procs)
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
	for _, o := range p.outs {
		o.pass(ev)
	}
}

func (p *Pipeline) summarize(now time.Time) {
	p.lastSummary = now
	for _, o := range p.outs {
		o.summarize(now)
	}
}

func (o *Output) pass(ev sensor.Event) {
	if o.show != nil && ev.Session == 0 {
		return
	}
	if o.show == nil || o.show[ev.Class] || ev.Sensitive || ev.Exec != nil || ev.Fork != nil || ev.Exit != nil ||
		ev.File != nil && ev.File.Policy != nil {
		o.out(ev)
		return
	}
	n := 1
	if ev.File != nil && ev.File.Folded > 0 {
		n = ev.File.Folded
	}
	h := o.hidden[ev.Session]
	if h == nil {
		h = map[string]int{}
		o.hidden[ev.Session] = h
	}
	h[ev.Class] += n
}

func (o *Output) summarize(now time.Time) {
	for _, s := range slices.Sorted(maps.Keys(o.hidden)) {
		o.out(sensor.Event{
			Time:    now,
			Type:    "summary",
			Session: s,
			Summary: &sensor.Summary{Hidden: o.hidden[s]},
		})
	}
	clear(o.hidden)
}
