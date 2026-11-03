//go:build linux

package detect

import (
	"maps"
	"slices"
	"sync"
)

// maxEndpoints bounds the registry: endpoints found in environments are
// never removed.
const maxEndpoints = 256

// Registry numbers endpoints for the LLMEndpoints map and for events, and
// keeps the users each one applies to. It only grows, so an id names the
// same endpoint for as long as leashd runs, even while endpoints are added
// from process environments.
type Registry struct {
	mu      sync.RWMutex
	entries []entry
	ids     map[Endpoint]uint32
}

type entry struct {
	ep   Endpoint
	uids map[uint32]bool
}

// Scoped is an endpoint with its id and the users it applies to.
type Scoped struct {
	ID       uint32
	Endpoint Endpoint
	UIDs     []uint32
}

// NewRegistry registers endpoints for every user.
func NewRegistry(endpoints []Endpoint) *Registry {
	r := &Registry{ids: map[Endpoint]uint32{}}
	for _, ep := range endpoints {
		r.Add(ep, AnyUID)
	}
	return r
}

// Add registers ep for uid and returns its id, 1 or more, and whether this
// is new: a new endpoint, or a new user for one not already for everyone.
// The id is 0 if the registry is full.
func (r *Registry) Add(ep Endpoint, uid uint32) (uint32, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id, ok := r.ids[ep]; ok {
		e := r.entries[id-1]
		if e.uids[AnyUID] || e.uids[uid] {
			return id, false
		}
		e.uids[uid] = true
		return id, true
	}
	if len(r.entries) == maxEndpoints {
		return 0, false
	}
	r.entries = append(r.entries, entry{ep, map[uint32]bool{uid: true}})
	id := uint32(len(r.entries))
	r.ids[ep] = id
	return id, true
}

// Name returns the endpoint with id as host:port, or "" for an unknown id.
func (r *Registry) Name(id uint32) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if id == 0 || int(id) > len(r.entries) {
		return ""
	}
	return r.entries[id-1].ep.String()
}

// All returns the endpoints with their ids and users.
func (r *Registry) All() []Scoped {
	r.mu.RLock()
	defer r.mu.RUnlock()
	all := make([]Scoped, len(r.entries))
	for i, e := range r.entries {
		all[i] = Scoped{uint32(i + 1), e.ep, slices.Sorted(maps.Keys(e.uids))}
	}
	return all
}
