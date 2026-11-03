//go:build linux

package detect

import "sync"

// maxEndpoints bounds the registry: endpoints found in environments are
// never removed.
const maxEndpoints = 256

// Registry numbers endpoints for the LLMEndpoints map and for events. It only
// grows, so an id names the same endpoint for as long as leashd runs, even
// while endpoints are added from process environments.
type Registry struct {
	mu   sync.RWMutex
	list []Endpoint
	ids  map[Endpoint]uint32
}

func NewRegistry(endpoints []Endpoint) *Registry {
	r := &Registry{ids: map[Endpoint]uint32{}}
	for _, ep := range endpoints {
		r.Add(ep)
	}
	return r
}

// Add returns the id of ep, 1 or more, and whether ep is new. The id is 0
// if the registry is full.
func (r *Registry) Add(ep Endpoint) (uint32, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id, ok := r.ids[ep]; ok {
		return id, false
	}
	if len(r.list) == maxEndpoints {
		return 0, false
	}
	r.list = append(r.list, ep)
	id := uint32(len(r.list))
	r.ids[ep] = id
	return id, true
}

// Name returns the endpoint with id as host:port, or "" for an unknown id.
func (r *Registry) Name(id uint32) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if id == 0 || int(id) > len(r.list) {
		return ""
	}
	return r.list[id-1].String()
}

// All returns the endpoints; the one at index i has id i+1.
func (r *Registry) All() []Endpoint {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]Endpoint(nil), r.list...)
}
