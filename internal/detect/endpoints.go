//go:build linux

// Package detect finds agents by their connections to LLM APIs. leashd
// resolves the API names and keeps their addresses in a BPF map; the kernel
// starts a session for a process that connects to one of them.
package detect

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/izhanov/leash/internal/loader"
)

// DefaultEndpoints are the APIs of the main hosted providers and a local
// Ollama.
const DefaultEndpoints = "api.anthropic.com:443,api.openai.com:443," +
	"generativelanguage.googleapis.com:443,api.mistral.ai:443," +
	"openrouter.ai:443,api.deepseek.com:443,127.0.0.1:11434"

const (
	resolveEvery   = 30 * time.Second
	resolveTimeout = 5 * time.Second
	// keepFor is how long an address stays after DNS stops returning it:
	// clients still use cached answers and open connections.
	keepFor = time.Hour
)

// Endpoint is an LLM API: a DNS name or an IP, and a port.
type Endpoint struct {
	Host string
	Port uint16
}

func (e Endpoint) String() string {
	return net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port)))
}

// ParseEndpoints parses host:port pairs.
func ParseEndpoints(list []string) ([]Endpoint, error) {
	eps := make([]Endpoint, 0, len(list))
	for _, s := range list {
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			return nil, fmt.Errorf("LLM endpoint %q: %w", s, err)
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return nil, fmt.Errorf("LLM endpoint %q: bad port", s)
		}
		eps = append(eps, Endpoint{host, uint16(p)})
	}
	return eps, nil
}

// AnyUID scopes an endpoint to every user, LEASH_ANY_UID in bpf/common.h.
const AnyUID = 0xffffffff

// Key is the BPF map key for an address in the scope of uid. IPv4-mapped
// IPv6 addresses are stored as IPv4, as the kernel side looks them up.
func Key(ap netip.AddrPort, uid uint32) loader.EndpointKey {
	k := loader.EndpointKey{Uid: uid}
	a := ap.Addr().Unmap()
	if a.Is4() {
		k.Family = unix.AF_INET
		b := a.As4()
		copy(k.Addr[:], b[:])
	} else {
		k.Family = unix.AF_INET6
		k.Addr = a.As16()
	}
	k.Port = ap.Port()
	return k
}

// Resolver keeps the addresses of the registry's endpoints in the BPF map,
// one key per address and user scope, with the endpoint id as value.
type Resolver struct {
	reg *Registry
	m   *ebpf.Map

	mu       sync.Mutex
	lastSeen map[loader.EndpointKey]time.Time
}

func NewResolver(reg *Registry, m *ebpf.Map) *Resolver {
	return &Resolver{reg: reg, m: m, lastSeen: map[loader.EndpointKey]time.Time{}}
}

// Adopt takes the addresses an earlier leashd left in a pinned map. The
// next Refresh keeps the ones DNS still returns and drops the rest.
func (r *Resolver) Adopt() error {
	var (
		k  loader.EndpointKey
		id uint32
	)
	r.mu.Lock()
	defer r.mu.Unlock()
	it := r.m.Iterate()
	for it.Next(&k, &id) {
		r.lastSeen[k] = time.Time{}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("read LLM endpoint addresses: %w", err)
	}
	return nil
}

// Run calls Refresh every resolveEvery until ctx is done.
func (r *Resolver) Run(ctx context.Context) {
	t := time.NewTicker(resolveEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.Refresh(ctx)
		}
	}
}

// Refresh resolves all endpoints and drops the addresses DNS has not
// returned for keepFor.
func (r *Resolver) Refresh(ctx context.Context) {
	for _, e := range r.reg.All() {
		r.Resolve(ctx, e.ID, e.Endpoint, e.UIDs)
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, seen := range r.lastSeen {
		if now.Sub(seen) > keepFor {
			if err := r.m.Delete(k); err != nil {
				slog.Error("drop LLM endpoint address", "err", err)
			}
			delete(r.lastSeen, k)
		}
	}
}

// Resolve adds the addresses of endpoint id to the map in the scopes of
// uids. An address shared by two endpoints, as on a CDN, stays with the
// first.
func (r *Resolver) Resolve(ctx context.Context, id uint32, ep Endpoint, uids []uint32) {
	addrs, err := lookup(ctx, ep.Host)
	if err != nil {
		slog.Warn("resolve LLM endpoint", "host", ep.Host, "err", err)
		return
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range addrs {
		for _, uid := range uids {
			k := Key(netip.AddrPortFrom(a, ep.Port), uid)
			// An adopted address is put again: its endpoint id may differ.
			if seen, ok := r.lastSeen[k]; !ok || seen.IsZero() {
				if err := r.m.Put(k, id); err != nil {
					slog.Error("add LLM endpoint address", "host", ep.Host, "addr", a, "err", err)
					continue
				}
			}
			r.lastSeen[k] = now
		}
	}
}

func lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}
