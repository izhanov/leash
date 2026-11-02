//go:build linux

package loader

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Event layouts shared with bpf/common.h.
type (
	EventHeader = processEventHeader
	ExecEvent   = processExecEvent
	ForkEvent   = processForkEvent
	ExitEvent   = processExitEvent
)

// Event types from enum event_type in bpf/common.h.
const (
	EventExec = 1
	EventFork = 2
	EventExit = 3
)

// Objects are the loaded and attached BPF programs and their maps.
type Objects struct {
	objs  processObjects
	links []link.Link

	// Events is the ring buffer all programs write to.
	Events *ebpf.Map
	// Drops counts events lost to a full ring buffer, per CPU.
	Drops *ebpf.Map
}

// Load loads the process programs into the kernel and attaches them.
func Load() (*Objects, error) {
	spec, err := loadProcess()
	if err != nil {
		return nil, err
	}
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("count CPUs: %w", err)
	}
	spec.Maps[processMapExecBufs].MaxEntries = uint32(ncpu)

	o := &Objects{}
	if err := spec.LoadAndAssign(&o.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("load process objects: %+v", ve)
		}
		return nil, fmt.Errorf("load process objects: %w", err)
	}
	o.Events = o.objs.Events
	o.Drops = o.objs.Drops

	for _, p := range []*ebpf.Program{
		o.objs.HandleExec,
		o.objs.HandleFork,
		o.objs.HandleExit,
	} {
		l, err := link.AttachTracing(link.TracingOptions{Program: p})
		if err != nil {
			o.Close()
			return nil, fmt.Errorf("attach %s: %w", p, err)
		}
		o.links = append(o.links, l)
	}
	return o, nil
}

// Close detaches the programs and releases the maps.
func (o *Objects) Close() error {
	var errs []error
	for _, l := range o.links {
		errs = append(errs, l.Close())
	}
	errs = append(errs, o.objs.Close())
	return errors.Join(errs...)
}
