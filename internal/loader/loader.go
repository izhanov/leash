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
	FileEvent   = fileFileEvent
)

// Event types from enum event_type in bpf/common.h.
const (
	EventExec     = 1
	EventFork     = 2
	EventExit     = 3
	EventFileOpen = 4
)

// Objects are the loaded and attached BPF programs and their maps.
type Objects struct {
	process processObjects
	file    fileObjects
	links   []link.Link

	// Events is the ring buffer all programs write to.
	Events *ebpf.Map
	// Drops counts events lost to a full ring buffer, per CPU.
	Drops *ebpf.Map
}

// Load loads the BPF programs into the kernel and attaches them.
func Load() (*Objects, error) {
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("count CPUs: %w", err)
	}

	o := &Objects{}
	pspec, err := loadProcess()
	if err != nil {
		return nil, err
	}
	pspec.Maps[processMapExecBufs].MaxEntries = uint32(ncpu)
	if err := pspec.LoadAndAssign(&o.process, nil); err != nil {
		return nil, loadError("process", err)
	}
	o.Events = o.process.Events
	o.Drops = o.process.Drops

	// The file object shares the ring buffer, the drop counter and the
	// tracked set with the process object.
	fspec, err := loadFile()
	if err != nil {
		o.Close()
		return nil, err
	}
	fspec.Maps[fileMapFileBufs].MaxEntries = uint32(ncpu)
	opts := &ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{
		fileMapEvents:  o.process.Events,
		fileMapDrops:   o.process.Drops,
		fileMapTracked: o.process.Tracked,
	}}
	if err := fspec.LoadAndAssign(&o.file, opts); err != nil {
		o.Close()
		return nil, loadError("file", err)
	}

	for _, p := range []*ebpf.Program{
		o.process.HandleExec,
		o.process.HandleFork,
		o.process.HandleExit,
	} {
		l, err := link.AttachTracing(link.TracingOptions{Program: p})
		if err != nil {
			o.Close()
			return nil, fmt.Errorf("attach %s: %w", p, err)
		}
		o.links = append(o.links, l)
	}

	l, err := link.Kprobe("security_file_open", o.file.HandleFileOpen, nil)
	if err != nil {
		o.Close()
		return nil, fmt.Errorf("attach %s: %w", o.file.HandleFileOpen, err)
	}
	o.links = append(o.links, l)
	return o, nil
}

func loadError(name string, err error) error {
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		return fmt.Errorf("load %s objects: %+v", name, ve)
	}
	return fmt.Errorf("load %s objects: %w", name, err)
}

// Close detaches the programs and releases the maps.
func (o *Objects) Close() error {
	var errs []error
	for _, l := range o.links {
		errs = append(errs, l.Close())
	}
	errs = append(errs, o.file.Close(), o.process.Close())
	return errors.Join(errs...)
}
