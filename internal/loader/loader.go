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
	EventHeader  = processEventHeader
	ExecEvent    = processExecEvent
	ForkEvent    = processForkEvent
	ExitEvent    = processExitEvent
	FileEvent    = fileFileEvent
	ConnectEvent = netConnectEvent
	// EndpointKey is a key of the LLMEndpoints map.
	EndpointKey = netEndpointKey
)

// Event types from enum event_type in bpf/common.h.
const (
	EventExec    = 1
	EventFork    = 2
	EventExit    = 3
	EventFile    = 4
	EventConnect = 5
)

// File operations from enum file_op in bpf/common.h.
const (
	FileOpen    = 1
	FileRename  = 2
	FileUnlink  = 3
	FileMkdir   = 4
	FileRmdir   = 5
	FileChmod   = 6
	FileLink    = 7
	FileSymlink = 8
)

// Objects are the loaded and attached BPF programs and their maps.
type Objects struct {
	process processObjects
	file    fileObjects
	net     netObjects
	links   []link.Link

	// Events is the ring buffer all programs write to.
	Events *ebpf.Map
	// Drops counts events lost to a full ring buffer, per CPU.
	Drops *ebpf.Map
	// LLMEndpoints holds LLM API addresses: EndpointKey to an endpoint id
	// from leashd's registry.
	LLMEndpoints *ebpf.Map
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

	// The other objects share the ring buffer, the drop counter and the
	// tracked set with the process object.
	shared := &ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{
		"events":  o.process.Events,
		"drops":   o.process.Drops,
		"tracked": o.process.Tracked,
	}}
	fspec, err := loadFile()
	if err != nil {
		o.Close()
		return nil, err
	}
	fspec.Maps[fileMapFileBufs].MaxEntries = uint32(ncpu)
	if err := fspec.LoadAndAssign(&o.file, shared); err != nil {
		o.Close()
		return nil, loadError("file", err)
	}
	nspec, err := loadNet()
	if err != nil {
		o.Close()
		return nil, err
	}
	if err := nspec.LoadAndAssign(&o.net, shared); err != nil {
		o.Close()
		return nil, loadError("net", err)
	}
	o.LLMEndpoints = o.net.LlmEndpoints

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

	for _, h := range o.kprobes() {
		l, err := link.Kprobe(h.symbol, h.prog, nil)
		if err != nil {
			o.Close()
			return nil, fmt.Errorf("attach %s: %w", h.symbol, err)
		}
		o.links = append(o.links, l)
	}
	return o, nil
}

type kprobe struct {
	symbol string
	prog   *ebpf.Program
}

// kprobes lists the kprobe programs with the kernel functions they attach
// to, all LSM hooks. The security_path_* hooks need CONFIG_SECURITY_PATH,
// which Ubuntu and most distributions enable.
func (o *Objects) kprobes() []kprobe {
	return []kprobe{
		{"security_file_open", o.file.HandleFileOpen},
		{"security_path_rename", o.file.HandleRename},
		{"security_path_unlink", o.file.HandleUnlink},
		{"security_path_mkdir", o.file.HandleMkdir},
		{"security_path_rmdir", o.file.HandleRmdir},
		{"security_path_chmod", o.file.HandleChmod},
		{"security_path_link", o.file.HandleLink},
		{"security_path_symlink", o.file.HandleSymlink},
		{"security_socket_connect", o.net.HandleConnect},
	}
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
	errs = append(errs, o.net.Close(), o.file.Close(), o.process.Close())
	return errors.Join(errs...)
}
