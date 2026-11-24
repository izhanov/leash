//go:build linux

package loader

import (
	"errors"
	"fmt"
	"os"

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
	// DirKey is a key of the watched directories map.
	DirKey = fileDirKey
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
	pins    *pins // nil when nothing is pinned

	// Events is the ring buffer all programs write to.
	Events *ebpf.Map
	// Drops counts events lost to a full ring buffer, per CPU.
	Drops *ebpf.Map
	// LLMEndpoints holds LLM API addresses: EndpointKey to an endpoint id
	// from leashd's registry.
	LLMEndpoints *ebpf.Map
	// Restored means the hooks of an earlier leashd were pinned and are
	// now replaced, and the maps with them carry over their state.
	Restored bool
}

// Load loads the BPF programs into the kernel and attaches them. With pin
// set, a bpffs directory, the hooks and the maps with state are pinned
// there and outlive leashd (D23): pinned maps are reused, and the hooks of
// an earlier leashd are replaced by the new ones once these are attached.
func Load(pin string) (*Objects, error) {
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("count CPUs: %w", err)
	}

	o := &Objects{}
	opts := &ebpf.CollectionOptions{}
	if pin != "" {
		if o.pins, err = openPins(pin); err != nil {
			return nil, err
		}
		opts.Maps.PinPath = o.pins.maps
	}
	pspec, err := loadProcess()
	if err != nil {
		o.Close()
		return nil, err
	}
	pspec.Maps[processMapExecBufs].MaxEntries = uint32(ncpu)
	if err := o.pins.prepare(pspec, nil); err != nil {
		o.Close()
		return nil, err
	}
	if err := pspec.LoadAndAssign(&o.process, opts); err != nil {
		o.Close()
		return nil, loadError("process", err)
	}
	o.Events = o.process.Events
	o.Drops = o.process.Drops

	// The other objects share the ring buffer, the drop counter and the
	// tracked set with the process object.
	shared := &ebpf.CollectionOptions{Maps: opts.Maps, MapReplacements: map[string]*ebpf.Map{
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
	if err := o.pins.prepare(fspec, shared.MapReplacements); err != nil {
		o.Close()
		return nil, err
	}
	if err := fspec.LoadAndAssign(&o.file, shared); err != nil {
		o.Close()
		return nil, loadError("file", err)
	}
	// The net object also follows the scope the file object owns.
	shared.MapReplacements["scope"] = o.file.Scope
	nspec, err := loadNet()
	if err != nil {
		o.Close()
		return nil, err
	}
	if err := o.pins.prepare(nspec, shared.MapReplacements); err != nil {
		o.Close()
		return nil, err
	}
	if err := nspec.LoadAndAssign(&o.net, shared); err != nil {
		o.Close()
		return nil, loadError("net", err)
	}
	o.LLMEndpoints = o.net.LlmEndpoints

	var names []string
	for _, h := range o.hooks() {
		l, err := h.attach()
		if h.optional && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			o.Close()
			return nil, fmt.Errorf("attach %s: %w", h.name, err)
		}
		o.links = append(o.links, l)
		names = append(names, h.name)
	}
	if o.pins != nil {
		if o.Restored, err = o.pins.replaceLinks(names, o.links); err != nil {
			o.Close()
			return nil, err
		}
	}
	return o, nil
}

// hook is a program attached to a kernel hook; name is the hook's. An
// optional hook is skipped where the kernel does not have it.
type hook struct {
	name     string
	attach   func() (link.Link, error)
	optional bool
}

// hooks lists the programs with the hooks they attach to. The kprobes are
// on LSM hooks; the security_path_* ones need CONFIG_SECURITY_PATH, which
// Ubuntu and most distributions enable.
func (o *Objects) hooks() []hook {
	tracing := func(p *ebpf.Program) func() (link.Link, error) {
		return func() (link.Link, error) {
			return link.AttachTracing(link.TracingOptions{Program: p})
		}
	}
	hooks := []hook{
		{name: "sched_process_exec", attach: tracing(o.process.HandleExec)},
		{name: "sched_process_fork", attach: tracing(o.process.HandleFork)},
		{name: "sched_process_exit", attach: tracing(o.process.HandleExit)},
	}
	for _, k := range []struct {
		symbol string
		prog   *ebpf.Program
	}{
		{"security_file_open", o.file.HandleFileOpen},
		{"security_path_rename", o.file.HandleRename},
		{"security_path_unlink", o.file.HandleUnlink},
		{"security_path_mkdir", o.file.HandleMkdir},
		{"security_path_rmdir", o.file.HandleRmdir},
		{"security_path_chmod", o.file.HandleChmod},
		{"security_path_link", o.file.HandleLink},
		{"security_path_symlink", o.file.HandleSymlink},
		{"security_socket_connect", o.net.HandleConnect},
	} {
		hooks = append(hooks, hook{name: k.symbol, attach: func() (link.Link, error) {
			return link.Kprobe(k.symbol, k.prog, nil)
		}})
	}
	// Failed opens: see open_exit in file.bpf.c. open and creat are x86 only.
	for _, t := range []struct {
		name     string
		prog     *ebpf.Program
		optional bool
	}{
		{"sys_enter_openat", o.file.HandleOpenatEnter, false},
		{"sys_exit_openat", o.file.HandleOpenatExit, false},
		{"sys_enter_openat2", o.file.HandleOpenat2Enter, false},
		{"sys_exit_openat2", o.file.HandleOpenat2Exit, false},
		{"sys_enter_open", o.file.HandleOpenEnter, true},
		{"sys_exit_open", o.file.HandleOpenExit, true},
		{"sys_enter_creat", o.file.HandleCreatEnter, true},
		{"sys_exit_creat", o.file.HandleCreatExit, true},
	} {
		hooks = append(hooks, hook{name: t.name, optional: t.optional, attach: func() (link.Link, error) {
			return link.Tracepoint("syscalls", t.name, t.prog, nil)
		}})
	}
	return hooks
}

func loadError(name string, err error) error {
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		return fmt.Errorf("load %s objects: %+v", name, ve)
	}
	return fmt.Errorf("load %s objects: %w", name, err)
}

// Close releases the programs and maps. Ones not pinned are detached and
// freed; pinned ones stay in the kernel.
func (o *Objects) Close() error {
	var errs []error
	for _, l := range o.links {
		errs = append(errs, l.Close())
	}
	errs = append(errs, o.net.Close(), o.file.Close(), o.process.Close())
	if o.pins != nil {
		errs = append(errs, o.pins.close())
	}
	return errors.Join(errs...)
}
