//go:build linux

package loader

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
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
	FileOpen     = 1
	FileRename   = 2
	FileUnlink   = 3
	FileMkdir    = 4
	FileRmdir    = 5
	FileChmod    = 6
	FileLink     = 7
	FileSymlink  = 8
	FileCreate   = 9
	FileTruncate = 10
	FileSocket   = 11
)

// Verdicts from enum verdict in bpf/common.h.
const (
	VerdictNone   = 0
	VerdictAudit  = 1
	VerdictDenied = 2
	VerdictKilled = 3
)

// Enforcers: how a rule in enforce mode stops an action (D21).
const (
	// EnforcerLSM fails the action with EPERM, through BPF LSM.
	EnforcerLSM = "lsm"
	// EnforcerKill sends the process SIGKILL; the action itself still
	// happens. Used where the kernel has no BPF LSM.
	EnforcerKill = "kill"
)

// Objects are the loaded and attached BPF programs and their maps.
type Objects struct {
	process processObjects
	file    fileObjects
	net     netObjects
	lsm     *lsmObjects // nil without BPF LSM
	links   []link.Link
	pins    *pins // nil when nothing is pinned
	// held are the files and directories under rules: see SetPolicy.
	held map[DirKey]*heldPath
	// linked are files under rules with more than one name, by the rule
	// path they were found under, and when they were last looked for.
	linked     map[DirKey]string
	linkedScan time.Time
	linkedFor  string // the rule paths of that look

	// Protect keeps the processes of sessions from leash itself: its BPF
	// objects, pins, key, binary and process. Takes effect at SetPolicy,
	// and in full only with EnforcerLSM.
	Protect bool

	// Events is the ring buffer all programs write to.
	Events *ebpf.Map
	// Drops counts events lost to a full ring buffer, per CPU.
	Drops *ebpf.Map
	// LLMEndpoints holds LLM API addresses: EndpointKey to an endpoint id
	// from leashd's registry.
	LLMEndpoints *ebpf.Map
	// Enforcer is EnforcerLSM or EnforcerKill.
	Enforcer string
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

	o.Enforcer = EnforcerKill
	if lsmActive() {
		if err := o.loadLSM(opts); err != nil {
			slog.Warn("BPF LSM is on but its programs did not load, enforcing by SIGKILL", "err", err)
		} else {
			o.Enforcer = EnforcerLSM
		}
	}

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
		{"security_path_mknod", o.file.HandleMknod},
		{"security_path_truncate", o.file.HandleTruncate},
		{"security_unix_stream_connect", o.file.HandleUnixConnect},
		{"security_unix_may_send", o.file.HandleUnixSend},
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
	// The enforcer, after the kprobes that report: until these attach,
	// nothing is denied.
	if o.lsm != nil {
		for _, l := range []struct {
			name string
			prog *ebpf.Program
		}{
			{"lsm_file_open", o.lsm.LsmFileOpen},
			{"lsm_path_mknod", o.lsm.LsmPathMknod},
			{"lsm_path_truncate", o.lsm.LsmPathTruncate},
			{"lsm_path_unlink", o.lsm.LsmPathUnlink},
			{"lsm_path_mkdir", o.lsm.LsmPathMkdir},
			{"lsm_path_rmdir", o.lsm.LsmPathRmdir},
			{"lsm_path_chmod", o.lsm.LsmPathChmod},
			{"lsm_path_symlink", o.lsm.LsmPathSymlink},
			{"lsm_path_rename", o.lsm.LsmPathRename},
			{"lsm_path_link", o.lsm.LsmPathLink},
			{"lsm_unix_stream_connect", o.lsm.LsmUnixStreamConnect},
			{"lsm_unix_may_send", o.lsm.LsmUnixMaySend},
			{"lsm_bpf", o.lsm.LsmBpf},
			{"lsm_task_kill", o.lsm.LsmTaskKill},
			{"lsm_ptrace_access_check", o.lsm.LsmPtraceAccessCheck},
			{"lsm_sb_umount", o.lsm.LsmSbUmount},
			{"lsm_kernel_read_file", o.lsm.LsmKernelReadFile},
			{"lsm_kernel_load_data", o.lsm.LsmKernelLoadData},
		} {
			hooks = append(hooks, hook{name: l.name, attach: func() (link.Link, error) {
				return link.AttachLSM(link.LSMOptions{Program: l.prog})
			}})
		}
	}
	return hooks
}

// lsmActive reports whether BPF LSM is among the kernel's active security
// modules: it is built into most kernels but off unless "bpf" is in the lsm=
// boot parameter or CONFIG_LSM.
func lsmActive() bool {
	list, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	for _, m := range bytes.Split(bytes.TrimSpace(list), []byte(",")) {
		if string(m) == "bpf" {
			return true
		}
	}
	return false
}

// loadLSM loads the enforcer programs, which share the sessions and the
// rules with the file object.
func (o *Objects) loadLSM(opts *ebpf.CollectionOptions) error {
	spec, err := loadLsm()
	if err != nil {
		return err
	}
	shared := &ebpf.CollectionOptions{Maps: opts.Maps, MapReplacements: map[string]*ebpf.Map{
		"events":      o.process.Events,
		"drops":       o.process.Drops,
		"tracked":     o.process.Tracked,
		"policy_dirs": o.file.PolicyDirs,
		"policy_conf": o.file.PolicyConf,
	}}
	// Maps of leash.h this object does not use must not make new pins.
	for name := range spec.Maps {
		if _, ok := shared.MapReplacements[name]; !ok {
			return fmt.Errorf("lsm object has a map of its own: %s", name)
		}
	}
	var objs lsmObjects
	if err := spec.LoadAndAssign(&objs, shared); err != nil {
		return loadError("lsm", err)
	}
	o.lsm = &objs
	return nil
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
	for _, h := range o.held {
		unix.Close(h.fd)
	}
	for _, l := range o.links {
		errs = append(errs, l.Close())
	}
	if o.lsm != nil {
		errs = append(errs, o.lsm.Close())
	}
	errs = append(errs, o.net.Close(), o.file.Close(), o.process.Close())
	if o.pins != nil {
		errs = append(errs, o.pins.close())
	}
	return errors.Join(errs...)
}
