//go:build linux

package sensor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/izhanov/leash/internal/loader"
)

// Sensor turns ring buffer records into Events.
type Sensor struct {
	objs *loader.Objects
	rd   *ringbuf.Reader
	// endpoint names an LLM endpoint by its id in the BPF map value.
	endpoint func(id uint32) string
	// rule gives the name of a policy rule and its id at the collector by
	// its id in the kernel.
	rule func(id uint32) (string, uint64)

	// bootOffset converts CLOCK_BOOTTIME stamps from BPF to wall clock.
	// Taken once at start, so a later NTP step skews it.
	bootOffset int64
	malformed  atomic.Uint64
}

// Stats are loss counters since the sensor started.
type Stats struct {
	// Drops are events the kernel lost to a full ring buffer.
	Drops uint64 `json:"drops"`
	// Malformed are records Go could not decode.
	Malformed uint64 `json:"malformed"`
}

// New reads events from objs. endpoint names an LLM endpoint by its id in
// the LLMEndpoints map; rule gives the name of a policy rule and its id at
// the collector by the id given to SetPolicy.
func New(objs *loader.Objects, endpoint func(id uint32) string, rule func(id uint32) (string, uint64)) (*Sensor, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return nil, fmt.Errorf("read boot clock: %w", err)
	}
	offset := time.Now().UnixNano() - ts.Nano()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return nil, fmt.Errorf("open ring buffer: %w", err)
	}
	return &Sensor{objs: objs, rd: rd, endpoint: endpoint, rule: rule, bootOffset: offset}, nil
}

// Run calls emit for every event until ctx is done. emit runs on the
// reader goroutine: while it blocks, events queue in the ring buffer.
func (s *Sensor) Run(ctx context.Context, emit func(Event)) error {
	go func() {
		<-ctx.Done()
		s.rd.Close()
	}()

	var rec ringbuf.Record
	for {
		if err := s.rd.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("read ring buffer: %w", err)
		}
		ev, err := s.decode(rec.RawSample)
		if err != nil {
			s.malformed.Add(1)
			continue
		}
		emit(ev)
	}
}

func (s *Sensor) Stats() (Stats, error) {
	var perCPU []uint64
	if err := s.objs.Drops.Lookup(uint32(0), &perCPU); err != nil {
		return Stats{}, fmt.Errorf("read drops: %w", err)
	}
	st := Stats{Malformed: s.malformed.Load()}
	for _, n := range perCPU {
		st.Drops += n
	}
	return st, nil
}

func (s *Sensor) Close() error {
	return s.rd.Close()
}

func (s *Sensor) decode(raw []byte) (Event, error) {
	var h loader.EventHeader
	if _, err := binary.Decode(raw, binary.NativeEndian, &h); err != nil {
		return Event{}, fmt.Errorf("decode header: %w", err)
	}
	ev := Event{
		Time:     time.Unix(0, int64(h.TimeNs)+s.bootOffset),
		PID:      h.Pid,
		TID:      h.Tid,
		PPID:     h.Ppid,
		UID:      h.Uid,
		CgroupID: h.CgroupId,
		Comm:     cString(h.Comm[:]),
		Session:  SessionID(h.SessionId),
	}

	switch h.Type {
	case loader.EventExec:
		var e loader.ExecEvent
		args, err := decodeTail(raw, &e)
		if err != nil {
			return Event{}, err
		}
		if len(args) != int(e.ArgsLen) {
			return Event{}, fmt.Errorf("decode %T: %d bytes of argv, args_len is %d", e, len(args), e.ArgsLen)
		}
		ev.Type = "exec"
		ev.Exec = &Exec{
			Filename: cString(e.Filename[:]),
			Args:     splitArgs(args),
		}
		if e.ArgsSize > e.ArgsLen {
			ev.Exec.ArgsTruncated = true
			ev.Exec.ArgsSize = e.ArgsSize
		}
	case loader.EventFork:
		var e loader.ForkEvent
		if err := decodeExact(raw, &e); err != nil {
			return Event{}, err
		}
		ev.Type = "fork"
		ev.Fork = &Fork{ChildPID: e.ChildPid}
	case loader.EventExit:
		var e loader.ExitEvent
		if err := decodeExact(raw, &e); err != nil {
			return Event{}, err
		}
		ev.Type = "exit"
		ev.Exit = waitStatus(e.ExitCode)
	case loader.EventFile:
		var e loader.FileEvent
		paths, err := decodeTail(raw, &e)
		if err != nil {
			return Event{}, err
		}
		if len(paths) != int(e.PathLen)+int(e.TargetLen) {
			return Event{}, fmt.Errorf("decode %T: %d bytes of paths, path_len %d + target_len %d",
				e, len(paths), e.PathLen, e.TargetLen)
		}
		f, err := s.fileOp(&e, paths)
		if err != nil {
			return Event{}, err
		}
		ev.Type = "file"
		ev.File = f
	case loader.EventConnect:
		var e loader.ConnectEvent
		if err := decodeExact(raw, &e); err != nil {
			return Event{}, err
		}
		ev.Type = "connect"
		ev.Connect = s.connect(&e)
	default:
		return Event{}, fmt.Errorf("unknown event type %d", h.Type)
	}
	return ev, nil
}

func (s *Sensor) connect(e *loader.ConnectEvent) *Connect {
	var addr netip.Addr
	if e.Family == unix.AF_INET {
		addr = netip.AddrFrom4([4]byte(e.Addr[:4]))
	} else {
		addr = netip.AddrFrom16(e.Addr)
	}
	return &Connect{
		Addr:     addr.String(),
		Port:     e.Port,
		Endpoint: s.endpoint(e.Endpoint),
		Detected: e.Detected != 0,
	}
}

// decodeExact fails if the record size differs from the Go struct, which
// means bpf/common.h and the generated code are out of sync.
func decodeExact(raw []byte, v any) error {
	n, err := binary.Decode(raw, binary.NativeEndian, v)
	if err != nil {
		return fmt.Errorf("decode %T: %w", v, err)
	}
	if n != len(raw) {
		return fmt.Errorf("decode %T: record is %d bytes, struct is %d", v, len(raw), n)
	}
	return nil
}

// decodeTail decodes the fixed part of a variable-size record into v and
// returns the bytes that follow it.
func decodeTail(raw []byte, v any) ([]byte, error) {
	n, err := binary.Decode(raw, binary.NativeEndian, v)
	if err != nil {
		return nil, fmt.Errorf("decode %T: %w", v, err)
	}
	return raw[n:], nil
}

// splitArgs splits NUL-separated argv as in /proc/<pid>/cmdline.
func splitArgs(b []byte) []string {
	b = bytes.TrimSuffix(b, []byte{0})
	if len(b) == 0 {
		return nil
	}
	parts := bytes.Split(b, []byte{0})
	args := make([]string, len(parts))
	for i, p := range parts {
		args[i] = string(p)
	}
	return args
}

// waitStatus decodes task->exit_code: bits 8-15 hold the exit code,
// bits 0-6 the signal, bit 7 the core dump flag.
func waitStatus(status int32) *Exit {
	if sig := int(status & 0x7f); sig != 0 {
		return &Exit{Signal: sig, CoreDump: status&0x80 != 0}
	}
	return &Exit{Code: int(status>>8) & 0xff}
}

// bytesOf views a C char array (int8 in generated Go) as bytes.
func bytesOf(s []int8) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(s))), len(s))
}

func cString(s []int8) string {
	b := bytesOf(s)
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
