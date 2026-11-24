package export

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"

	"google.golang.org/protobuf/types/known/timestamppb"

	leashv1 "github.com/izhanov/leash/api/v1"
	"github.com/izhanov/leash/internal/classify"
	"github.com/izhanov/leash/internal/sensor"
)

var classes = map[string]leashv1.Class{
	classify.System:        leashv1.Class_CLASS_SYSTEM,
	classify.Toolchain:     leashv1.Class_CLASS_TOOLCHAIN,
	classify.VCS:           leashv1.Class_CLASS_VCS,
	classify.AgentInternal: leashv1.Class_CLASS_AGENT_INTERNAL,
	classify.Workspace:     leashv1.Class_CLASS_WORKSPACE,
}

var fileOps = map[string]leashv1.FileOp{
	"open":     leashv1.FileOp_FILE_OP_OPEN,
	"rename":   leashv1.FileOp_FILE_OP_RENAME,
	"unlink":   leashv1.FileOp_FILE_OP_UNLINK,
	"mkdir":    leashv1.FileOp_FILE_OP_MKDIR,
	"rmdir":    leashv1.FileOp_FILE_OP_RMDIR,
	"chmod":    leashv1.FileOp_FILE_OP_CHMOD,
	"link":     leashv1.FileOp_FILE_OP_LINK,
	"symlink":  leashv1.FileOp_FILE_OP_SYMLINK,
	"write":    leashv1.FileOp_FILE_OP_WRITE,
	"scan":     leashv1.FileOp_FILE_OP_SCAN,
	"create":   leashv1.FileOp_FILE_OP_CREATE,
	"truncate": leashv1.FileOp_FILE_OP_TRUNCATE,
	"socket":   leashv1.FileOp_FILE_OP_SOCKET,
}

var verdicts = map[string]leashv1.Verdict{
	"audit":  leashv1.Verdict_VERDICT_AUDIT,
	"denied": leashv1.Verdict_VERDICT_DENIED,
	"killed": leashv1.Verdict_VERDICT_KILLED,
}

// convert turns an event into its wire form, with secrets in argv
// redacted.
func convert(ev sensor.Event) *leashv1.Event {
	pe := &leashv1.Event{
		Time:      timestamppb.New(ev.Time),
		SessionId: uint64(ev.Session),
		Pid:       ev.PID,
		Tid:       ev.TID,
		Ppid:      ev.PPID,
		Uid:       ev.UID,
		CgroupId:  ev.CgroupID,
		Comm:      ev.Comm,
		Class:     classes[ev.Class],
		Sensitive: ev.Sensitive,
	}
	switch {
	case ev.Exec != nil:
		pe.Kind = &leashv1.Event_Exec{Exec: &leashv1.Exec{
			Filename:      ev.Exec.Filename,
			Args:          redactArgs(ev.Exec.Args),
			ArgsTruncated: ev.Exec.ArgsTruncated,
			ArgsSize:      ev.Exec.ArgsSize,
		}}
	case ev.Fork != nil:
		pe.Kind = &leashv1.Event_Fork{Fork: &leashv1.Fork{ChildPid: ev.Fork.ChildPID}}
	case ev.Exit != nil:
		pe.Kind = &leashv1.Event_Exit{Exit: &leashv1.Exit{
			Code:     int32(ev.Exit.Code),
			Signal:   int32(ev.Exit.Signal),
			CoreDump: ev.Exit.CoreDump,
		}}
	case ev.File != nil:
		pe.Kind = &leashv1.Event_File{File: file(ev.File)}
	case ev.Connect != nil:
		var addr []byte
		if a, err := netip.ParseAddr(ev.Connect.Addr); err == nil {
			addr = a.AsSlice()
		}
		pe.Kind = &leashv1.Event_Connect{Connect: &leashv1.Connect{
			Addr:     addr,
			Port:     uint32(ev.Connect.Port),
			Endpoint: ev.Connect.Endpoint,
			Detected: ev.Connect.Detected,
		}}
	case ev.Summary != nil:
		s := &leashv1.Summary{}
		for _, c := range slices.Sorted(maps.Keys(ev.Summary.Hidden)) {
			s.Hidden = append(s.Hidden, &leashv1.Hidden{Class: classes[c], Count: uint64(ev.Summary.Hidden[c])})
		}
		pe.Kind = &leashv1.Event_Summary{Summary: s}
	}
	return pe
}

func file(f *sensor.File) *leashv1.File {
	pf := &leashv1.File{
		Op:              fileOps[f.Op],
		Path:            f.Path,
		PathTruncated:   f.PathTruncated,
		Target:          f.Target,
		TargetTruncated: f.TargetTruncated,
		Flags:           f.Flags,
		Ino:             f.Ino,
		Via:             f.Via,
		Folded:          uint32(f.Folded),
		Error:           f.Error,
	}
	if f.Mode != "" {
		if m, err := strconv.ParseUint(f.Mode, 8, 32); err == nil {
			pf.Mode = uint32(m)
		}
	}
	fmt.Sscanf(f.Dev, "%d:%d", &pf.DevMajor, &pf.DevMinor)
	if p := f.Policy; p != nil {
		pf.Policy = &leashv1.Policy{
			RuleId:  p.RuleID,
			Rule:    p.Rule,
			Verdict: verdicts[p.Verdict],
			Read:    slices.Contains(p.Access, "read"),
			Write:   slices.Contains(p.Access, "write"),
		}
	}
	return pf
}
