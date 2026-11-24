// Package sensor reads events from the BPF ring buffer and decodes them.
package sensor

import (
	"fmt"
	"time"
)

// Event is one decoded kernel event, or a summary leashd makes of hidden
// ones. Exactly one of Exec, Fork, Exit, File, Connect and Summary is set.
type Event struct {
	Time     time.Time `json:"time"`
	Type     string    `json:"type"`
	PID      uint32    `json:"pid"`
	TID      uint32    `json:"tid"`
	PPID     uint32    `json:"ppid"`
	UID      uint32    `json:"uid"`
	CgroupID uint64    `json:"cgroup_id"`
	Comm     string    `json:"comm"`
	Session  SessionID `json:"session,omitempty"`
	// Class tells the agent's work from the noise around it; see package
	// classify. Empty until classified.
	Class string `json:"class,omitempty"`
	// Sensitive means the event touched secrets, whatever its class.
	Sensitive bool `json:"sensitive,omitempty"`

	Exec    *Exec    `json:"exec,omitempty"`
	Fork    *Fork    `json:"fork,omitempty"`
	Exit    *Exit    `json:"exit,omitempty"`
	File    *File    `json:"file,omitempty"`
	Connect *Connect `json:"connect,omitempty"`
	Summary *Summary `json:"summary,omitempty"`
}

// SessionID is the agent session of a process, 0 if it is not tracked. JSON
// has it in hex: JSON numbers lose precision past 2^53.
type SessionID uint64

func (s SessionID) String() string {
	return fmt.Sprintf("%016x", uint64(s))
}

func (s SessionID) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

type Exec struct {
	Filename string   `json:"filename"`
	Args     []string `json:"args"`
	// ArgsTruncated means Args holds only a prefix of argv, and the last
	// element may be cut short. ArgsSize is then the full argv size.
	ArgsTruncated bool   `json:"args_truncated,omitempty"`
	ArgsSize      uint32 `json:"args_size,omitempty"`
}

type Fork struct {
	ChildPID uint32 `json:"child_pid"`
}

// Exit is a wait(2) status: either Code or Signal is meaningful.
type Exit struct {
	Code     int  `json:"code"`
	Signal   int  `json:"signal,omitempty"`
	CoreDump bool `json:"core_dump,omitempty"`
}

// File is an action on a file by a tracked process, reported when the kernel
// checks it, so the action may still fail. An open that failed is reported
// after the fact, with Error set.
type File struct {
	// Op is open, rename, unlink, mkdir, rmdir, chmod, link or symlink;
	// create and truncate come only with Policy set. leashd folds runs of
	// raw events into write and scan; see Folded.
	Op   string `json:"op"`
	Path string `json:"path"`
	// PathTruncated means Path lost its leading components: the file was
	// nested too deep or its path was too long.
	PathTruncated bool `json:"path_truncated,omitempty"`
	// Target is the new path for rename and link, and the contents of the
	// link for symlink, as written: possibly relative or dangling.
	Target          string `json:"target,omitempty"`
	TargetTruncated bool   `json:"target_truncated,omitempty"`
	// Flags are open(2) flags for open and renameat2(2) flags for rename.
	Flags []string `json:"flags,omitempty"`
	// Mode is the permission bits in octal for mkdir and chmod.
	Mode string `json:"mode,omitempty"`
	Dev  string `json:"dev,omitempty"` // major:minor; empty for a failed open
	// Error is the errno name of an open that failed, such as ENOENT. Path
	// is then the name the process asked for, made absolute but not
	// resolved: there may be no such file.
	Error string `json:"error,omitempty"`
	// Ino is 0 when the file does not exist yet: mkdir, symlink.
	Ino uint64 `json:"ino,omitempty"`
	// Via is the temporary file a write created and renamed over Path.
	Via string `json:"via,omitempty"`
	// Folded is the number of raw events a write or scan stands for: a
	// scan opened that many directories under Path.
	Folded int `json:"folded,omitempty"`
	// Policy is set when a rule denies the action.
	Policy *Policy `json:"policy,omitempty"`
}

// Policy is what a rule did about a file action.
type Policy struct {
	// Rule is the rule's name; RuleID is its id at the collector, 0 for a
	// rule from a local file.
	Rule   string `json:"rule"`
	RuleID uint64 `json:"rule_id,omitempty"`
	// Verdict is audit: the rule does not enforce and the action went
	// through; denied: it failed with EPERM; or killed: the process got
	// SIGKILL, but the action itself still happened.
	Verdict string `json:"verdict"`
	// Access is what the rule denied of what the action asked for: read,
	// write or both.
	Access []string `json:"access"`
}

// Connect is a connect(2) to an IPv4 or IPv6 address, reported before the
// connection is made, so it may still fail.
type Connect struct {
	Addr string `json:"addr"`
	Port uint16 `json:"port"`
	// Endpoint is the LLM API the address belongs to, as host:port.
	Endpoint string `json:"endpoint,omitempty"`
	// Detected means this connect found the agent and started its session.
	Detected bool `json:"detected,omitempty"`
}

// Summary counts the events of a session that leashd did not print, by
// class, since the previous summary.
type Summary struct {
	Hidden map[string]int `json:"hidden"`
}
