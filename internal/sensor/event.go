// Package sensor reads events from the BPF ring buffer and decodes them.
package sensor

import "time"

// Event is one decoded kernel event. Exactly one of Exec, Fork and Exit is set.
type Event struct {
	Time     time.Time `json:"time"`
	Type     string    `json:"type"`
	PID      uint32    `json:"pid"`
	TID      uint32    `json:"tid"`
	PPID     uint32    `json:"ppid"`
	UID      uint32    `json:"uid"`
	CgroupID uint64    `json:"cgroup_id"`
	Comm     string    `json:"comm"`

	Exec *Exec `json:"exec,omitempty"`
	Fork *Fork `json:"fork,omitempty"`
	Exit *Exit `json:"exit,omitempty"`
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
