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
	// ArgsTruncated means the last element of Args is cut short.
	ArgsTruncated bool `json:"args_truncated,omitempty"`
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
