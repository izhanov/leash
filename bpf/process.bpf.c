// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Process lifecycle: exec, fork, exit. Every other event is attributed to a
 * process from this tree. */

#include "leash.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Process names that start tracking, written by Go. Keys are comm values,
 * zero-padded to LEASH_COMM_LEN. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, char[LEASH_COMM_LEN]);
	__type(value, __u8);
} track_comms SEC(".maps");

/* An exec record is built here, then copied to the ring buffer at its real
 * size: reserve only takes a constant size. One slot per CPU, sized in Go.
 * Tracepoint programs run with preemption off, so a slot has one user. */
struct exec_buf {
	struct exec_event e;
	char args[LEASH_ARGS_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct exec_buf);
} exec_bufs SEC(".maps");

/* Processes whose exit is already reported, by tgid. Cleared when the pid is
 * reused by a new process. LRU: entries of long-gone processes get evicted. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u8);
} exit_reported SEC(".maps");

/* Keep BTF for the types bpf2go turns into Go structs. */
const struct exec_event *unused_exec __attribute__((unused));
const struct fork_event *unused_fork __attribute__((unused));
const struct exit_event *unused_exit __attribute__((unused));

SEC("tp_btf/sched_process_exec")
int BPF_PROG(handle_exec, struct task_struct *p, pid_t old_pid,
	     struct linux_binprm *bprm)
{
	struct exec_buf *b;
	struct exec_event *e;
	unsigned long start, end;
	__u32 cpu, size, len, tgid;
	char comm[LEASH_COMM_LEN];
	__u64 sid;

	/* comm is the new image's name now; the helper zero-pads it. An agent
	 * started by a tracked process stays in that process's session. */
	tgid = BPF_CORE_READ(p, tgid);
	bpf_get_current_comm(comm, sizeof(comm));
	if (bpf_map_lookup_elem(&track_comms, comm)) {
		sid = new_session_id();
		bpf_map_update_elem(&tracked, &tgid, &sid, BPF_NOEXIST);
	}

	cpu = bpf_get_smp_processor_id();
	b = bpf_map_lookup_elem(&exec_bufs, &cpu);
	if (!b)
		return 0;
	e = &b->e;
	fill_header(&e->hdr, EVENT_EXEC, p, session_of(tgid));
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename),
				  BPF_CORE_READ(bprm, filename));

	/* The new image's argv is already on its stack. */
	start = BPF_CORE_READ(p, mm, arg_start);
	end = BPF_CORE_READ(p, mm, arg_end);
	size = end - start;
	len = size;
	if (len >= LEASH_ARGS_MAX)
		len = LEASH_ARGS_MAX - 1;
	/* The mask changes nothing at runtime but proves the bound to the verifier. */
	len &= LEASH_ARGS_MAX - 1;
	if (bpf_probe_read_user(b->args, len, (void *)start))
		len = 0;
	e->args_len = len;
	e->args_size = size;

	if (bpf_ringbuf_output(&events, b, sizeof(*e) + len, 0))
		count_drop();
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child)
{
	struct fork_event *e;
	__u32 child_pid, parent_pid;
	__u64 sid;

	/* Thread creation fires this tracepoint too: only new processes matter. */
	child_pid = BPF_CORE_READ(child, tgid);
	if (BPF_CORE_READ(child, pid) != child_pid)
		return 0;

	parent_pid = BPF_CORE_READ(parent, tgid);
	sid = session_of(parent_pid);
	if (sid)
		bpf_map_update_elem(&tracked, &child_pid, &sid, BPF_ANY);

	/* The pid may belong to a process that exited before. Clear it even if
	 * the event is dropped, or this process's exit would be suppressed. */
	bpf_map_delete_elem(&exit_reported, &child_pid);

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	fill_header(&e->hdr, EVENT_FORK, parent, sid);
	e->child_pid = child_pid;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(handle_exit, struct task_struct *p)
{
	struct exit_event *e;
	__u32 tgid;
	__u64 sid;
	__u8 one = 1;

	/* Fires for every thread. do_exit has already decremented signal->live,
	 * so zero means this is the last thread of the process. */
	if (BPF_CORE_READ(p, signal, live.counter) != 0)
		return 0;

	tgid = BPF_CORE_READ(p, tgid);
	sid = session_of(tgid);
	bpf_map_delete_elem(&tracked, &tgid);

	/* Threads that exit together can all see zero: the decrement and this
	 * check are not atomic. A NOEXIST insert is, so only the first thread
	 * reports. Any other error still reports: a duplicate beats a loss.
	 * Compare as int: before 6.4 the verifier turns this helper into a
	 * direct call to an int-returning map op, upper 32 bits not extended. */
	if ((int)bpf_map_update_elem(&exit_reported, &tgid, &one, BPF_NOEXIST) == -EEXIST)
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	fill_header(&e->hdr, EVENT_EXIT, p, sid);
	e->exit_code = BPF_CORE_READ(p, exit_code);

	bpf_ringbuf_submit(e, 0);
	return 0;
}
