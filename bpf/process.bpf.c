// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Process lifecycle: exec, fork, exit. Every other event is attributed to a
 * process from this tree. */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 << 20);
} events SEC(".maps");

/* Events lost because the ring buffer was full. Summed over CPUs in Go. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} drops SEC(".maps");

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

#define EEXIST 17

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

static __always_inline void count_drop(void)
{
	__u32 zero = 0;
	__u64 *n = bpf_map_lookup_elem(&drops, &zero);

	if (n)
		__sync_fetch_and_add(n, 1);
}

/* task must be current: uid and cgroup come from current-task helpers.
 * comm is the process name: a thread may have renamed itself. */
static __always_inline void fill_header(struct event_header *h, __u32 type,
					struct task_struct *task)
{
	h->time_ns = bpf_ktime_get_boot_ns();
	h->cgroup_id = bpf_get_current_cgroup_id();
	h->type = type;
	h->pid = BPF_CORE_READ(task, tgid);
	h->tid = BPF_CORE_READ(task, pid);
	h->ppid = BPF_CORE_READ(task, real_parent, tgid);
	h->uid = (__u32)bpf_get_current_uid_gid();
	BPF_CORE_READ_STR_INTO(&h->comm, task, group_leader, comm);
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(handle_exec, struct task_struct *p, pid_t old_pid,
	     struct linux_binprm *bprm)
{
	struct exec_buf *b;
	struct exec_event *e;
	unsigned long start, end;
	__u32 cpu, size, len;

	cpu = bpf_get_smp_processor_id();
	b = bpf_map_lookup_elem(&exec_bufs, &cpu);
	if (!b)
		return 0;
	e = &b->e;
	fill_header(&e->hdr, EVENT_EXEC, p);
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
	__u32 child_pid;

	/* Thread creation fires this tracepoint too: only new processes matter. */
	child_pid = BPF_CORE_READ(child, tgid);
	if (BPF_CORE_READ(child, pid) != child_pid)
		return 0;

	/* The pid may belong to a process that exited before. Clear it even if
	 * the event is dropped, or this process's exit would be suppressed. */
	bpf_map_delete_elem(&exit_reported, &child_pid);

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	fill_header(&e->hdr, EVENT_FORK, parent);
	e->child_pid = child_pid;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(handle_exit, struct task_struct *p)
{
	struct exit_event *e;
	__u32 tgid;
	__u8 one = 1;

	/* Fires for every thread. do_exit has already decremented signal->live,
	 * so zero means this is the last thread of the process. */
	if (BPF_CORE_READ(p, signal, live.counter) != 0)
		return 0;

	/* Threads that exit together can all see zero: the decrement and this
	 * check are not atomic. A NOEXIST insert is, so only the first thread
	 * reports. Any other error still reports: a duplicate beats a loss.
	 * Compare as int: before 6.4 the verifier turns this helper into a
	 * direct call to an int-returning map op, upper 32 bits not extended. */
	tgid = BPF_CORE_READ(p, tgid);
	if ((int)bpf_map_update_elem(&exit_reported, &tgid, &one, BPF_NOEXIST) == -EEXIST)
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	fill_header(&e->hdr, EVENT_EXIT, p);
	e->exit_code = BPF_CORE_READ(p, exit_code);

	bpf_ringbuf_submit(e, 0);
	return 0;
}
