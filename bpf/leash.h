/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Maps and helpers shared by all leash BPF objects. Each object gets its own
 * copy of these maps; the loader replaces them with the ones loaded first, so
 * every object writes to the same ring buffer and sees the same tracked set. */
#pragma once

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

#define EEXIST 17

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

/* Session of each process of a watched agent, by tgid: a new session at exec
 * by name (and from /proc at start), inherited at fork, removed at exit.
 * Session ids are random, 63 bits, never 0.
 *
 * Not an LRU map: rules apply by session, and an agent that forks more
 * processes than an LRU holds would push its own entry out and walk free.
 * Sized above what a host runs at once (threads-max is about 63 thousand
 * with 8 GB); entries are allocated as processes join. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, __u32);
	__type(value, __u64);
} tracked SEC(".maps");

static __always_inline __u64 new_session_id(void)
{
	__u64 id = ((__u64)bpf_get_prandom_u32() << 32 | bpf_get_prandom_u32()) >> 1;

	return id ? id : 1;
}

/* 0 if the process is not tracked. */
static __always_inline __u64 session_of(__u32 tgid)
{
	__u64 *sid = bpf_map_lookup_elem(&tracked, &tgid);

	return sid ? *sid : 0;
}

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
					struct task_struct *task, __u64 session)
{
	h->time_ns = bpf_ktime_get_boot_ns();
	h->cgroup_id = bpf_get_current_cgroup_id();
	h->session_id = session;
	h->type = type;
	h->pid = BPF_CORE_READ(task, tgid);
	h->tid = BPF_CORE_READ(task, pid);
	h->ppid = BPF_CORE_READ(task, real_parent, tgid);
	h->uid = (__u32)bpf_get_current_uid_gid();
	BPF_CORE_READ_STR_INTO(&h->comm, task, group_leader, comm);
}
