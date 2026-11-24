/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* What is reported about processes outside agent sessions (D25). Process
 * events come for the whole host always. File events come for the watched
 * directories, see file.bpf.c; with host set, every file event and connect
 * comes. */
#pragma once

#include "leash.h"

struct scope_settings {
	__u32 host;     /* report files and connects of every process */
	__u32 self;     /* leashd's tgid, never reported outside sessions: its
			 * reads of /proc were up to 46% of all events. Stale
			 * while leashd is down, until the next one writes its own */
	__u32 watching; /* watched_dirs is not empty: saves the walk if it is */
};

/* One entry, written by leashd. Zero until then: nothing outside sessions. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scope_settings);
} scope SEC(".maps");

/* The settings for the current process when it is outside sessions; NULL if
 * nothing of it is to be reported. */
static __always_inline struct scope_settings *outside_scope(void)
{
	__u32 zero = 0;
	struct scope_settings *s = bpf_map_lookup_elem(&scope, &zero);

	if (!s || s->self == (__u32)(bpf_get_current_pid_tgid() >> 32))
		return NULL;
	return s;
}

static __always_inline bool host_scope(void)
{
	struct scope_settings *s = outside_scope();

	return s && s->host;
}
