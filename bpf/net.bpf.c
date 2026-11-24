// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Network actions: connect(2). A connect to an LLM API is also how an agent
 * is found: the process starts a session, which its descendants inherit. */

#include "leash.h"
#include "scope.h"
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define AF_INET  2
#define AF_INET6 10

/* LLM API addresses, written by leashd from DNS answers. The value is the
 * endpoint's id in leashd's registry, 1 or more. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct endpoint_key);
	__type(value, __u32);
} llm_endpoints SEC(".maps");

const struct connect_event *unused_connect __attribute__((unused));

/* ::ffff:a.b.c.d, an IPv4 connect from a dual-stack socket. */
static __always_inline bool v4_mapped(const struct in6_addr *a)
{
	return a->in6_u.u6_addr32[0] == 0 && a->in6_u.u6_addr32[1] == 0 &&
	       a->in6_u.u6_addr32[2] == bpf_htonl(0xffff);
}

SEC("kprobe/security_socket_connect")
int BPF_KPROBE(handle_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	struct endpoint_key key = {};
	struct connect_event *e;
	struct sockaddr_in6 sin6;
	struct sockaddr_in sin;
	__u32 tgid, *endpoint;
	__u8 detected = 0;
	__u64 sid;

	/* address is the kernel's copy of the caller's sockaddr. */
	key.family = BPF_CORE_READ(address, sa_family);
	if (key.family == AF_INET) {
		if (addrlen < (int)sizeof(sin))
			return 0;
		bpf_probe_read_kernel(&sin, sizeof(sin), address);
		__builtin_memcpy(key.addr, &sin.sin_addr, 4);
		key.port = bpf_ntohs(sin.sin_port);
	} else if (key.family == AF_INET6) {
		if (addrlen < (int)sizeof(sin6))
			return 0;
		bpf_probe_read_kernel(&sin6, sizeof(sin6), address);
		key.port = bpf_ntohs(sin6.sin6_port);
		if (v4_mapped(&sin6.sin6_addr)) {
			key.family = AF_INET;
			__builtin_memcpy(key.addr, &sin6.sin6_addr.in6_u.u6_addr32[3], 4);
		} else {
			__builtin_memcpy(key.addr, &sin6.sin6_addr, 16);
		}
	} else {
		return 0;
	}

	tgid = bpf_get_current_pid_tgid() >> 32;
	key.uid = (__u32)bpf_get_current_uid_gid();
	endpoint = bpf_map_lookup_elem(&llm_endpoints, &key);
	if (!endpoint) {
		key.uid = LEASH_ANY_UID;
		endpoint = bpf_map_lookup_elem(&llm_endpoints, &key);
	}
	sid = session_of(tgid);
	if (!sid && !endpoint) {
		/* Outside sessions: reported in the host scope only. */
		if (!host_scope())
			return 0;
	} else if (!sid) {
		sid = new_session_id();
		/* Compare as int, see handle_exit in process.bpf.c. Another
		 * thread may have started the session first: then join it. */
		if ((int)bpf_map_update_elem(&tracked, &tgid, &sid, BPF_NOEXIST) == 0)
			detected = 1;
		else
			sid = session_of(tgid);
	}

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	fill_header(&e->hdr, EVENT_CONNECT, (struct task_struct *)bpf_get_current_task(), sid);
	__builtin_memcpy(e->addr, key.addr, sizeof(e->addr));
	e->endpoint = endpoint ? *endpoint : 0;
	e->family = key.family;
	e->port = key.port;
	e->detected = detected;
	bpf_ringbuf_submit(e, 0);
	return 0;
}
