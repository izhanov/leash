// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* File actions by tracked processes, and by any process in the watched
 * directories. LSM hooks run once the kernel has found the file, so paths
 * come from the dentry tree, not from syscall arguments: agents open files
 * as "/proc/self/fd/28/notes.txt". */

#include "leash.h"
#include "path.h"
#include "scope.h"
#include "policy.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* A file record is built here, then copied to the ring buffer at its real
 * size. One slot per CPU, sized in Go. kprobes run with preemption off.
 * paths holds the path and the target back to back. */
struct file_buf {
	struct file_event e;
	char paths[2 * LEASH_PATH_MAX];
	struct path_work work;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct file_buf);
} file_bufs SEC(".maps");

/* Read-only opens already reported. A process reads the same file many times:
 * Claude Code opened one file 15 times in one task. start_time tells a
 * process from a later one with the same pid. A write gets a new inode when
 * done by rename, so repeated reads after it are still reported. */
struct open_key {
	__u64 start_time;
	__u64 ino;
	__u32 tgid;
	__u32 dev;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct open_key);
	__type(value, __u8);
} opens_seen SEC(".maps");

const struct file_event *unused_file __attribute__((unused));

#define LEASH_PATH_MASK (LEASH_PATH_MAX - 1)

static __always_inline __u64 current_session(void)
{
	return session_of(bpf_get_current_pid_tgid() >> 32);
}

/* Directories whose files are reported whoever touches them: what an agent
 * did before it was found, and what people do next to it. Written by leashd
 * from -watch. */

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct dir_key);
	__type(value, __u8);
} watched_dirs SEC(".maps");

#define LEASH_WATCH_DEPTH 32 /* directories above the file */

/* Whether dentry is a watched directory or lies under one, by the inodes of
 * its ancestors: a symlink, ".." or chroot does not get around it. The walk
 * stays on one filesystem, so what is mounted inside a watched directory is
 * not under it, and a file deeper than LEASH_WATCH_DEPTH is missed. A name
 * that does not exist yet has no inode and matches from its directory up. */
static __noinline bool under_watched(struct dentry *dentry)
{
	struct dir_key key = {};
	struct dentry *parent;
	int i;

	key.dev = BPF_CORE_READ(dentry, d_sb, s_dev);
#pragma clang loop unroll(disable)
	for (i = 0; i <= LEASH_WATCH_DEPTH; i++) {
		key.ino = BPF_CORE_READ(dentry, d_inode, i_ino);
		if (bpf_map_lookup_elem(&watched_dirs, &key))
			return true;
		parent = BPF_CORE_READ(dentry, d_parent);
		if (parent == dentry)
			break;
		dentry = parent;
	}
	return false;
}

/* Whether to report an action on dentry by the current process: it is in a
 * session, or the scope takes it in. The session check comes first, so a
 * process outside sessions pays for the walk only when something is watched. */
static __always_inline bool wanted(__u64 sid, struct dentry *dentry)
{
	struct scope_settings *s;

	if (sid)
		return true;
	s = outside_scope();
	if (!s)
		return false;
	if (s->host)
		return true;
	return s->watching && under_watched(dentry);
}

/* Starts a record for op on dentry in session. */
static __always_inline struct file_buf *file_begin(__u64 session, __u32 op,
						   struct dentry *dentry)
{
	struct file_buf *b;
	__u32 cpu = bpf_get_smp_processor_id();

	b = bpf_map_lookup_elem(&file_bufs, &cpu);
	if (!b)
		return NULL;
	fill_header(&b->e.hdr, EVENT_FILE, (struct task_struct *)bpf_get_current_task(),
		    session);
	b->e.op = op;
	/* d_inode is NULL for a name that does not exist yet; the failed read
	 * leaves ino at 0. A failed open has no dentry at all. */
	b->e.ino = dentry ? BPF_CORE_READ(dentry, d_inode, i_ino) : 0;
	b->e.dev = dentry ? BPF_CORE_READ(dentry, d_sb, s_dev) : 0;
	b->e.flags = 0;
	b->e.mode = 0;
	b->e.err = 0;
	b->e.path_len = 0;
	b->e.target_len = 0;
	b->e.path_truncated = 0;
	b->e.target_truncated = 0;
	b->e.verdict = VERDICT_NONE;
	b->e.access = 0;
	b->e.rule_id = 0;
	return b;
}

/* Arguments of an open(2) in progress, by thread: see open_exit. */
struct open_args {
	__u64 filename; /* user pointer */
	__s32 dfd;
	__u32 flags;
};

/* LRU: a thread killed inside open(2) never reaches the exit. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); /* tid */
	__type(value, struct open_args);
} open_args SEC(".maps");

#define SIGKILL 9

/* Records in b that rule r denies the action, and acts on it where BPF LSM
 * does not: that enforcer is lsm.bpf.c, on the same hook right after this
 * program. SIGKILL comes as the syscall returns, so the action itself still
 * happens: a read is stopped before the process sees a byte, but a file is
 * already deleted or cut. */
static __always_inline void file_deny(struct file_buf *b, const struct policy_rule *r,
				      __u32 access)
{
	struct policy_opts *c = policy_settings();
	__u32 tid = (__u32)bpf_get_current_pid_tgid();

	b->e.rule_id = r->id;
	b->e.access = r->deny & access;
	b->e.verdict = VERDICT_AUDIT;
	if (!r->enforce || !c)
		return;
	if (c->enforcer == ENFORCER_LSM) {
		b->e.verdict = VERDICT_DENIED;
		/* The open fails with EPERM: do not report it once more. */
		bpf_map_delete_elem(&open_args, &tid);
	} else if (c->enforcer == ENFORCER_KILL) {
		b->e.verdict = VERDICT_KILLED;
		bpf_send_signal(SIGKILL);
	}
}

/* Applies the rules to a write to x, and to y if not NULL. */
static __always_inline void file_policy(struct file_buf *b, __u64 sid,
					struct dentry *x, struct dentry *y)
{
	struct policy_rule r = {};

	if (policy_check(sid, x, LEASH_ACCESS_WRITE, &r) ||
	    (y && policy_check(sid, y, LEASH_ACCESS_WRITE, &r)))
		file_deny(b, &r, LEASH_ACCESS_WRITE);
}

/* Applies the rules to giving from a new name, to: a rename or a hard link.
 * A rule of either kind on from denies it: under its new name the file
 * would be out of the rule's reach. */
static __always_inline void file_policy_move(struct file_buf *b, __u64 sid,
					     struct dentry *from, struct dentry *to)
{
	struct policy_rule r = {};

	if (policy_check(sid, from, LEASH_ACCESS_ANY, &r))
		file_deny(b, &r, LEASH_ACCESS_ANY);
	else if (policy_check(sid, to, LEASH_ACCESS_WRITE, &r))
		file_deny(b, &r, LEASH_ACCESS_WRITE);
}

static __always_inline void put_path(struct file_buf *b, struct dentry *dentry,
				     struct vfsmount *mnt)
{
	__u32 pos, len;

	pos = resolve_path(&b->work, dentry, mnt, &b->e.path_truncated);
	len = (LEASH_PATH_MAX - pos) & LEASH_PATH_MASK;
	bpf_probe_read_kernel(b->paths, len, &b->work.buf[pos & LEASH_PATH_MASK]);
	b->e.path_len = len;
}

/* The target goes right after the path. */
static __always_inline void put_target(struct file_buf *b, struct dentry *dentry,
				       struct vfsmount *mnt)
{
	__u32 off = b->e.path_len & LEASH_PATH_MASK;
	__u32 pos, len;

	pos = resolve_path(&b->work, dentry, mnt, &b->e.target_truncated);
	len = (LEASH_PATH_MAX - pos) & LEASH_PATH_MASK;
	bpf_probe_read_kernel(&b->paths[off], len, &b->work.buf[pos & LEASH_PATH_MASK]);
	b->e.target_len = len;
}

static __always_inline void file_submit(struct file_buf *b)
{
	__u32 size = sizeof(b->e) + (b->e.path_len & LEASH_PATH_MASK) +
		     (b->e.target_len & LEASH_PATH_MASK);

	if (bpf_ringbuf_output(&events, b, size, 0))
		count_drop();
}

SEC("kprobe/security_file_open")
int BPF_KPROBE(handle_file_open, struct file *file)
{
	__u64 sid;
	struct task_struct *task;
	struct dentry *dentry;
	struct file_buf *b;
	struct open_key key = {};
	struct policy_rule rule = {};
	__u32 flags, access;
	bool denied;
	__u8 one = 1;

	sid = current_session();
	dentry = BPF_CORE_READ(file, f_path.dentry);
	if (!wanted(sid, dentry))
		return 0;

	flags = BPF_CORE_READ(file, f_flags);
	access = open_access(flags);
	denied = policy_check(sid, dentry, access, &rule);
	/* Every attempt a rule has a say about is reported. */
	if (!denied && (flags & LEASH_O_ACCMODE) == 0) { /* O_RDONLY */
		task = (struct task_struct *)bpf_get_current_task();
		key.start_time = BPF_CORE_READ(task, group_leader, start_time);
		key.ino = BPF_CORE_READ(dentry, d_inode, i_ino);
		key.tgid = bpf_get_current_pid_tgid() >> 32;
		key.dev = BPF_CORE_READ(dentry, d_sb, s_dev);
		/* Compare as int, see handle_exit in process.bpf.c. */
		if ((int)bpf_map_update_elem(&opens_seen, &key, &one, BPF_NOEXIST) == -EEXIST)
			return 0;
	}

	b = file_begin(sid, FILE_OPEN, dentry);
	if (!b)
		return 0;
	b->e.flags = flags;
	if (denied)
		file_deny(b, &rule, access);
	put_path(b, dentry, BPF_CORE_READ(file, f_path.mnt));
	file_submit(b);
	return 0;
}

/* Creating and truncating a file, reported only when a rule has a say: with
 * BPF LSM a denied open(2) with O_CREAT stops here and never gets to
 * security_file_open. */
SEC("kprobe/security_path_mknod")
int BPF_KPROBE(handle_mknod, const struct path *dir, struct dentry *dentry, umode_t mode)
{
	struct policy_rule rule = {};
	struct file_buf *b;
	__u64 sid;

	sid = current_session();
	if (!policy_check(sid, dentry, LEASH_ACCESS_WRITE, &rule))
		return 0;
	b = file_begin(sid, FILE_CREATE, dentry);
	if (!b)
		return 0;
	b->e.mode = mode;
	file_deny(b, &rule, LEASH_ACCESS_WRITE);
	put_path(b, dentry, BPF_CORE_READ(dir, mnt));
	file_submit(b);
	return 0;
}

SEC("kprobe/security_path_truncate")
int BPF_KPROBE(handle_truncate, const struct path *path)
{
	struct policy_rule rule = {};
	struct dentry *dentry;
	struct file_buf *b;
	__u64 sid;

	sid = current_session();
	dentry = BPF_CORE_READ(path, dentry);
	if (!policy_check(sid, dentry, LEASH_ACCESS_WRITE, &rule))
		return 0;
	b = file_begin(sid, FILE_TRUNCATE, dentry);
	if (!b)
		return 0;
	file_deny(b, &rule, LEASH_ACCESS_WRITE);
	put_path(b, dentry, BPF_CORE_READ(path, mnt));
	file_submit(b);
	return 0;
}

/* A unix socket with a path: connecting to it hands work to whoever listens,
 * a service manager for one, whose processes are in no session. To a rule
 * it is a write to the socket file. Sockets without a path, abstract ones
 * among them, have no file to put a rule on. */
static __always_inline int unix_report(struct sock *peer)
{
	struct unix_sock *u = (struct unix_sock *)peer;
	struct policy_rule rule = {};
	struct dentry *dentry;
	struct file_buf *b;
	__u64 sid;

	sid = current_session();
	if (!sid)
		return 0;
	dentry = BPF_CORE_READ(u, path.dentry);
	if (!dentry || !policy_check(sid, dentry, LEASH_ACCESS_WRITE, &rule))
		return 0;
	b = file_begin(sid, FILE_SOCKET, dentry);
	if (!b)
		return 0;
	file_deny(b, &rule, LEASH_ACCESS_WRITE);
	put_path(b, dentry, BPF_CORE_READ(u, path.mnt));
	file_submit(b);
	return 0;
}

SEC("kprobe/security_unix_stream_connect")
int BPF_KPROBE(handle_unix_connect, struct sock *sock, struct sock *other)
{
	return unix_report(other);
}

SEC("kprobe/security_unix_may_send")
int BPF_KPROBE(handle_unix_send, struct socket *sock, struct socket *other)
{
	return unix_report(BPF_CORE_READ(other, sk));
}

/* Failed opens. security_file_open runs only once the kernel has found the
 * file and checked its permission bits, so an open that fails with ENOENT
 * or EACCES never reaches it: `cat notes/hello.tx` on a missing file would
 * leave no trace. The syscall tracepoints see every open; entry keeps the
 * arguments by thread, exit reports the open if it failed. There is no dentry
 * to walk up from, so outside sessions a failed open is reported in the host
 * scope only, not for the watched directories. */
#define LEASH_AT_FDCWD -100
/* creat(2) is open(2) with these flags; the values are the same on x86 and
 * arm64. */
#define LEASH_CREAT_FLAGS (01 | 0100 | 01000) /* O_WRONLY|O_CREAT|O_TRUNC */

static __always_inline int open_enter(__u64 filename, __s32 dfd, __u32 flags)
{
	struct open_args a = { .filename = filename, .dfd = dfd, .flags = flags };
	__u32 tid = (__u32)bpf_get_current_pid_tgid();

	if (!current_session() && !host_scope())
		return 0;
	bpf_map_update_elem(&open_args, &tid, &a, BPF_ANY);
	return 0;
}

/* The directory a relative name starts from: the cwd for AT_FDCWD, else the
 * directory open as dfd. 0 if there is none to be found. */
static __always_inline struct dentry *open_base(__s32 dfd, struct vfsmount **mnt)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct file **fds;
	struct file *f = NULL;

	if (dfd == LEASH_AT_FDCWD) {
		*mnt = BPF_CORE_READ(task, fs, pwd.mnt);
		return BPF_CORE_READ(task, fs, pwd.dentry);
	}
	if (dfd < 0 || (__u32)dfd >= BPF_CORE_READ(task, files, fdt, max_fds))
		return NULL;
	fds = BPF_CORE_READ(task, files, fdt, fd);
	bpf_probe_read_kernel(&f, sizeof(f), &fds[dfd]);
	if (!f)
		return NULL;
	*mnt = BPF_CORE_READ(f, f_path.mnt);
	return BPF_CORE_READ(f, f_path.dentry);
}

static __always_inline int open_exit(long ret)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct open_args *p, a;
	struct file_buf *b;
	struct dentry *base;
	struct vfsmount *mnt = NULL;
	__u64 sid;
	long n;

	p = bpf_map_lookup_elem(&open_args, &tid);
	if (!p)
		return 0;
	a = *p;
	bpf_map_delete_elem(&open_args, &tid);
	if (ret >= 0)
		return 0;
	sid = current_session();
	if (!sid && !host_scope())
		return 0;

	b = file_begin(sid, FILE_OPEN, NULL);
	if (!b)
		return 0;
	b->e.flags = a.flags;
	b->e.err = ret;
	n = bpf_probe_read_user_str(b->paths, LEASH_PATH_MAX, (const char *)a.filename);
	if (n <= 0)
		return 0;
	b->e.path_len = n - 1;
	b->e.path_truncated = n == LEASH_PATH_MAX;
	if (b->paths[0] != '/') {
		base = open_base(a.dfd, &mnt);
		if (base)
			put_target(b, base, mnt);
	}
	file_submit(b);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat_enter(struct trace_event_raw_sys_enter *ctx)
{
	return open_enter(ctx->args[1], (__s32)ctx->args[0], (__u32)ctx->args[2]);
}

SEC("tracepoint/syscalls/sys_exit_openat")
int handle_openat_exit(struct trace_event_raw_sys_exit *ctx)
{
	return open_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int handle_openat2_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u64 flags = 0;

	bpf_probe_read_user(&flags, sizeof(flags),
			    (void *)ctx->args[2] + bpf_core_field_offset(struct open_how, flags));
	return open_enter(ctx->args[1], (__s32)ctx->args[0], (__u32)flags);
}

SEC("tracepoint/syscalls/sys_exit_openat2")
int handle_openat2_exit(struct trace_event_raw_sys_exit *ctx)
{
	return open_exit(ctx->ret);
}

/* open(2) and creat(2) exist on x86 only; the loader skips them elsewhere. */
SEC("tracepoint/syscalls/sys_enter_open")
int handle_open_enter(struct trace_event_raw_sys_enter *ctx)
{
	return open_enter(ctx->args[0], LEASH_AT_FDCWD, (__u32)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_exit_open")
int handle_open_exit(struct trace_event_raw_sys_exit *ctx)
{
	return open_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_creat")
int handle_creat_enter(struct trace_event_raw_sys_enter *ctx)
{
	return open_enter(ctx->args[0], LEASH_AT_FDCWD, LEASH_CREAT_FLAGS);
}

SEC("tracepoint/syscalls/sys_exit_creat")
int handle_creat_exit(struct trace_event_raw_sys_exit *ctx)
{
	return open_exit(ctx->ret);
}

/* Also the last step of an atomic write: Claude Code's Edit and Write create
 * notes.txt.tmp.<pid>.<hex> and rename it over notes.txt. */
SEC("kprobe/security_path_rename")
int BPF_KPROBE(handle_rename, const struct path *old_dir, struct dentry *old_dentry,
	       const struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
	__u64 sid;
	struct file_buf *b;

	sid = current_session();
	if (!wanted(sid, old_dentry) && !wanted(sid, new_dentry))
		return 0;
	b = file_begin(sid, FILE_RENAME, old_dentry);
	if (!b)
		return 0;
	b->e.flags = flags;
	file_policy_move(b, sid, old_dentry, new_dentry);
	put_path(b, old_dentry, BPF_CORE_READ(old_dir, mnt));
	put_target(b, new_dentry, BPF_CORE_READ(new_dir, mnt));
	file_submit(b);
	return 0;
}

SEC("kprobe/security_path_unlink")
int BPF_KPROBE(handle_unlink, const struct path *dir, struct dentry *dentry)
{
	__u64 sid;
	struct file_buf *b;

	sid = current_session();
	if (!wanted(sid, dentry))
		return 0;
	b = file_begin(sid, FILE_UNLINK, dentry);
	if (!b)
		return 0;
	file_policy(b, sid, dentry, NULL);
	put_path(b, dentry, BPF_CORE_READ(dir, mnt));
	file_submit(b);
	return 0;
}

SEC("kprobe/security_path_mkdir")
int BPF_KPROBE(handle_mkdir, const struct path *dir, struct dentry *dentry, umode_t mode)
{
	__u64 sid;
	struct file_buf *b;

	sid = current_session();
	if (!wanted(sid, dentry))
		return 0;
	b = file_begin(sid, FILE_MKDIR, dentry);
	if (!b)
		return 0;
	b->e.mode = mode;
	file_policy(b, sid, dentry, NULL);
	put_path(b, dentry, BPF_CORE_READ(dir, mnt));
	file_submit(b);
	return 0;
}

SEC("kprobe/security_path_rmdir")
int BPF_KPROBE(handle_rmdir, const struct path *dir, struct dentry *dentry)
{
	__u64 sid;
	struct file_buf *b;

	sid = current_session();
	if (!wanted(sid, dentry))
		return 0;
	b = file_begin(sid, FILE_RMDIR, dentry);
	if (!b)
		return 0;
	file_policy(b, sid, dentry, NULL);
	put_path(b, dentry, BPF_CORE_READ(dir, mnt));
	file_submit(b);
	return 0;
}

SEC("kprobe/security_path_chmod")
int BPF_KPROBE(handle_chmod, const struct path *path, umode_t mode)
{
	__u64 sid;
	struct dentry *dentry;
	struct file_buf *b;

	sid = current_session();
	dentry = BPF_CORE_READ(path, dentry);
	if (!wanted(sid, dentry))
		return 0;
	b = file_begin(sid, FILE_CHMOD, dentry);
	if (!b)
		return 0;
	b->e.mode = mode;
	file_policy(b, sid, dentry, NULL);
	put_path(b, dentry, BPF_CORE_READ(path, mnt));
	file_submit(b);
	return 0;
}

/* A hard link stays on one mount, so new_dir's mount serves both paths. */
SEC("kprobe/security_path_link")
int BPF_KPROBE(handle_link, struct dentry *old_dentry, const struct path *new_dir,
	       struct dentry *new_dentry)
{
	__u64 sid;
	struct vfsmount *mnt;
	struct file_buf *b;

	sid = current_session();
	if (!wanted(sid, old_dentry) && !wanted(sid, new_dentry))
		return 0;
	b = file_begin(sid, FILE_LINK, old_dentry);
	if (!b)
		return 0;
	mnt = BPF_CORE_READ(new_dir, mnt);
	file_policy_move(b, sid, old_dentry, new_dentry);
	put_path(b, old_dentry, mnt);
	put_target(b, new_dentry, mnt);
	file_submit(b);
	return 0;
}

/* path is the new link; target is what it points to, as written, possibly
 * relative and possibly dangling. */
SEC("kprobe/security_path_symlink")
int BPF_KPROBE(handle_symlink, const struct path *dir, struct dentry *dentry,
	       const char *old_name)
{
	__u64 sid;
	struct file_buf *b;
	__u32 off;
	long n;

	sid = current_session();
	if (!wanted(sid, dentry))
		return 0;
	b = file_begin(sid, FILE_SYMLINK, dentry);
	if (!b)
		return 0;
	file_policy(b, sid, dentry, NULL);
	put_path(b, dentry, BPF_CORE_READ(dir, mnt));
	off = b->e.path_len & LEASH_PATH_MASK;
	n = bpf_probe_read_kernel_str(&b->paths[off], LEASH_PATH_MAX, old_name);
	if (n > 0) {
		b->e.target_len = n - 1;
		b->e.target_truncated = n == LEASH_PATH_MAX;
	}
	file_submit(b);
	return 0;
}
