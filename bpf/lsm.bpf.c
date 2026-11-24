// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* The enforcer on kernels with BPF LSM (D21): an action a rule denies fails
 * with EPERM before it happens. These programs only decide; the kprobes on
 * the same hooks in file.bpf.c run first and report the attempt. Without BPF
 * LSM this object is not loaded and file.bpf.c kills the process instead. */

#include "leash.h"
#include "policy.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EPERM 1

/* b may be NULL. */
static __always_inline int decide(struct dentry *a, struct dentry *b, __u32 access)
{
	struct policy_rule r = {};
	__u64 sid = session_of(bpf_get_current_pid_tgid() >> 32);

	if (!policy_check(sid, a, access, &r) && !(b && policy_check(sid, b, access, &r)))
		return 0;
	return r.enforce ? -EPERM : 0;
}

/* A rename or a hard link: see file_policy_move in file.bpf.c. */
static __always_inline int decide_move(struct dentry *from, struct dentry *to)
{
	struct policy_rule r = {};
	__u64 sid = session_of(bpf_get_current_pid_tgid() >> 32);

	if (!policy_check(sid, from, LEASH_ACCESS_ANY, &r) &&
	    !policy_check(sid, to, LEASH_ACCESS_WRITE, &r))
		return 0;
	return r.enforce ? -EPERM : 0;
}

/* The session of the current process if it is to be held back, else 0. */
static __always_inline __u64 held_session(struct policy_opts **conf)
{
	__u64 sid = session_of(bpf_get_current_pid_tgid() >> 32);

	if (!sid)
		return 0;
	*conf = policy_settings();
	if (!*conf || !(*conf)->protect)
		return 0;
	return sid;
}

#define LEASH_S_IFMT  0170000
#define LEASH_S_IFBLK 0060000
#define LEASH_S_IFCHR 0020000

/* A disk, or the memory of the machine (mem, kmem, port): through them a
 * process reads and writes any file past every rule, whatever name the
 * device node has. */
static __always_inline bool raw_device(struct file *file)
{
	struct policy_opts *conf;
	__u32 mode, rdev, minor;

	if (!held_session(&conf))
		return false;
	mode = BPF_CORE_READ(file, f_inode, i_mode) & LEASH_S_IFMT;
	if (mode == LEASH_S_IFBLK)
		return true;
	if (mode != LEASH_S_IFCHR)
		return false;
	rdev = BPF_CORE_READ(file, f_inode, i_rdev);
	minor = rdev & 0xfffff;
	return rdev >> 20 == 1 && (minor == 1 || minor == 2 || minor == 4);
}

SEC("lsm/file_open")
int BPF_PROG(lsm_file_open, struct file *file)
{
	int ret = decide(BPF_CORE_READ(file, f_path.dentry), NULL,
			 open_access(BPF_CORE_READ(file, f_flags)));

	if (ret)
		return ret;
	return raw_device(file) ? -EPERM : 0;
}

/* Creating a file: open(2) with O_CREAT makes it before file_open runs. */
SEC("lsm/path_mknod")
int BPF_PROG(lsm_path_mknod, const struct path *dir, struct dentry *dentry)
{
	return decide(dentry, NULL, LEASH_ACCESS_WRITE);
}

SEC("lsm/path_truncate")
int BPF_PROG(lsm_path_truncate, const struct path *path)
{
	return decide(BPF_CORE_READ(path, dentry), NULL, LEASH_ACCESS_WRITE);
}

SEC("lsm/path_unlink")
int BPF_PROG(lsm_path_unlink, const struct path *dir, struct dentry *dentry)
{
	return decide(dentry, NULL, LEASH_ACCESS_WRITE);
}

SEC("lsm/path_mkdir")
int BPF_PROG(lsm_path_mkdir, const struct path *dir, struct dentry *dentry)
{
	return decide(dentry, NULL, LEASH_ACCESS_WRITE);
}

SEC("lsm/path_rmdir")
int BPF_PROG(lsm_path_rmdir, const struct path *dir, struct dentry *dentry)
{
	return decide(dentry, NULL, LEASH_ACCESS_WRITE);
}

SEC("lsm/path_chmod")
int BPF_PROG(lsm_path_chmod, const struct path *path)
{
	return decide(BPF_CORE_READ(path, dentry), NULL, LEASH_ACCESS_WRITE);
}

SEC("lsm/path_symlink")
int BPF_PROG(lsm_path_symlink, const struct path *dir, struct dentry *dentry)
{
	return decide(dentry, NULL, LEASH_ACCESS_WRITE);
}

/* The flags argument came in 5.19 and is not read, so this loads before it. */
SEC("lsm/path_rename")
int BPF_PROG(lsm_path_rename, const struct path *old_dir, struct dentry *old_dentry,
	     const struct path *new_dir, struct dentry *new_dentry)
{
	return decide_move(old_dentry, new_dentry);
}

SEC("lsm/path_link")
int BPF_PROG(lsm_path_link, struct dentry *old_dentry, const struct path *new_dir,
	     struct dentry *new_dentry)
{
	return decide_move(old_dentry, new_dentry);
}

/* A unix socket with a path: see unix_report in file.bpf.c. */
SEC("lsm/unix_stream_connect")
int BPF_PROG(lsm_unix_stream_connect, struct sock *sock, struct sock *other)
{
	struct dentry *dentry = BPF_CORE_READ((struct unix_sock *)other, path.dentry);

	return dentry ? decide(dentry, NULL, LEASH_ACCESS_WRITE) : 0;
}

SEC("lsm/unix_may_send")
int BPF_PROG(lsm_unix_may_send, struct socket *sock, struct socket *other)
{
	struct sock *sk = BPF_CORE_READ(other, sk);
	struct dentry *dentry = BPF_CORE_READ((struct unix_sock *)sk, path.dentry);

	return dentry ? decide(dentry, NULL, LEASH_ACCESS_WRITE) : 0;
}

/* Self-protection. A process of a session, root included, may not reach for
 * what holds it: the BPF programs and maps, leashd, the processes outside
 * its session, or the kernel's own code. Rules on files cover the rest:
 * leashd adds its pins, key and binary to them. Off unless leashd asks. */

#define LEASH_BPF_FS_MAGIC     0xcafe4a11
#define LEASH_PTRACE_ATTACH    0x02 /* PTRACE_MODE_ATTACH */

/* bpf(2): loading programs, and reading or changing maps and links. */
SEC("lsm/bpf")
int BPF_PROG(lsm_bpf, int cmd)
{
	struct policy_opts *conf;

	return held_session(&conf) ? -EPERM : 0;
}

/* Signals to leashd. The hooks and rules outlive it, but nothing would
 * report or take new rules. */
SEC("lsm/task_kill")
int BPF_PROG(lsm_task_kill, struct task_struct *p)
{
	struct policy_opts *conf;

	if (!held_session(&conf))
		return 0;
	return BPF_CORE_READ(p, tgid) == conf->self ? -EPERM : 0;
}

/* Attaching to a process outside the session, by ptrace or through its
 * memory in /proc: it would act with no rules. Its own processes stay
 * open to a debugger. */
SEC("lsm/ptrace_access_check")
int BPF_PROG(lsm_ptrace_access_check, struct task_struct *child, unsigned int mode)
{
	struct policy_opts *conf;
	__u64 sid = held_session(&conf);

	if (!sid || !(mode & LEASH_PTRACE_ATTACH))
		return 0;
	return session_of(BPF_CORE_READ(child, tgid)) == sid ? 0 : -EPERM;
}

/* Unmounting bpffs would drop the pins and detach the hooks. */
SEC("lsm/sb_umount")
int BPF_PROG(lsm_sb_umount, struct vfsmount *mnt)
{
	struct policy_opts *conf;

	if (!held_session(&conf))
		return 0;
	return BPF_CORE_READ(mnt, mnt_sb, s_magic) == LEASH_BPF_FS_MAGIC ? -EPERM : 0;
}

/* Kernel modules, kexec images and the like, from a file or from memory. */
SEC("lsm/kernel_read_file")
int BPF_PROG(lsm_kernel_read_file, struct file *file)
{
	struct policy_opts *conf;

	return held_session(&conf) ? -EPERM : 0;
}

SEC("lsm/kernel_load_data")
int BPF_PROG(lsm_kernel_load_data, int id)
{
	struct policy_opts *conf;

	return held_session(&conf) ? -EPERM : 0;
}
