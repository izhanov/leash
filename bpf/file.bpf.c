// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* File access by tracked processes. LSM hooks run once the kernel has found
 * the file, so paths come from the dentry tree, not from syscall arguments:
 * agents open files as "/proc/self/fd/28/notes.txt". */

#include "leash.h"
#include "path.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* A file record is built here, then copied to the ring buffer at its real
 * size. One slot per CPU, sized in Go. kprobes run with preemption off. */
struct file_buf {
	struct file_event e;
	char path[LEASH_PATH_MAX];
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

#define LEASH_O_ACCMODE 3

SEC("kprobe/security_file_open")
int BPF_KPROBE(handle_file_open, struct file *file)
{
	struct task_struct *task;
	struct inode *inode;
	struct file_buf *b;
	struct file_event *e;
	struct open_key key = {};
	__u32 tgid, cpu, pos, len, flags;
	__u8 one = 1;

	tgid = bpf_get_current_pid_tgid() >> 32;
	if (!bpf_map_lookup_elem(&tracked, &tgid))
		return 0;

	task = (struct task_struct *)bpf_get_current_task();
	inode = BPF_CORE_READ(file, f_inode);
	flags = BPF_CORE_READ(file, f_flags);
	if ((flags & LEASH_O_ACCMODE) == 0) { /* O_RDONLY */
		key.start_time = BPF_CORE_READ(task, group_leader, start_time);
		key.ino = BPF_CORE_READ(inode, i_ino);
		key.tgid = tgid;
		key.dev = BPF_CORE_READ(inode, i_sb, s_dev);
		/* Compare as int, see handle_exit in process.bpf.c. */
		if ((int)bpf_map_update_elem(&opens_seen, &key, &one, BPF_NOEXIST) == -EEXIST)
			return 0;
	}

	cpu = bpf_get_smp_processor_id();
	b = bpf_map_lookup_elem(&file_bufs, &cpu);
	if (!b)
		return 0;
	e = &b->e;
	fill_header(&e->hdr, EVENT_FILE_OPEN, task);
	e->ino = BPF_CORE_READ(inode, i_ino);
	e->dev = BPF_CORE_READ(inode, i_sb, s_dev);
	e->flags = flags;

	pos = resolve_path(&b->work, BPF_CORE_READ(file, f_path.dentry),
			   BPF_CORE_READ(file, f_path.mnt), &e->path_truncated);
	len = (LEASH_PATH_MAX - pos) & (LEASH_PATH_MAX - 1);
	bpf_probe_read_kernel(b->path, len, &b->work.buf[pos & (LEASH_PATH_MAX - 1)]);
	e->path_len = len;

	if (bpf_ringbuf_output(&events, b, sizeof(*e) + len, 0))
		count_drop();
	return 0;
}
