/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Event layouts shared with Go: bpf2go generates matching Go structs. */
#pragma once

#define LEASH_COMM_LEN     16
#define LEASH_FILENAME_LEN 256
/* Power of two: the size mask in handle_exec relies on it. */
#define LEASH_ARGS_MAX     32768
/* Power of two: path.h masks offsets with it. Matches PATH_MAX. */
#define LEASH_PATH_MAX     4096

enum event_type {
	EVENT_EXEC = 1,
	EVENT_FORK = 2,
	EVENT_EXIT = 3,
	EVENT_FILE_OPEN = 4,
};

struct event_header {
	__u64 time_ns;   /* CLOCK_BOOTTIME */
	__u64 cgroup_id;
	__u32 type;      /* enum event_type */
	__u32 pid;       /* thread group id */
	__u32 tid;
	__u32 ppid;      /* real parent's thread group id */
	__u32 uid;
	char comm[LEASH_COMM_LEN];
};

/* Variable size: args_len bytes of argv follow the struct in the record,
 * NUL-separated as in /proc/<pid>/cmdline. */
struct exec_event {
	struct event_header hdr;
	__u32 args_len;  /* bytes of argv after the struct */
	__u32 args_size; /* full argv size; larger than args_len if cut */
	char filename[LEASH_FILENAME_LEN];
};

struct fork_event {
	struct event_header hdr; /* the parent */
	__u32 child_pid;
};

struct exit_event {
	struct event_header hdr;
	/* Raw task->exit_code: status in bits 8-15, signal in bits 0-6. */
	__s32 exit_code;
};

/* Variable size: path_len bytes of the path follow the struct, no NUL. */
struct file_event {
	struct event_header hdr;
	__u64 ino;
	__u32 dev;      /* kernel dev_t: major << 20 | minor */
	__u32 flags;    /* open(2) flags */
	__u32 path_len;
	__u8 path_truncated;
};
