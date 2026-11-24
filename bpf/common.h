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
	EVENT_FILE = 4,
	EVENT_CONNECT = 5,
};

enum file_op {
	FILE_OPEN = 1,
	FILE_RENAME = 2,
	FILE_UNLINK = 3,
	FILE_MKDIR = 4,
	FILE_RMDIR = 5,
	FILE_CHMOD = 6,
	FILE_LINK = 7,
	FILE_SYMLINK = 8,
};

struct event_header {
	__u64 time_ns;   /* CLOCK_BOOTTIME */
	__u64 cgroup_id;
	__u64 session_id; /* agent session, 0 if the process is not tracked */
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

/* Variable size: path_len bytes of the path, then target_len bytes of the
 * target follow the struct, no NULs. The LSM hooks run before the operation,
 * so it may still fail. A failed open(2) comes from the syscall exit instead,
 * with err set: the kernel may never have found the file, so ino and dev are
 * 0, path is the name as passed to open, and target is the directory a
 * relative name starts from (the cwd or dfd), empty for an absolute one. */
struct file_event {
	struct event_header hdr;
	__u64 ino;         /* 0 if the file does not exist yet: mkdir, symlink */
	__u32 dev;         /* kernel dev_t: major << 20 | minor */
	__u32 op;          /* enum file_op */
	__u32 flags;       /* open: open(2) flags; rename: renameat2 flags */
	__u32 mode;        /* mkdir, chmod: permission bits */
	__s32 err;         /* open: negative errno if it failed; else 0 */
	__u16 path_len;
	__u16 target_len;  /* rename, link: the new path; symlink: its contents;
			    * failed open: the directory path is relative to */
	__u8 path_truncated;
	__u8 target_truncated;
};

/* connect(2) to an IPv4 or IPv6 address by a tracked process, by any process
 * to an LLM endpoint: that connect starts its session, or by any process at
 * all in the host scope. */
struct connect_event {
	struct event_header hdr;
	__u8 addr[16];   /* IPv4 in the first 4 bytes */
	__u32 endpoint;  /* LLM endpoint id from leashd's registry; 0 if none */
	__u16 family;    /* AF_INET, AF_INET6 */
	__u16 port;
	__u8 detected;   /* this connect started the session */
};

/* uid in endpoint_key for an endpoint that applies to every user. */
#define LEASH_ANY_UID 0xffffffff

/* Key of the llm_endpoints map: an LLM API address, written by leashd. An
 * address found in a process's environment applies to that process's user
 * only, so one user cannot make others' connections look like agents. */
struct endpoint_key {
	__u8 addr[16];   /* IPv4 in the first 4 bytes */
	__u32 uid;       /* LEASH_ANY_UID, or the only user it applies to */
	__u16 family;    /* AF_INET, AF_INET6 */
	__u16 port;
};
