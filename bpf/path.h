/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Absolute path of a dentry, built by walking up the dentry tree the way the
 * kernel's d_path does. bpf_d_path would be simpler, but kprobes and tracepoints
 * may not call it. */
#pragma once

#include "leash.h"

#define LEASH_NAME_MAX    255
#define LEASH_PATH_DEPTH  64 /* path components */
#define LEASH_MOUNT_DEPTH 16 /* mount points crossed on the way up */

/* The path is written backwards from the end of buf. The slack after
 * LEASH_PATH_MAX lets the verifier accept a name copy at any masked offset.
 *
 * pos and names live here, in map memory, and not in registers on purpose.
 * The verifier tracks the range of a register precisely, so every iteration
 * would start in a new state and the walk would blow past its 1M
 * instruction budget. A value loaded from a map is just "some u32" to it:
 * iterations look alike and get pruned, and the masks prove the bounds. */
struct path_work {
	__u32 pos;
	__u32 names;
	char buf[LEASH_PATH_MAX + LEASH_NAME_MAX + 1];
};

static __always_inline struct mount *real_mount(struct vfsmount *mnt)
{
	return (void *)mnt - bpf_core_field_offset(struct mount, mnt);
}

/* Builds the path of dentry on mnt in w and returns where it starts in w->buf;
 * the path runs to LEASH_PATH_MAX, without a NUL. Sets *truncated if leading
 * components were dropped: more than LEASH_PATH_DEPTH of them or
 * LEASH_MOUNT_DEPTH mounts, or longer than LEASH_PATH_MAX - 1. Paths are
 * relative to the root of the mount namespace, as the process sees them. */
static __always_inline __u32 resolve_path(struct path_work *w,
					  struct dentry *dentry,
					  struct vfsmount *vfsmnt,
					  __u8 *truncated)
{
	struct mount *mnt = real_mount(vfsmnt);
	struct dentry *mnt_root = BPF_CORE_READ(vfsmnt, mnt_root);
	struct dentry *parent;
	struct mount *mnt_parent;
	const unsigned char *name;
	__u32 len;
	int i;

	w->pos = LEASH_PATH_MAX;
	w->names = 0;
	*truncated = 1;
	/* Each step adds a name or crosses a mount; one more sees the root. */
#pragma clang loop unroll(disable)
	for (i = 0; i <= LEASH_PATH_DEPTH + LEASH_MOUNT_DEPTH; i++) {
		parent = BPF_CORE_READ(dentry, d_parent);
		if (dentry == mnt_root || dentry == parent) {
			mnt_parent = BPF_CORE_READ(mnt, mnt_parent);
			/* Root of the filesystem but not of a mount, or the
			 * namespace root: the walk is done. */
			if (dentry != mnt_root || mnt == mnt_parent) {
				*truncated = 0;
				break;
			}
			/* Step out of this mount to where it is mounted. */
			dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
			mnt = mnt_parent;
			mnt_root = BPF_CORE_READ(mnt, mnt.mnt_root);
			continue;
		}

		if (w->names == LEASH_PATH_DEPTH)
			break;
		w->names++;
		len = BPF_CORE_READ(dentry, d_name.len);
		if (len > LEASH_NAME_MAX)
			len = LEASH_NAME_MAX;
		/* Keep pos >= 1: the result must fit LEASH_PATH_MAX - 1. */
		if (len + 1 >= w->pos)
			break;
		w->pos -= len + 1;
		name = BPF_CORE_READ(dentry, d_name.name);
		bpf_probe_read_kernel(&w->buf[(w->pos + 1) & (LEASH_PATH_MAX - 1)],
				      len & LEASH_NAME_MAX, name);
		w->buf[w->pos & (LEASH_PATH_MAX - 1)] = '/';
		dentry = parent;
	}

	if (w->pos == LEASH_PATH_MAX) {
		w->pos--;
		w->buf[w->pos & (LEASH_PATH_MAX - 1)] = '/';
	}
	return w->pos;
}
