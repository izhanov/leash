/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Rules on directories and files for the processes of agent sessions: what
 * they may not read or write (D3, D20). The rules are data, written by
 * leashd; the programs on the hooks only look them up. */
#pragma once

#include "leash.h"

/* Directories and files with a rule, by inode. A rule on a directory covers
 * everything below it. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct dir_key);
	__type(value, struct policy_rule);
} policy_dirs SEC(".maps");

/* One entry, written by leashd. Zero until then: no rules. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct policy_opts);
} policy_conf SEC(".maps");

#define LEASH_POLICY_DEPTH 32 /* directories above the file */

#define LEASH_O_ACCMODE 3
#define LEASH_O_WRONLY  1
#define LEASH_O_RDWR    2
/* The same values on x86 and arm64. */
#define LEASH_O_TRUNC   01000
#define LEASH_O_APPEND  02000

/* What open(2) with these flags may do to the file. */
static __always_inline __u32 open_access(__u32 flags)
{
	__u32 access = 0;
	__u32 mode = flags & LEASH_O_ACCMODE;

	if (mode != LEASH_O_WRONLY)
		access |= LEASH_ACCESS_READ;
	if (mode != 0 || (flags & (LEASH_O_TRUNC | LEASH_O_APPEND)))
		access |= LEASH_ACCESS_WRITE;
	return access;
}

/* Finds the rule that denies access to dentry: on the file itself or on the
 * nearest directory above it, by inode, so a symlink, ".." or chroot does
 * not get around it. Like under_watched in file.bpf.c, the walk stays on one
 * filesystem and takes LEASH_POLICY_DEPTH levels; a name that does not exist
 * yet matches from its directory up. Returns 1 and fills out if found. */
static __noinline int policy_find(struct dentry *dentry, __u32 access,
				  struct policy_rule *out)
{
	struct dir_key key = {};
	struct policy_rule *r;
	struct dentry *parent;
	int i;

	key.dev = BPF_CORE_READ(dentry, d_sb, s_dev);
#pragma clang loop unroll(disable)
	for (i = 0; i <= LEASH_POLICY_DEPTH; i++) {
		key.ino = BPF_CORE_READ(dentry, d_inode, i_ino);
		r = bpf_map_lookup_elem(&policy_dirs, &key);
		if (r && (r->deny & access)) {
			*out = *r;
			return 1;
		}
		parent = BPF_CORE_READ(dentry, d_parent);
		if (parent == dentry)
			break;
		dentry = parent;
	}
	return 0;
}

static __always_inline struct policy_opts *policy_settings(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&policy_conf, &zero);
}

/* Whether a rule denies a process of session sid this access to dentry.
 * Rules apply inside sessions only, and the walk is skipped when there are
 * none. */
static __always_inline bool policy_check(__u64 sid, struct dentry *dentry,
					 __u32 access, struct policy_rule *out)
{
	struct policy_opts *c;

	if (!sid || !access)
		return false;
	c = policy_settings();
	if (!c || !c->active)
		return false;
	return policy_find(dentry, access, out);
}
