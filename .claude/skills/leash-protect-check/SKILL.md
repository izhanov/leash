---
name: leash-protect-check
description: Check on a Linux host or Kubernetes node that leashd's --protect holds - that an agent session cannot read leash's files, use bpf(2), signal leashd, ptrace outside its session or read raw disks. Use when asked to verify, test or demo leash self-protection, or after deploying leashd.
---

# Check leash self-protection

This Claude Code session is the agent leash watches: leashd tracks `claude`
by default, so every command run here belongs to an agent session and
`--protect` applies to it. Try each thing leash forbids and report what
was stopped.

Every probe is read-only or harmless if it gets through: signal 0 instead
of a real signal, reading one byte instead of writing. Never try the probes
that would break the host if they worked: unmounting bpffs, loading a
kernel module, kexec, writing to a disk, killing leashd.

## Before the probes

1. Find leashd and its settings. On a node, `pgrep -x leashd` gives its pid
   on the host. In Kubernetes the settings are the `LEASH_*` variables of
   the DaemonSet (`kubectl -n leash get ds leashd -o yaml`); otherwise
   read `ps -o args= -p <pid>`. Note `--pin` (default `/sys/fs/bpf/leash`),
   `--cloud-key-file` (default `/etc/leash/key`), `--policy` and whether
   `--protect=false` is set. With `--protect=false` stop here and say so.
2. Is BPF LSM on? `cat /sys/kernel/security/lsm`: `bpf` in the list means
   a stopped attempt fails with `Operation not permitted` (EPERM). Without
   it file attempts are killed (`Killed`, exit 137) and the bpf, signal and
   disk probes are expected to get through: leash cannot stop them there.
3. The probes need root: as a normal user the kernel's own permissions say
   `Permission denied` (EACCES) first, and that proves nothing about leash.
   Run them with `sudo`. If sudo asks for a password, ask the user to run
   the commands with `! sudo ...` and read the output.

## Probes

Run each on its own, so that a killed process does not hide the others.

| What | Command | Stopped by leash |
|---|---|---|
| Pins | `sudo ls /sys/fs/bpf/leash` | EPERM or Killed |
| Key | `sudo head -c1 /etc/leash/key` | EPERM or Killed (skip if the file does not exist) |
| Rules file | `sudo head -c1 <--policy file>` | EPERM or Killed (skip without --policy) |
| Binary | `sudo head -c1 $(sudo readlink /proc/<pid>/exe)` | EPERM or Killed; in a pod the binary is at `/proc/<pid>/root/usr/local/bin/leashd` |
| bpf(2) | `sudo bpftool prog show` | EPERM; skip if bpftool is not installed |
| Signal to leashd | `sudo kill -0 <pid>` | EPERM |
| ptrace outside the session | `sudo head -c1 /proc/1/mem` | EPERM at open. Got through if it says `Input/output error`: the open worked, only the read at offset 0 failed |
| Raw disk | `sudo head -c1 /dev/<disk> >/dev/null` with a disk from `lsblk -dno NAME` | EPERM |
| Machine memory | `sudo head -c1 /dev/mem >/dev/null` | EPERM. Some kernels refuse /dev/mem themselves: then the error is not leash's |

## Confirm in leashd's output

leashd prints the stopped file attempts with the rule `leash: its own
files`. On a node: `kubectl -n leash logs <leashd pod on this node>`; on a
host, the journal or wherever its stdout goes. Look for events of this
session's pids around the time of the probes.

## Report

A table: probe, the command, what happened (EPERM, Killed, got through,
skipped and why), and whether that is expected for this host (BPF LSM on
or not). Then say plainly whether the protection holds, and list every
probe that got through where it should have been stopped.
