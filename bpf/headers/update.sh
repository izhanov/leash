#!/usr/bin/env bash
# Fetches third-party BPF headers into bpf/headers/. Re-run to bump versions;
# the results are committed, so builds never need the network.
set -euo pipefail

LIBBPF_VERSION=v1.8.0
# libbpf/vmlinux.h has no releases: pin a commit.
VMLINUX_COMMIT=c32912840154a82205530cd6d498b346ac73a6d1
VMLINUX_KERNEL=6.19

cd "$(dirname "$0")"
mkdir -p bpf vmlinux/x86_64 vmlinux/aarch64

libbpf="https://raw.githubusercontent.com/libbpf/libbpf/${LIBBPF_VERSION}"
for h in bpf_helpers.h bpf_helper_defs.h bpf_tracing.h bpf_core_read.h bpf_endian.h; do
  curl -fsSL "${libbpf}/src/${h}" -o "bpf/${h}"
done
curl -fsSL "${libbpf}/LICENSE.BSD-2-Clause" -o bpf/LICENSE.BSD-2-Clause

vmlinux="https://raw.githubusercontent.com/libbpf/vmlinux.h/${VMLINUX_COMMIT}/include"
for arch in x86_64 aarch64; do
  curl -fsSL "${vmlinux}/${arch}/vmlinux_${VMLINUX_KERNEL}.h" -o "vmlinux/${arch}/vmlinux.h"
done
