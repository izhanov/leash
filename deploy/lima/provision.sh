#!/bin/bash
# Provisioning for leash dev VMs (Ubuntu 22.04 / 24.04). Runs as root on first boot.
set -eux -o pipefail
export DEBIAN_FRONTEND=noninteractive

# Same version as on the host.
GO_VERSION=1.27.0

apt-get update
apt-get install -y --no-install-recommends \
  build-essential make git jq curl ca-certificates strace \
  clang llvm \
  linux-tools-common "linux-tools-$(uname -r)"

arch=$(dpkg --print-architecture)
if ! /usr/local/go/bin/go version 2>/dev/null | grep -q "go${GO_VERSION} "; then
  rm -rf /usr/local/go
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${arch}.tar.gz" | tar -C /usr/local -xz
fi
echo 'export PATH=/usr/local/go/bin:$HOME/go/bin:$PATH' > /etc/profile.d/go.sh

# CO-RE needs kernel BTF: fail provisioning early if it is missing.
test -f /sys/kernel/btf/vmlinux

# BPF LSM is built in but off: add it to the active security modules, so
# that rules deny with EPERM (D21). Takes effect at the next boot; on arm64
# before 6.4 the kernel cannot attach LSM programs and leashd falls back to
# SIGKILL.
if ! grep -qw bpf /sys/kernel/security/lsm; then
  echo "GRUB_CMDLINE_LINUX=\"\$GRUB_CMDLINE_LINUX lsm=$(cat /sys/kernel/security/lsm),bpf\"" > /etc/default/grub.d/99-leash-lsm.cfg
  update-grub
fi
