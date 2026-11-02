/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Picks the vmlinux.h for the architecture bpf2go is compiling for. */
#pragma once

#if defined(__TARGET_ARCH_x86)
#include "vmlinux/x86_64/vmlinux.h"
#elif defined(__TARGET_ARCH_arm64)
#include "vmlinux/aarch64/vmlinux.h"
#else
#error "leash supports only x86 and arm64"
#endif
