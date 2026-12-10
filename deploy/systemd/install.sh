#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BIN_DST="/usr/local/bin/leashd"
UNIT_DST="/etc/systemd/system/leashd.service"
ETC_DIR="/etc/leash"
ENV_DST="${ETC_DIR}/leashd.env"

usage() {
	cat <<EOF
Usage: sudo $0 [--uninstall]

Installs leashd as a systemd service:
  - binary: ${BIN_DST}
  - config: ${ENV_DST} (kept on upgrade if already present)
  - unit:   ${UNIT_DST}

Options:
  --uninstall   Stop leashd, unpin BPF hooks, and remove binary and unit file.
  -h, --help    Show this help.

Environment:
  LEASH_BIN     Path to the leashd binary (default: ./leashd or ../../bin/leashd).
EOF
}

require_root() {
	if [[ "$(id -u)" -ne 0 ]]; then
		echo "error: run as root (e.g. sudo $0)" >&2
		exit 1
	fi
}

require_systemd() {
	if [[ "$(uname -s)" != "Linux" ]]; then
		echo "error: leashd requires Linux" >&2
		exit 1
	fi
	if ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
		echo "error: systemd is not running on this host" >&2
		exit 1
	fi
}

find_binary() {
	if [[ -n "${LEASH_BIN:-}" ]]; then
		echo "${LEASH_BIN}"
		return
	fi
	if [[ -f "${SCRIPT_DIR}/leashd" ]]; then
		echo "${SCRIPT_DIR}/leashd"
		return
	fi
	if [[ -f "${SCRIPT_DIR}/../../bin/leashd" ]]; then
		echo "${SCRIPT_DIR}/../../bin/leashd"
		return
	fi
	echo "error: leashd binary not found (expected ${SCRIPT_DIR}/leashd or LEASH_BIN=...)" >&2
	exit 1
}

check_kernel() {
	if [[ ! -f /sys/kernel/btf/vmlinux ]]; then
		echo "warning: /sys/kernel/btf/vmlinux not found; kernel BTF is required for leashd" >&2
	fi
	if ! mountpoint -q /sys/fs/bpf 2>/dev/null; then
		echo "warning: bpffs is not mounted at /sys/fs/bpf (mount with: mount -t bpf bpffs /sys/fs/bpf)" >&2
	fi
	if [[ -r /sys/kernel/security/lsm ]]; then
		if ! grep -qw bpf /sys/kernel/security/lsm; then
			echo "note: BPF LSM is not enabled in /sys/kernel/security/lsm; policy enforcement will kill processes instead of returning EPERM" >&2
		fi
	fi
}

install_service() {
	local bin_src
	bin_src="$(find_binary)"
	if [[ ! -f "${bin_src}" ]]; then
		echo "error: binary not found at ${bin_src}" >&2
		exit 1
	fi

	check_kernel

	# Install binary atomically so upgrading a running service does not hit ETXTBSY.
	install -d -m 0755 "$(dirname "${BIN_DST}")"
	install -m 0755 "${bin_src}" "${BIN_DST}.new"
	mv -f "${BIN_DST}.new" "${BIN_DST}"

	install -d -m 0700 "${ETC_DIR}"
	if [[ ! -f "${ENV_DST}" ]]; then
		install -m 0600 "${SCRIPT_DIR}/leashd.env" "${ENV_DST}"
		echo "created config: ${ENV_DST}"
	else
		echo "kept existing config: ${ENV_DST}"
	fi

	install -m 0644 "${SCRIPT_DIR}/leashd.service" "${UNIT_DST}"

	systemctl daemon-reload
	systemctl enable leashd.service
	systemctl restart leashd.service

	echo ""
	echo "leashd is installed and running."
	echo "  status: systemctl status leashd"
	echo "  logs:   journalctl -u leashd -f"
	echo "  config: ${ENV_DST} (then: sudo systemctl restart leashd)"
}

uninstall_service() {
	systemctl disable --now leashd.service 2>/dev/null || true

	if [[ -x "${BIN_DST}" ]]; then
		"${BIN_DST}" unpin || true
	fi

	rm -f "${UNIT_DST}" "${BIN_DST}"
	systemctl daemon-reload

	echo "leashd has been stopped, unpinned, and removed."
	if [[ -d "${ETC_DIR}" ]]; then
		echo "note: ${ETC_DIR} was left in place; remove it manually if no longer needed."
	fi
}

case "${1:-}" in
	"")
		require_root
		require_systemd
		install_service
		;;
	--uninstall)
		require_root
		require_systemd
		uninstall_service
		;;
	-h|--help)
		usage
		;;
	*)
		usage >&2
		exit 1
		;;
esac
