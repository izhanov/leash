//go:build linux

package export

import (
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"

	leashv1 "github.com/izhanov/leash/api/v1"
)

// LocalHost describes the machine leashd runs on.
func LocalHost(version string) *leashv1.Host {
	h := &leashv1.Host{
		MachineId:     readTrim("/etc/machine-id"),
		BootId:        readTrim("/proc/sys/kernel/random/boot_id"),
		Arch:          runtime.GOARCH,
		LeashdVersion: version,
	}
	h.Hostname, _ = os.Hostname()
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		h.Kernel = unix.ByteSliceToString(u.Release[:])
	}
	return h
}

func readTrim(path string) string {
	b, _ := os.ReadFile(path)
	return strings.TrimSpace(string(b))
}
