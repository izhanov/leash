//go:build linux

package main

import (
	"log/slog"
	"net"
	"os"
)

// sdNotify tells systemd about the daemon's state (e.g. "READY=1" or
// "STOPPING=1") over NOTIFY_SOCKET. When leashd is not run under systemd
// Type=notify, NOTIFY_SOCKET is unset and this is a no-op.
func sdNotify(state string) {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		slog.Warn("systemd notify failed", "state", state, "err", err)
		return
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(state)); err != nil {
		slog.Warn("systemd notify write failed", "state", state, "err", err)
	}
}
