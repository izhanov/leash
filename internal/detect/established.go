//go:build linux

package detect

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
)

// TCP states in /proc/net/tcp.
const (
	tcpEstablished = "01"
	tcpSynSent     = "02"
)

// Established finds processes with a TCP connection open or opening to an
// address in m, the LLMEndpoints map: agents that connected before leashd
// knew the address. Returns the endpoint value from m by tgid.
func Established(m *ebpf.Map) (map[uint32]uint32, error) {
	byInode := map[string]uint32{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if err := scanTCP(f, m, byInode); err != nil {
			return nil, err
		}
	}
	found := map[uint32]uint32{}
	if len(byInode) == 0 {
		return found, nil
	}

	fds, err := filepath.Glob("/proc/[0-9]*/fd/*")
	if err != nil {
		return nil, err
	}
	for _, fd := range fds {
		link, err := os.Readlink(fd)
		if err != nil || !strings.HasPrefix(link, "socket:[") {
			continue
		}
		ep, ok := byInode[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")]
		if !ok {
			continue
		}
		pid, err := strconv.ParseUint(strings.Split(fd, "/")[2], 10, 32)
		if err == nil {
			found[uint32(pid)] = ep
		}
	}
	return found, nil
}

// scanTCP adds the socket inodes of connections to endpoints listed in a
// /proc/net/tcp{,6} file. A connection still in its handshake counts: one
// that started just before its address was added is often still there.
func scanTCP(path string, m *ebpf.Map, byInode map[string]uint32) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		// sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 || (fields[3] != tcpEstablished && fields[3] != tcpSynSent) {
			continue
		}
		remote, err := parseProcAddr(fields[2])
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		uid, err := strconv.ParseUint(fields[7], 10, 32)
		if err != nil {
			return fmt.Errorf("%s: bad uid %q", path, fields[7])
		}
		var ep uint32
		if m.Lookup(Key(remote, uint32(uid)), &ep) == nil || m.Lookup(Key(remote, AnyUID), &ep) == nil {
			byInode[fields[9]] = ep
		}
	}
	return sc.Err()
}

// parseProcAddr parses "0100007F:2AF8": the address as 32-bit words in
// host byte order, then the port.
func parseProcAddr(s string) (netip.AddrPort, error) {
	addrHex, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	raw, err := hex.DecodeString(addrHex)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("bad port %q", s)
	}
	var b [16]byte
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	var a netip.Addr
	if len(raw) == 4 {
		a = netip.AddrFrom4([4]byte(b[:4]))
	} else {
		a = netip.AddrFrom16(b)
	}
	return netip.AddrPortFrom(a, uint16(port)), nil
}
