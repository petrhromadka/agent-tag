package proc

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Listeners returns the TCP sockets in the LISTEN state that belong to the
// processes in pids, read from /proc/net/tcp and /proc/net/tcp6 and joined to
// the owning process through the socket inodes in /proc/<pid>/fd. The file
// descriptors of another account's process can only be read by root, so its
// sockets are missing; the sockets of other network namespaces (containers)
// are not in this namespace's table at all.
func Listeners(pids []int) ([]Listener, error) {
	var socks []procSocket
	var firstErr error
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(f)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		socks = append(socks, parseProcNetTCP(data)...)
	}
	if len(socks) == 0 {
		return nil, firstErr
	}
	byInode := make(map[uint64]procSocket, len(socks))
	for _, s := range socks {
		byInode[s.inode] = s
	}
	var out []Listener
	for _, pid := range pids {
		ents, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/fd")
		if err != nil {
			continue // exited, or another account's process
		}
		seen := map[uint64]bool{}
		for _, e := range ents {
			link, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/fd/" + e.Name())
			if err != nil {
				continue
			}
			ino, ok := socketInode(link)
			if !ok || seen[ino] {
				continue
			}
			seen[ino] = true
			if s, ok := byInode[ino]; ok {
				out = append(out, Listener{PID: pid, Addr: s.addr, Port: s.port})
			}
		}
	}
	return out, nil
}

// socketInode returns the inode of a "socket:[12345]" link target.
func socketInode(link string) (uint64, bool) {
	v, ok := strings.CutPrefix(link, "socket:[")
	if !ok {
		return 0, false
	}
	v, ok = strings.CutSuffix(v, "]")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 64)
	return n, err == nil
}

type procSocket struct {
	addr  string
	port  int
	inode uint64
}

// stateListen is the TCP_LISTEN state in /proc/net/tcp.
const stateListen = "0A"

// parseProcNetTCP reads the sockets in the LISTEN state of /proc/net/tcp or
// /proc/net/tcp6. A line is "sl local_address rem_address st ... uid timeout
// inode ...", the address "<hex address>:<hex port>". The address is the
// kernel's in-memory words printed in host byte order: four hex digits per
// byte pair on a little-endian machine reverse each 32-bit word.
func parseProcNetTCP(data []byte) []procSocket {
	var out []procSocket
	for i, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 10 || f[3] != stateListen {
			continue
		}
		addr, port, err := parseProcAddr(f[1])
		if err != nil {
			continue
		}
		inode, err := strconv.ParseUint(f[9], 10, 64)
		if err != nil || inode == 0 {
			continue
		}
		out = append(out, procSocket{addr: addr, port: port, inode: inode})
	}
	return out
}

func parseProcAddr(s string) (string, int, error) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, errors.New("no port")
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return "", 0, err
	}
	raw, err := hex.DecodeString(h)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, fmt.Errorf("unexpected address %q", h)
	}
	// Each 32-bit word is printed from its integer value; put it back in the
	// byte order of the machine that printed it.
	b := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	a, ok := netip.AddrFromSlice(b)
	if !ok {
		return "", 0, fmt.Errorf("unexpected address %q", h)
	}
	return a.String(), int(port), nil
}

// EnvValue returns the value of the environment variable name of process
// pid, as it was when the process started (/proc/<pid>/environ). It fails
// when the process is another account's, has exited, or the variable is not
// set; nothing else of the environment is returned or kept.
func EnvValue(pid int, name string) (string, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
	if err != nil {
		return "", err
	}
	if v, ok := envValue(splitNul(data), name, false); ok {
		return v, nil
	}
	return "", errNoEnv
}

// splitNul splits NUL-separated data (/proc/<pid>/environ) into strings.
func splitNul(data []byte) []string {
	var out []string
	for len(data) > 0 {
		i := bytes.IndexByte(data, 0)
		if i < 0 {
			out = append(out, string(data))
			break
		}
		if i > 0 {
			out = append(out, string(data[:i]))
		}
		data = data[i+1:]
	}
	return out
}
