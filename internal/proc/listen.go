package proc

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// errNoEnv says that the environment variable asked for is not set.
var errNoEnv = errors.New("environment variable not set")

// Listener is a TCP socket in the LISTEN state and the process that owns it.
// Only TCP is read: the local model runners and agent servers this is for
// speak HTTP or WebSocket.
type Listener struct {
	PID int
	// Addr is the bound address as an IP literal ("127.0.0.1", "0.0.0.0",
	// "::", "::1", "192.0.2.10"); "" when it could not be read.
	Addr string
	Port int
}

// Loopback reports whether the socket is reachable only from this machine:
// it is bound to a loopback address (127.0.0.0/8, ::1, or the IPv4 loopback
// in an IPv4-mapped address). The wildcard addresses 0.0.0.0 and :: are not
// loopback: they accept connections on every interface.
func (l Listener) Loopback() bool { return LoopbackAddr(l.Addr) }

// LoopbackAddr reports whether an IP literal is a loopback address. An
// address that is not an IP literal is not loopback, so that a reading that
// went wrong counts as exposed rather than hidden.
func LoopbackAddr(addr string) bool {
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]"))
	if err != nil {
		return false
	}
	return a.Unmap().IsLoopback()
}

// ProcessListeners returns the listeners of the processes in pids, as read
// from the operating system: the ones this account may see. A process that
// cannot be read has none. Listeners reads the whole socket table; this
// keeps only the wanted processes.
func ProcessListeners(pids []int) (map[int][]Listener, error) {
	all, err := Listeners(pids)
	if err != nil {
		return nil, err
	}
	want := make(map[int]bool, len(pids))
	for _, p := range pids {
		want[p] = true
	}
	out := map[int][]Listener{}
	for _, l := range all {
		if want[l.PID] {
			out[l.PID] = append(out[l.PID], l)
		}
	}
	return out, nil
}

// parseLsof reads the output of 'lsof -nP -iTCP -sTCP:LISTEN -F pn': a "p"
// line starts a process, each "n" line after it is one socket name:
// "127.0.0.1:11434", "*:1234", "[::1]:8080". macOS has no /proc, and lsof
// ships with it.
func parseLsof(out []byte) []Listener {
	var res []Listener
	pid := 0
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if len(line) < 2 {
			continue
		}
		switch line[0] {
		case 'p':
			pid, _ = strconv.Atoi(line[1:])
		case 'n':
			if pid <= 0 {
				continue
			}
			name := line[1:]
			if i := strings.Index(name, "->"); i >= 0 {
				continue // a connection, not a listening socket
			}
			i := strings.LastIndexByte(name, ':')
			if i < 0 {
				continue
			}
			port, err := strconv.Atoi(name[i+1:])
			if err != nil || port <= 0 || port > 65535 {
				continue
			}
			addr := strings.TrimSuffix(strings.TrimPrefix(name[:i], "["), "]")
			switch addr {
			case "*":
				addr = "0.0.0.0" // lsof writes the IPv4 and IPv6 wildcard as *
			case "":
				continue
			}
			res = append(res, Listener{PID: pid, Addr: addr, Port: port})
		}
	}
	return res
}

// parseProcArgs2 splits KERN_PROCARGS2 data (macOS): an int32 argc, the
// NUL-terminated executable path, NUL padding, argc NUL-terminated arguments
// and then the NUL-terminated environment strings.
func parseProcArgs2(buf []byte) (exe string, args, env []string) {
	if len(buf) < 5 {
		return "", nil, nil
	}
	argc := int(int32(binary.LittleEndian.Uint32(buf[:4]))) //nolint:gosec // argc is a signed int the kernel stores as 32 bits
	rest := buf[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return string(rest), nil, nil
	}
	exe, rest = string(rest[:i]), rest[i:]
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	next := func() (string, bool) {
		if len(rest) == 0 {
			return "", false
		}
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			s := string(rest)
			rest = nil
			return s, true
		}
		s := string(rest[:j])
		rest = rest[j+1:]
		return s, true
	}
	for len(args) < argc {
		s, ok := next()
		if !ok {
			return exe, args, nil
		}
		args = append(args, s)
	}
	for {
		s, ok := next()
		if !ok || s == "" {
			break
		}
		env = append(env, s)
	}
	return exe, args, env
}

// envValue returns the value of name in NAME=value strings, and whether it
// is set. Only the wanted variable is returned: an environment holds secrets
// and nothing else of it is kept.
func envValue(env []string, name string, foldCase bool) (string, bool) {
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if k == name || (foldCase && strings.EqualFold(k, name)) {
			return v, true
		}
	}
	return "", false
}
