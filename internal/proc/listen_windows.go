package proc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	afInet  = 2
	afInet6 = 23
	// tcpTableOwnerPIDListener is TCP_TABLE_OWNER_PID_LISTENER: the sockets
	// in the LISTEN state with the id of the process that owns each.
	tcpTableOwnerPIDListener = 3
)

// Listeners returns the TCP sockets in the LISTEN state that belong to the
// processes in pids, read with GetExtendedTcpTable for IPv4 and IPv6. The
// table lists every account's sockets with the owning process id.
func Listeners(pids []int) ([]Listener, error) {
	want := make(map[int]bool, len(pids))
	for _, p := range pids {
		want[p] = true
	}
	var out []Listener
	for _, family := range []uint32{afInet, afInet6} {
		data, err := tcpTable(family)
		if err != nil {
			return nil, fmt.Errorf("GetExtendedTcpTable: %w", err)
		}
		for _, l := range parseTcpTable(data, family == afInet6) {
			if want[l.PID] {
				out = append(out, l)
			}
		}
	}
	return out, nil
}

// tcpTable calls GetExtendedTcpTable until its buffer is large enough.
func tcpTable(family uint32) ([]byte, error) {
	size := uint32(16 << 10)
	for range 8 {
		buf := make([]byte, size)
		r, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, //nolint:gosec // a Win32 call takes the buffer and its size by address
			uintptr(family), tcpTableOwnerPIDListener, 0)
		switch windows.Errno(r) {
		case 0:
			return buf[:size], nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 4 << 10 // the table can grow between the two calls
		default:
			return nil, windows.Errno(r)
		}
	}
	return nil, errors.New("the table kept growing")
}

// parseTcpTable reads a MIB_TCPTABLE_OWNER_PID or MIB_TCP6TABLE_OWNER_PID: a
// DWORD count, then the rows. A v4 row is state, local address, local port,
// remote address, remote port, owning pid (six DWORDs); a v6 row is local
// address (16 bytes), scope id, local port, remote address (16 bytes), scope
// id, remote port, state, owning pid. The port is in network byte order in
// the low 16 bits of its DWORD.
func parseTcpTable(data []byte, v6 bool) []Listener {
	if len(data) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(data))
	rowSize := 24
	if v6 {
		rowSize = 56
	}
	var out []Listener
	for i := range n {
		off := 4 + i*rowSize
		if off+rowSize > len(data) {
			break
		}
		row := data[off : off+rowSize]
		var addr netip.Addr
		var port, pid uint32
		if v6 {
			var b [16]byte
			copy(b[:], row[:16])
			addr = netip.AddrFrom16(b)
			port = binary.LittleEndian.Uint32(row[20:])
			pid = binary.LittleEndian.Uint32(row[52:])
		} else {
			addr = netip.AddrFrom4([4]byte(row[4:8]))
			port = binary.LittleEndian.Uint32(row[8:])
			pid = binary.LittleEndian.Uint32(row[20:])
		}
		p := int(port&0xff)<<8 | int(port>>8&0xff)
		out = append(out, Listener{PID: int(pid), Addr: addr.String(), Port: p})
	}
	return out
}

// maxEnvBytes bounds how much of a process's environment block is read.
const maxEnvBytes = 1 << 20

// EnvValue returns the value of the environment variable name of process
// pid, read from the environment block in the process's PEB. It needs
// PROCESS_QUERY_INFORMATION and PROCESS_VM_READ, which an account has on its
// own processes (and an administrator on others); it fails on a protected
// process, a process of another bitness, or when the variable is not set.
// Nothing else of the environment is returned or kept. Windows names are
// case insensitive.
func EnvValue(pid int, name string) (string, error) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return "", errors.ErrUnsupported // the offsets below are the 64-bit layout
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid)) //nolint:gosec // a process id is a positive 32-bit value
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var pbi windows.PROCESS_BASIC_INFORMATION
	var n uint32
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), &n); err != nil { //nolint:gosec // an NT API: the struct is passed as an untyped pointer with its length
		return "", err
	}
	if pbi.PebBaseAddress == nil {
		return "", errors.New("no PEB")
	}
	var peb windows.PEB
	if err := readMem(h, uintptr(unsafe.Pointer(pbi.PebBaseAddress)), unsafe.Pointer(&peb), unsafe.Sizeof(peb)); err != nil { //nolint:gosec // the address is in the other process; it is only passed to ReadProcessMemory
		return "", err
	}
	if peb.ProcessParameters == nil {
		return "", errors.New("no process parameters")
	}
	// Read the parameters block up to and including EnvironmentSize.
	need := unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.EnvironmentSize) + unsafe.Sizeof(uintptr(0))
	params := make([]byte, need)
	if err := readMem(h, uintptr(unsafe.Pointer(peb.ProcessParameters)), unsafe.Pointer(&params[0]), need); err != nil { //nolint:gosec // see above
		return "", err
	}
	envPtr := *(*uintptr)(unsafe.Pointer(&params[unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.Environment)]))   //nolint:gosec // reading a field of the buffer just filled
	size := *(*uintptr)(unsafe.Pointer(&params[unsafe.Offsetof(windows.RTL_USER_PROCESS_PARAMETERS{}.EnvironmentSize)])) //nolint:gosec // reading a field of the buffer just filled
	if envPtr == 0 || size == 0 {
		return "", errNoEnv
	}
	size = min(size, maxEnvBytes) &^ 1
	raw := make([]byte, size)
	if err := readMem(h, envPtr, unsafe.Pointer(&raw[0]), size); err != nil { //nolint:gosec // the buffer is ours; ReadProcessMemory fills it
		return "", err
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	// The block is NAME=value strings, each ended by NUL, the list by an
	// empty string.
	var env []string
	for _, s := range strings.Split(string(utf16.Decode(u16)), "\x00") {
		if s == "" {
			break
		}
		env = append(env, s)
	}
	if v, ok := envValue(env, name, true); ok {
		return v, nil
	}
	return "", errNoEnv
}

func readMem(h windows.Handle, addr uintptr, dst unsafe.Pointer, size uintptr) error {
	var read uintptr
	if err := windows.ReadProcessMemory(h, addr, (*byte)(dst), size, &read); err != nil {
		return err
	}
	if read != size {
		return fmt.Errorf("short read: %d of %d bytes", read, size)
	}
	return nil
}
