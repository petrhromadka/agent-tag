package proc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// StartTime returns the creation time of process pid.
func StartTime(pid int) (time.Time, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return time.Time{}, err
	}
	if int(kp.Proc.P_pid) != pid {
		return time.Time{}, fmt.Errorf("process %d not found", pid)
	}
	tv := kp.Proc.P_starttime
	return time.Unix(int64(tv.Sec), int64(tv.Usec)*1000), nil
}

// ExePath returns the path of the executable image of process pid, as the
// kernel recorded it at exec time (KERN_PROCARGS2).
func ExePath(pid int) (string, error) {
	p, _, err := procArgs(pid)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("process %d was started with the relative path %q", pid, p)
	}
	return p, nil
}

// procArgs reads KERN_PROCARGS2: an int32 argc, the NUL-terminated
// executable path, NUL padding, then argc NUL-terminated arguments.
func procArgs(pid int) (exe string, args []string, err error) {
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", nil, err
	}
	if len(buf) < 5 {
		return "", nil, errors.New("empty process arguments")
	}
	argc := int(int32(binary.LittleEndian.Uint32(buf[:4])))
	rest := buf[4:]
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return string(rest), nil, nil
	}
	exe, rest = string(rest[:i]), rest[i:]
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	for len(args) < argc && len(rest) > 0 {
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			args = append(args, string(rest))
			break
		}
		args = append(args, string(rest[:j]))
		rest = rest[j+1:]
	}
	return exe, args, nil
}

// Inspect returns what the operating system says about process pid. The
// image path and command line are left empty when they cannot be read.
func Inspect(pid int) (Info, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return Info{}, err
	}
	if int(kp.Proc.P_pid) != pid {
		return Info{}, fmt.Errorf("process %d not found", pid)
	}
	tv := kp.Proc.P_starttime
	in := Info{PID: pid, PPID: int(kp.Eproc.Ppid), Start: time.Unix(int64(tv.Sec), int64(tv.Usec)*1000)}
	comm := kp.Proc.P_comm[:]
	if i := bytes.IndexByte(comm, 0); i >= 0 {
		comm = comm[:i]
	}
	in.Name = string(comm)
	if exe, args, err := procArgs(pid); err == nil {
		if filepath.IsAbs(exe) {
			in.Exe, in.Name = exe, baseName(exe)
		}
		in.CommandLine = strings.Join(args, " ")
	}
	return in, nil
}

// ExeSHA256 returns the SHA-256 of the executable image of process pid.
func ExeSHA256(pid int) (string, error) {
	p, err := ExePath(pid)
	if err != nil {
		return "", err
	}
	return FileSHA256(p)
}
