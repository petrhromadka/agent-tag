package proc

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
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
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", err
	}
	if len(buf) < 5 {
		return "", errors.New("empty process arguments")
	}
	// Layout: int32 argc, then the NUL-terminated executable path.
	path := buf[4:]
	if i := bytes.IndexByte(path, 0); i >= 0 {
		path = path[:i]
	}
	p := string(path)
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("process %d was started with the relative path %q", pid, p)
	}
	return p, nil
}

// ExeSHA256 returns the SHA-256 of the executable image of process pid.
func ExeSHA256(pid int) (string, error) {
	p, err := ExePath(pid)
	if err != nil {
		return "", err
	}
	return FileSHA256(p)
}
