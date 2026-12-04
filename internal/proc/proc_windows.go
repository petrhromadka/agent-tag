package proc

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const stillActive = 259

func open(pid int) (windows.Handle, error) {
	return windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
}

// StartTime returns the creation time of process pid.
func StartTime(pid int) (time.Time, error) {
	h, err := open(pid)
	if err != nil {
		return time.Time{}, err
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return time.Time{}, err
	}
	return time.Unix(0, created.Nanoseconds()), nil
}

// ExePath returns the full path of the executable image of process pid.
func ExePath(pid int) (string, error) {
	h, err := open(pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// ExeSHA256 returns the SHA-256 of the executable image of process pid.
func ExeSHA256(pid int) (string, error) {
	p, err := ExePath(pid)
	if err != nil {
		return "", err
	}
	return FileSHA256(p)
}

// Inspect returns what the operating system says about process pid. It
// fails when the process cannot be opened to read its creation time (a
// protected process); without that, a reused parent process id cannot be
// told apart. The image path and command line are left empty when they
// cannot be read.
func Inspect(pid int) (Info, error) {
	entry, err := snapshotEntry(pid)
	if err != nil {
		return Info{}, err
	}
	in := Info{PID: pid, PPID: int(entry.ParentProcessID), Name: windows.UTF16ToString(entry.ExeFile[:])}
	if in.Start, err = StartTime(pid); err != nil {
		return Info{}, err
	}
	if exe, err := ExePath(pid); err == nil {
		in.Exe, in.Name = exe, baseName(exe)
	}
	in.CommandLine, _ = commandLine(pid)
	return in, nil
}

// snapshotEntry finds process pid in a snapshot of the process table, which
// records each process's parent id and image file name.
func snapshotEntry(pid int) (windows.ProcessEntry32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return windows.ProcessEntry32{}, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if int(e.ProcessID) == pid {
			return e, nil
		}
	}
	return windows.ProcessEntry32{}, fmt.Errorf("process %d not found", pid)
}

// commandLine reads the command line of process pid
// (ProcessCommandLineInformation, Windows 8.1 and later).
func commandLine(pid int) (string, error) {
	h, err := open(pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	// The longest command line (65535 bytes) after its UNICODE_STRING header.
	buf := make([]byte, 64<<10+64)
	var n uint32
	if err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)), &n); err != nil {
		return "", err
	}
	us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
	return us.String(), nil
}

// Alive reports whether process pid exists and has not exited.
func Alive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := open(pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == stillActive
}
