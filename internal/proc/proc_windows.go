package proc

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const stillActive = 259

func open(pid int) (windows.Handle, error) {
	return windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid)) //nolint:gosec // a process id is a positive 32-bit value
}

// StartTime returns the creation time of process pid.
func StartTime(pid int) (time.Time, error) {
	h, err := open(pid)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	return startTimeOf(h)
}

func startTimeOf(h windows.Handle) (time.Time, error) {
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
	defer func() { _ = windows.CloseHandle(h) }()
	return exePathOf(h)
}

func exePathOf(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf)) //nolint:gosec // the buffer is a few KiB, far below 2^32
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
	h, err := open(pid)
	if err != nil {
		return Info{}, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if in.Start, err = startTimeOf(h); err != nil {
		return Info{}, err
	}
	if exe, err := exePathOf(h); err == nil {
		in.Exe, in.Name = exe, baseName(exe)
	}
	in.CommandLine, _ = commandLineOf(h)
	return in, nil
}

// Processes returns every process of a Toolhelp snapshot of the process
// table but the idle process. A process that cannot be opened (a protected
// process, or another account's without administrator rights) has a zero
// Start and only its image file name.
func Processes() ([]Info, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(snap) }()
	users := userCache{}
	var out []Info
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == 0 {
			continue // the idle process
		}
		in := Info{PID: int(e.ProcessID), PPID: int(e.ParentProcessID), Name: windows.UTF16ToString(e.ExeFile[:])}
		if h, err := open(in.PID); err == nil {
			if start, err := startTimeOf(h); err == nil {
				in.Start = start
				if exe, err := exePathOf(h); err == nil {
					in.Exe, in.Name = exe, baseName(exe)
				}
				in.CommandLine, _ = commandLineOf(h)
				if sid := tokenSID(h); sid != nil {
					in.User = users.lookup(sid.String(), func(string) string { return accountName(sid) })
				}
			}
			_ = windows.CloseHandle(h)
		}
		out = append(out, in)
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return out, nil
}

// tokenSID returns the user SID of the process's access token, or nil.
func tokenSID(h windows.Handle) *windows.SID {
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return nil
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil
	}
	sid, err := tu.User.Sid.Copy()
	if err != nil {
		return nil
	}
	return sid
}

// accountName returns DOMAIN\name of a SID, as user.Current names the
// current account, or "".
func accountName(sid *windows.SID) string {
	account, domain, _, err := sid.LookupAccount("")
	switch {
	case err != nil:
		return ""
	case domain == "":
		return account
	}
	return domain + `\` + account
}

// snapshotEntry finds process pid in a snapshot of the process table, which
// records each process's parent id and image file name.
func snapshotEntry(pid int) (windows.ProcessEntry32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return windows.ProcessEntry32{}, err
	}
	defer func() { _ = windows.CloseHandle(snap) }()
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if int(e.ProcessID) == pid {
			return e, nil
		}
	}
	return windows.ProcessEntry32{}, fmt.Errorf("process %d not found", pid)
}

// commandLineOf reads the command line of a process
// (ProcessCommandLineInformation, Windows 8.1 and later).
func commandLineOf(h windows.Handle) (string, error) {
	// The longest command line (65535 bytes) after its UNICODE_STRING header.
	buf := make([]byte, 64<<10+64)
	var n uint32
	if err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)), &n); err != nil { //nolint:gosec // an NT API: the buffer is passed as an untyped pointer with its length
		return "", err
	}
	us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0])) //nolint:gosec // the API filled the buffer with a UNICODE_STRING header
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
	defer func() { _ = windows.CloseHandle(h) }()
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == stillActive
}

// zombie is always false on Windows: an exited process is no longer
// Alive.
func zombie(int) bool { return false }
