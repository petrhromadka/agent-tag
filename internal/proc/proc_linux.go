package proc

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// userHZ is the unit of the start time in /proc/<pid>/stat. The kernel
// reports it in USER_HZ, which is 100 on every Linux architecture.
const userHZ = 100

// StartTime returns the creation time of process pid.
func StartTime(pid int) (time.Time, error) {
	st, err := readStat(pid)
	if err != nil {
		return time.Time{}, err
	}
	return st.start, nil
}

type stat struct {
	ppid    int
	start   time.Time
	kthread bool
	// zombie is set for a process that has exited and waits for its parent
	// to read its status (state Z), or is being reaped (X).
	zombie bool
}

// pfKThread is the flag of a kernel thread in /proc/<pid>/stat (PF_KTHREAD).
const pfKThread = 0x00200000

// readStat reads the parent id and the creation time of process pid from
// /proc/<pid>/stat.
func readStat(pid int) (stat, error) {
	boot, err := bootTime()
	if err != nil {
		return stat{}, err
	}
	return readStatAt(pid, boot)
}

// readStatAt is readStat with the boot time already read.
func readStatAt(pid int, boot time.Time) (stat, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return stat{}, err
	}
	// The command name (field 2) is in parentheses and may contain spaces
	// or parentheses, so split after the last ')'. The remaining fields
	// start at field 3; the parent id is field 4, the flags field 9, the
	// start time field 22.
	i := bytes.LastIndexByte(data, ')')
	if i < 0 {
		return stat{}, errors.New("unexpected /proc stat format")
	}
	fields := strings.Fields(string(data[i+1:]))
	if len(fields) < 20 {
		return stat{}, errors.New("unexpected /proc stat format")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return stat{}, fmt.Errorf("unexpected /proc parent id: %w", err)
	}
	ticks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil {
		return stat{}, fmt.Errorf("unexpected /proc start time: %w", err)
	}
	flags, _ := strconv.ParseUint(fields[6], 10, 64)
	state := fields[0]
	return stat{ppid: ppid, start: boot.Add(time.Duration(ticks) * (time.Second / userHZ)), kthread: flags&pfKThread != 0, zombie: state == "Z" || state == "X"}, nil
}

// Processes returns the processes in /proc, without kernel threads. Every
// process's creation time can be read; the image path of another account's
// process only by root.
func Processes() ([]Info, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	boot, err := bootTime()
	if err != nil {
		return nil, err
	}
	users := userCache{}
	var out []Info
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		st, err := readStatAt(pid, boot)
		if err != nil || st.kthread {
			continue // exited since the directory was read, or a kernel thread
		}
		in := Info{PID: pid, PPID: st.ppid, Start: st.start}
		fill(&in)
		if uid := realUID(pid); uid != "" {
			in.User = users.lookup(uid, unixUserName)
		}
		out = append(out, in)
	}
	return out, nil
}

// realUID returns the real user id of process pid, from the Uid line of
// /proc/<pid>/status ("Uid: real effective saved filesystem").
func realUID(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(v); len(f) > 0 {
				return f[0]
			}
		}
	}
	return ""
}

// Inspect returns what the operating system says about process pid. The
// image path and command line are left empty when they cannot be read
// (a process of another user).
func Inspect(pid int) (Info, error) {
	st, err := readStat(pid)
	if err != nil {
		return Info{}, err
	}
	in := Info{PID: pid, PPID: st.ppid, Start: st.start}
	fill(&in)
	return in, nil
}

// fill reads the image path, command line and name of in.PID.
func fill(in *Info) {
	pid := in.PID
	if exe, err := ExePath(pid); err == nil {
		in.Exe, in.Name = exe, baseName(exe)
	}
	if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		if data = bytes.TrimRight(data, "\x00"); len(data) > 0 {
			in.CommandLine = joinArgs(strings.Split(string(data), "\x00"))
		}
	}
	if in.Name == "" {
		if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
			in.Name = strings.TrimSpace(string(data))
		}
	}
}

func bootTime() (time.Time, error) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return time.Time{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "btime "); ok {
			sec, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return time.Time{}, err
			}
			return time.Unix(sec, 0), nil
		}
	}
	if err := sc.Err(); err != nil {
		return time.Time{}, err
	}
	return time.Time{}, errors.New("no btime in /proc/stat")
}

// ExePath returns the path of the executable image of process pid.
func ExePath(pid int) (string, error) {
	p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(p, " (deleted)"), nil
}

// ExeSHA256 returns the SHA-256 of the executable image of process pid.
// /proc/<pid>/exe opens the image the process actually runs, even when the
// file was replaced or deleted after the process started.
func ExeSHA256(pid int) (string, error) {
	return FileSHA256(fmt.Sprintf("/proc/%d/exe", pid))
}

// zombie reports whether process pid has exited and only waits to be
// reaped.
func zombie(pid int) bool {
	st, err := readStat(pid)
	return err == nil && st.zombie
}
