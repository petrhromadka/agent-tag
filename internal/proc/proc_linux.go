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
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return time.Time{}, err
	}
	// The command name (field 2) is in parentheses and may contain spaces
	// or parentheses, so split after the last ')'. The remaining fields
	// start at field 3; the start time is field 22.
	i := bytes.LastIndexByte(data, ')')
	if i < 0 {
		return time.Time{}, errors.New("unexpected /proc stat format")
	}
	fields := strings.Fields(string(data[i+1:]))
	if len(fields) < 20 {
		return time.Time{}, errors.New("unexpected /proc stat format")
	}
	ticks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("unexpected /proc start time: %w", err)
	}
	boot, err := bootTime()
	if err != nil {
		return time.Time{}, err
	}
	return boot.Add(time.Duration(ticks) * (time.Second / userHZ)), nil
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
