package proc

import (
	"context"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

// lsofTimeout bounds the lsof run: it reads the whole socket table.
const lsofTimeout = 20 * time.Second

// Listeners returns the TCP sockets in the LISTEN state of the processes in
// pids. macOS has no /proc, and the libproc call that lists a process's
// sockets (proc_pidfdinfo) is not in golang.org/x/sys/unix, so this runs
// lsof, which ships with macOS: 'lsof -nP -iTCP -sTCP:LISTEN -F pn'. lsof
// lists only the sockets of the account's own processes unless it runs as
// root. When lsof is missing or fails, the error says so and the scan goes
// on without listeners.
func Listeners(pids []int) ([]Listener, error) {
	ctx, cancel := context.WithTimeout(context.Background(), lsofTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pn").Output()
	if err != nil && len(out) == 0 {
		return nil, err
	}
	// lsof exits 1 when it lists nothing for some of its filters; its output
	// is what counts.
	want := make(map[int]bool, len(pids))
	for _, p := range pids {
		want[p] = true
	}
	var res []Listener
	for _, l := range parseLsof(out) {
		if want[l.PID] {
			res = append(res, l)
		}
	}
	return res, nil
}

// EnvValue returns the value of the environment variable name of process
// pid, as it was when the process started (KERN_PROCARGS2). It fails when
// the process is another account's (without root), has exited, or the
// variable is not set; nothing else of the environment is returned or kept.
func EnvValue(pid int, name string) (string, error) {
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", err
	}
	_, _, env := parseProcArgs2(buf)
	if v, ok := envValue(env, name, false); ok {
		return v, nil
	}
	return "", errNoEnv
}
