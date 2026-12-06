package respond

import "os"

// terminate ends process pid. Windows has no gentle request to a console-less process, so force makes no
// difference: the process is terminated at once.
func terminate(pid int, force bool) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}
