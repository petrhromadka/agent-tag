//go:build darwin

package hostid

import (
	"context"
	"os/exec"
	"regexp"
	"time"
)

var platformUUID = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([0-9A-Fa-f-]{36})"`)

// machineID reads the platform UUID of the logic board, which the system
// keeps across reinstalls of macOS.
func machineID() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return "", ErrNone
	}
	if m := platformUUID.FindSubmatch(out); m != nil {
		return string(m[1]), nil
	}
	return "", ErrNone
}
