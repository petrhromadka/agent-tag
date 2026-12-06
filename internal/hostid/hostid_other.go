//go:build !linux && !darwin && !windows

package hostid

import "os"

// machineID reads /etc/hostid, which FreeBSD and some other systems keep.
func machineID() (string, error) {
	if b, err := os.ReadFile("/etc/hostid"); err == nil && len(b) > 0 {
		return string(b), nil
	}
	return "", ErrNone
}
