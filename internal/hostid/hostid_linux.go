//go:build linux

package hostid

import "os"

// machineID reads the systemd machine id, or the D-Bus copy of it.
func machineID() (string, error) {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
			return string(b), nil
		}
	}
	return "", ErrNone
}
