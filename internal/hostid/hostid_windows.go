//go:build windows

package hostid

import "golang.org/x/sys/windows/registry"

// machineID reads the MachineGuid that Windows makes at installation.
func machineID() (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "", ErrNone
	}
	defer k.Close()
	v, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return "", ErrNone
	}
	return v, nil
}
