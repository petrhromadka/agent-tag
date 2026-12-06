//go:build !linux && !darwin && !windows

package proc

import "errors"

// Listeners is not implemented on this operating system.
func Listeners(pids []int) ([]Listener, error) { return nil, errors.ErrUnsupported }

// EnvValue is not implemented on this operating system.
func EnvValue(pid int, name string) (string, error) { return "", errors.ErrUnsupported }
