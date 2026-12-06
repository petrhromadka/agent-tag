//go:build !linux && !darwin && !windows

package proc

import (
	"errors"
	"time"
)

// StartTime is not implemented on this operating system.
func StartTime(pid int) (time.Time, error) { return time.Time{}, errors.ErrUnsupported }

// ExePath is not implemented on this operating system.
func ExePath(pid int) (string, error) { return "", errors.ErrUnsupported }

// Inspect is not implemented on this operating system.
func Inspect(pid int) (Info, error) { return Info{}, errors.ErrUnsupported }

// Processes is not implemented on this operating system.
func Processes() ([]Info, error) { return nil, errors.ErrUnsupported }

// ExeSHA256 is not implemented on this operating system.
func ExeSHA256(pid int) (string, error) { return "", errors.ErrUnsupported }

// zombie is not implemented on this operating system.
func zombie(pid int) bool { return false }
