//go:build !windows && !darwin

package codesign

import "errors"

// Inspect is not supported on this operating system.
func Inspect(path string) (Info, error) {
	return Info{}, errors.ErrUnsupported
}
