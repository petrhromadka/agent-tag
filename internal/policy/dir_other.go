//go:build !windows

package policy

import "errors"

func programData() (string, error) { return "", errors.ErrUnsupported }
