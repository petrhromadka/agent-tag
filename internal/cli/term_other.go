//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !windows

package cli

// fdIsTerminal is false on systems that are not release targets, where
// 'agent-tag init' then needs --yes or --interactive.
func fdIsTerminal(uintptr) bool { return false }
