//go:build !unix && !windows

package safefile

import "os"

// Systems without file locks (not a release target) run unlocked.
func lockFile(*os.File) error    { return nil }
func tryLockFile(*os.File) error { return nil }
func unlockFile(*os.File) error  { return nil }
