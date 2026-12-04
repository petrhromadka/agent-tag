// Package proc reads facts about running processes that EDR tools record
// too: creation time, executable image and its hash, liveness and the
// account. agent-tag stores these facts so that a marker or launch record
// can be checked against the live process (and, later, against EDR data)
// instead of being trusted as written.
package proc

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/user"
	"strconv"
	"time"
)

// StartTolerance is how far two readings of one process's creation time may
// differ and still denote the same process. Linux derives the time from the
// boot time, which is only known to the second.
const StartTolerance = 2 * time.Second

// SameStart reports whether a and b denote the same process start.
func SameStart(a, b time.Time) bool {
	d := a.Sub(b)
	if d < 0 {
		d = -d
	}
	return d <= StartTolerance
}

// FileSHA256 returns the lowercase hex SHA-256 of the file at path.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// User identifies an account: the numeric uid on Unix, the SID on Windows,
// plus the account name (DOMAIN\name on Windows) and, for Windows domain or
// Entra accounts, the user principal name, when they can be resolved.
type User struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	UPN  string `json:"upn,omitempty"`
}

// CurrentUser returns the account this process runs as, without the user
// principal name (see CurrentUPN).
func CurrentUser() User {
	if u, err := user.Current(); err == nil {
		return User{ID: u.Uid, Name: u.Username}
	}
	return User{ID: strconv.Itoa(os.Getuid())}
}

// CurrentUPN returns the user principal name of the account this process
// runs as, or "" when it has none (local accounts, and Unix). On a domain
// joined Windows machine the lookup can wait for a domain controller, so
// callers ask only when they need it.
func CurrentUPN() string { return currentUPN() }

// unixUserName returns the name of the account with the numeric id uid, or
// "" when it has none.
func unixUserName(uid string) string {
	if u, err := user.LookupId(uid); err == nil {
		return u.Username
	}
	return ""
}
