// Package hostid reads a stable identifier of this machine, so that a fleet
// view can tell a renamed host from a new one.
//
// The id is the operating system's own machine id (Linux machine-id, the
// macOS platform UUID, the Windows MachineGuid, the FreeBSD hostid), never
// used as is: it is hashed with a fixed application name, as machine-id(5)
// asks, so the id cannot be matched against ids other programs publish. The
// result looks like "ht1:" and 32 hex digits, and is the same on every run
// until the machine is reinstalled.
package hostid

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
)

// Prefix starts every id this package makes, so an id from the operator
// (a flag, the environment) and one derived from the machine can be told apart.
const Prefix = "ht1:"

// EnvVar names the environment variable that overrides the machine's id, for
// machines where none can be read (containers) or where an inventory already
// has one. Its value is used as given.
const EnvVar = "AGENT_TAG_DEVICE_ID"

// Source says where an id came from.
const (
	SourceFlag    = "flag"
	SourceEnv     = "env"
	SourceMachine = "machine"
	SourceNone    = ""
)

// ErrNone means that this machine has no id that can be read.
var ErrNone = errors.New("this machine has no readable machine id")

// Hash turns the raw machine id into the id agent-tag shows.
func Hash(raw string) string {
	sum := sha256.Sum256([]byte("agent-tag host id\x00" + strings.ToLower(strings.TrimSpace(raw))))
	return Prefix + hex.EncodeToString(sum[:16])
}

// Local returns the id of this machine and where it came from. flag is the
// value of --device-id ("" when not given): it wins over the environment,
// which wins over the machine's own id. The id is "" with an error only when
// all three are missing.
func Local(flag string) (id, source string, err error) {
	if v := clean(flag); v != "" {
		return v, SourceFlag, nil
	}
	if v := clean(os.Getenv(EnvVar)); v != "" {
		return v, SourceEnv, nil
	}
	raw, err := machineID()
	if err != nil {
		return "", SourceNone, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Trim(raw, "0-") == "" {
		return "", SourceNone, ErrNone
	}
	return Hash(raw), SourceMachine, nil
}

// clean trims an operator-given id and drops control characters, so it is
// safe in a file name, a table and a terminal.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > 128 {
		s = s[:128]
	}
	return s
}
