// Package halt reads and writes the emergency halt order of docs/halt.md: one
// signed file, halt.jws, in the machine policy directory (every account) or
// in the user's store (this account), that stops the agents until it is
// cleared. The hook, 'run' and 'wrap', the gateway and 'watch --enforce' ask
// Read what is in force.
//
// A halt can only refuse, so everything here fails closed: a file that is
// there and cannot be used (it does not parse, its signature fails, its
// signer is not trusted, the machine's file is not administrator-owned) halts
// every agent, with the reason on the entry, rather than being ignored.
package halt

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// FileName is the halt order's file name, in the policy directory and in the
// store.
const FileName = "halt.jws"

// maxFile bounds a halt file that is read.
const maxFile = 16 << 10

// Where an order was found.
const (
	SourceMachine = "machine"
	SourceUser    = "user"
)

// Place is one directory a halt order may sit in.
type Place struct {
	// Source is SourceMachine or SourceUser.
	Source string
	// Dir holds FileName.
	Dir string
	// Check, when set, must accept the file (the machine's: owned by an
	// administrator and writable by nobody else).
	Check func(path string) error
}

// Path returns the order's file.
func (p Place) Path() string { return filepath.Join(p.Dir, FileName) }

// Entry is a halt order found in a place, or the reason a file there cannot be
// used.
type Entry struct {
	Source string
	Path   string
	// Halt is the order, nil when Err is set.
	Halt *tag.Halt
	// Err says why a file that is there does not count as an order. Such an
	// entry still halts every agent.
	Err error
}

// ID returns the halt id, or "invalid" for a file that cannot be used.
func (e Entry) ID() string {
	if e.Halt == nil {
		return "invalid"
	}
	return e.Halt.ID
}

// Covers reports whether the entry halts the agent under the tag id.
func (e Entry) Covers(tagID string) bool { return e.Halt == nil || e.Halt.Covers(tagID) }

// CoversKey is Covers for an owner key id, as the gateway has it.
func (e Entry) CoversKey(kid string) bool { return e.Halt == nil || e.Halt.CoversKey(kid) }

// Reason is the reason of the order, or why the file is not usable.
func (e Entry) Reason() string {
	if e.Halt == nil {
		return "the halt file " + e.Path + " cannot be used (" + firstLine(e.Err) + "): fix it or clear it with 'agent-tag halt --clear'"
	}
	return e.Halt.Reason
}

func firstLine(err error) string {
	if err == nil {
		return "unknown"
	}
	s := err.Error()
	for i, c := range s {
		if c == '\n' {
			return s[:i]
		}
	}
	return s
}

// State is what is in force: every order found, in the order the places were
// given.
type State []Entry

// For returns the first entry that halts the agent under the tag id, or nil.
func (s State) For(tagID string) *Entry {
	for i := range s {
		if s[i].Covers(tagID) {
			return &s[i]
		}
	}
	return nil
}

// ForKey returns the first entry that halts the agents of the owner key kid
// (empty: not known), or nil.
func (s State) ForKey(kid string) *Entry {
	for i := range s {
		if s[i].CoversKey(kid) {
			return &s[i]
		}
	}
	return nil
}

// Any returns the first entry, or nil when nothing is halted.
func (s State) Any() *Entry {
	if len(s) == 0 {
		return nil
	}
	return &s[0]
}

// Read looks in each place for a halt order. Nothing is read beyond a stat
// when no place has the file (the hook runs for every tool call), and trust is
// asked for only then; the owner keys it returns verify the orders.
func Read(places []Place, trust func() (tag.TrustSet, error)) State {
	var found []Place
	for _, p := range places {
		if p.Dir == "" {
			continue
		}
		if _, err := os.Lstat(p.Path()); err == nil || !errors.Is(err, os.ErrNotExist) {
			found = append(found, p)
		}
	}
	if len(found) == 0 {
		return nil
	}
	keys, terr := trust()
	var out State
	for _, p := range found {
		e := Entry{Source: p.Source, Path: p.Path()}
		if p.Check != nil {
			e.Err = p.Check(p.Path())
		}
		switch {
		case e.Err != nil:
		case terr != nil:
			e.Err = fmt.Errorf("the trusted owner keys cannot be read: %w", terr)
		default:
			e.Halt, e.Err = readFile(p.Path(), keys)
		}
		out = append(out, e)
	}
	return out
}

func readFile(path string, keys tag.TrustSet) (*tag.Halt, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxFile)
	}
	return tag.ParseHalt(string(data), keys)
}

// Write stores a signed halt order in the place, replacing an earlier one.
func Write(p Place, token string) error {
	return safefile.Write(p.Path(), []byte(token+"\n"), 0o644)
}

// Clear removes the halt order of each place and returns the paths it
// removed. A place without one is not an error.
func Clear(places []Place) ([]string, error) {
	var removed []string
	for _, p := range places {
		if p.Dir == "" {
			continue
		}
		err := os.Remove(p.Path())
		switch {
		case err == nil:
			removed = append(removed, p.Path())
		case errors.Is(err, os.ErrNotExist):
		default:
			return removed, err
		}
	}
	return removed, nil
}
