package ssf

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Entry is a SET that was received and revokes: one line of the local
// revocation input.
type Entry struct {
	// File is where the SET is kept.
	File string
	// Issuer and JTI identify the SET; Transmitter is the configured name of
	// the transmitter.
	Issuer, JTI, Transmitter string
	// Event is the short name of the event (session-revoked,
	// credential-change, credential-compromise, ...).
	Event string
	// Revokes is RevokesCredential or RevokesSession.
	Revokes string
	// Subject is who the event is about.
	Subject Subject
	// At is when the event happened, Received when this machine received it.
	At, Received time.Time
	// Reason is the reason_admin of the event.
	Reason string
}

// Label is the enforcement reason of an agent the entry revokes: "SSF:
// session-revoked from https://idp.example.com/".
func (e Entry) Label() string { return "SSF: " + e.Event + " from " + e.Issuer }

// Covers reports whether the entry revokes the agent. A credential-level
// event revokes it whenever it started; a session-level one only an agent that
// started at or before the event (start is the zero time for an agent whose
// start is not known, which a session event covers: the safe reading).
func (e Entry) Covers(t Target, start time.Time) bool {
	if !e.Subject.Matches(t) {
		return false
	}
	if e.Revokes == RevokesSession && !start.IsZero() && start.After(e.At.Add(sessionSlack)) {
		return false
	}
	return true
}

// sessionSlack is how much after the event a process may have started and
// still count as a session the event revoked: the two clocks differ.
const sessionSlack = time.Second

// State is the local revocation input of the SETs this machine received.
type State struct {
	Entries []Entry
	// Problems name the kept SETs that were left out because they no longer
	// verify (the transmitter's keys changed, the file was edited).
	Problems []string
}

// For returns the entry that revokes the agent, the credential-level ones
// first, then the newest; nil when none does.
func (s State) For(t Target, start time.Time) *Entry {
	var best *Entry
	for i := range s.Entries {
		e := &s.Entries[i]
		if !e.Covers(t, start) {
			continue
		}
		if best == nil || (best.Revokes == RevokesSession && e.Revokes == RevokesCredential) ||
			(best.Revokes == e.Revokes && e.At.After(best.At)) {
			best = e
		}
	}
	return best
}

// ReadState reads the received SETs, verifying each again against the
// configuration, so that a file somebody dropped into the directory counts
// for nothing. A configuration without a receiver section gives an empty
// state.
func ReadState(h Home, c *Config, now time.Time) State {
	var st State
	if c == nil || c.Receiver == nil {
		return st
	}
	rc, err := NewReceiver(h, c)
	if err != nil {
		return st
	}
	rc.Now = func() time.Time { return now }
	files, err := os.ReadDir(h.ReceivedDir())
	if err != nil {
		return st
	}
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".jws") {
			continue
		}
		path := filepath.Join(h.ReceivedDir(), f.Name())
		b, err := os.ReadFile(path)
		if err != nil {
			st.Problems = append(st.Problems, fmt.Sprintf("%s: %v", f.Name(), err))
			continue
		}
		acc, err := rc.Verify(strings.TrimSpace(string(b)))
		if err != nil {
			st.Problems = append(st.Problems, fmt.Sprintf("%s: %v", f.Name(), err))
			continue
		}
		if acc.Revokes == "" {
			continue
		}
		e := Entry{File: path, Issuer: acc.SET.Issuer, JTI: acc.SET.JTI, Transmitter: acc.Transmitter, Event: acc.Event,
			Revokes: acc.Revokes, Subject: acc.SET.Subject, At: acc.At, Reason: acc.Reason}
		if info, err := f.Info(); err == nil {
			e.Received = info.ModTime()
		}
		st.Entries = append(st.Entries, e)
	}
	sort.Slice(st.Entries, func(i, j int) bool { return st.Entries[i].At.Before(st.Entries[j].At) })
	return st
}

// Reader reads the state at most once in a TTL, for a caller that asks for
// every request (the gateway).
type Reader struct {
	Home   Home
	Config func() (*Config, error)
	TTL    time.Duration

	mu    sync.Mutex
	state State
	read  time.Time
}

// State returns the cached state, reading it again when it is older than the
// TTL. A configuration that cannot be read gives an empty state.
func (r *Reader) State() State {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.read.IsZero() && time.Since(r.read) < r.TTL {
		return r.state
	}
	r.read = time.Now()
	c, err := r.Config()
	if err != nil || c == nil {
		r.state = State{}
		return r.state
	}
	r.state = ReadState(r.Home, c, time.Now())
	return r.state
}

// Clear removes the kept SETs: the one of a jti, or every one. It returns the
// number removed.
func Clear(h Home, jti string) (int, error) {
	files, err := os.ReadDir(h.ReceivedDir())
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	n := 0
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".jws") {
			continue
		}
		path := filepath.Join(h.ReceivedDir(), f.Name())
		if jti != "" {
			b, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			set, err := ParseSET(strings.TrimSpace(string(b)))
			if err != nil || set.JTI != jti {
				continue
			}
		}
		if err := os.Remove(path); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
