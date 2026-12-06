// Package fleet reads a directory of reports that hosts dropped by any
// transport (a file share, rsync, a CI artifact, a connector's push) and
// turns it into a fleet view with history: which hosts there are, how each
// one looked at each time, how the fleet changed between two moments.
//
// The inputs are what the rest of agent-tag already writes: reconcile
// reports and 'scan --json' output (one report per host, or one for many
// hosts), the snapshots of 'agent-tag snapshot' (a reconcile report with a
// "snapshot" member that says when and where it was taken), and gateway
// logs. The package reads no telemetry and decides no verdicts: it groups,
// orders and compares the verdicts the reconciler already decided.
//
// A host is told by its stable device id when a report has one, else by its
// name, so a host renamed between two snapshots is one host. Everything a
// report says about a host is the host's own claim: the view is as honest as
// the hosts that wrote the files.
package fleet

import (
	"strings"
	"time"
)

// Class is a verdict as the fleet view shows it, worst first.
type Class int

// The classes, in the order of severity; Mine is a valid tag of your own key.
const (
	Invalid Class = iota
	Untagged
	Other
	Verified
	Mine
	numClasses
)

// Keys are the names of the classes, as the dashboard's verdict categories
// call them.
var classKeys = [numClasses]string{"claim-invalid", "untagged", "other-owner", "verified", "mine"}

// Key is the name of the class in JSON.
func (c Class) Key() string { return classKeys[c] }

// Attention reports whether agents of the class need a person to look.
func (c Class) Attention() bool { return c <= Other }

// Tally counts agents per class.
type Tally struct {
	Total    int `json:"total"`
	Invalid  int `json:"invalid"`
	Untagged int `json:"untagged"`
	Other    int `json:"other"`
	Verified int `json:"verified"`
	Mine     int `json:"mine"`
}

// Add counts one agent.
func (t *Tally) Add(c Class) {
	t.Total++
	switch c {
	case Invalid:
		t.Invalid++
	case Untagged:
		t.Untagged++
	case Other:
		t.Other++
	case Verified:
		t.Verified++
	case Mine:
		t.Mine++
	}
}

// Plus adds the counts of u.
func (t *Tally) Plus(u Tally) {
	t.Total += u.Total
	t.Invalid += u.Invalid
	t.Untagged += u.Untagged
	t.Other += u.Other
	t.Verified += u.Verified
	t.Mine += u.Mine
}

// Attention is the number of agents that need a look.
func (t Tally) Attention() int { return t.Invalid + t.Untagged + t.Other }

// Count returns the count of one class.
func (t Tally) Count(c Class) int {
	switch c {
	case Invalid:
		return t.Invalid
	case Untagged:
		return t.Untagged
	case Other:
		return t.Other
	case Verified:
		return t.Verified
	}
	return t.Mine
}

// Agent is one agent process as a host reported it.
type Agent struct {
	// Key identifies the process on its host: its id and start time.
	Key     string `json:"key"`
	PID     int    `json:"pid"`
	Start   string `json:"start,omitempty"`
	Class   Class  `json:"-"`
	Verdict string `json:"verdict"` // the class key, so a payload names it
	Reason  string `json:"reason,omitempty"`
	TagID   string `json:"tag_id,omitempty"`
	Owner   string `json:"owner,omitempty"`
	// Agent is the name of the agent (the tag's, else the catalog's, else the
	// process's); Process is the process name.
	Agent   string `json:"agent"`
	Process string `json:"process,omitempty"`
	Account string `json:"account,omitempty"`
}

// maxText bounds every string taken from a report, so a hostile file cannot
// make the view carry megabytes of one field.
const maxText = 200

// clip bounds a string from a report and drops control and bidirectional
// control characters, so it is safe in a table, a terminal and Markdown.
func clip(s string) string {
	if len(s) > maxText*4 {
		s = s[:maxText*4]
	}
	n := 0
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			r = ' '
		case r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			continue
		}
		if n++; n > maxText {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Obs is one host as one report saw it: the verdicts of its agents at a time.
type Obs struct {
	// Time is when the host was observed: the snapshot's own time, else the
	// time in the file name, else the file's modification time.
	Time time.Time
	// Host is the name the report gave the host, DeviceID its stable id ("" if
	// the report had none).
	Host     string
	DeviceID string
	// File is the report's path below the fleet directory.
	File  string
	Tally Tally
	// Problems counts the problems the report itself listed.
	Problems int

	// agents is filled for an observation built from reports in memory; for
	// one read from a directory it is loaded from File when asked.
	agents []Agent
	ref    *fileRef
	// side is set when two sets of reports are compared.
	side Side
}

// fileRef says where the agents of an observation are in a file.
type fileRef struct {
	path string
	size int64
	mod  time.Time
	// hostKey and name tell the device within a file that has several.
	devID, dev string
}

// Host is one machine of the fleet: all the observations of it.
type Host struct {
	// Key identifies the host: "id:<device id>" or "name:<lower-case name>".
	Key string
	// Name is the latest name, Aliases the other names it had.
	Name     string
	Aliases  []string
	DeviceID string
	// Obs are the observations, oldest first.
	Obs []*Obs
	// Requests and Rejected are the gateway usage the logs attribute to it.
	Requests, Rejected int
	HasGateway         bool
}

// Last is the newest observation.
func (h *Host) Last() *Obs { return h.Obs[len(h.Obs)-1] }

// at returns the newest observation at or before t, nil when there is none.
func (h *Host) at(t time.Time) *Obs {
	lo, hi := 0, len(h.Obs)
	for lo < hi {
		m := (lo + hi) / 2
		if h.Obs[m].Time.After(t) {
			hi = m
		} else {
			lo = m + 1
		}
	}
	if lo == 0 {
		return nil
	}
	return h.Obs[lo-1]
}

// HostKey is the identity of a host: its device id when it has one, else its
// lower-cased name.
func HostKey(device, deviceID string) string {
	if deviceID != "" {
		return "id:" + deviceID
	}
	return "name:" + strings.ToLower(strings.TrimSpace(device))
}
