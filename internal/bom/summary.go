package bom

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"

	"github.com/petrhromadka/agent-tag/internal/inventory"
)

// Statuses of an Entry.
const (
	// StatusOK: the signature holds and the configuration matches the BOM.
	StatusOK = "ok"
	// StatusDrifted: the signature holds and the configuration differs.
	StatusDrifted = "drifted"
	// StatusInvalid: the BOM cannot be trusted (unreadable, or signed by a
	// key this machine does not trust, or changed after signing).
	StatusInvalid = "invalid"
	// StatusSkipped: the BOM is not about this machine, so nothing was
	// compared.
	StatusSkipped = "not-compared"
)

// Entry is the state of one agent BOM against the machine it was read on.
type Entry struct {
	// File names the BOM file.
	File   string `json:"file"`
	TagID  string `json:"tag_id,omitempty"`
	Agent  string `json:"agent,omitempty"`
	Kind   string `json:"kind,omitempty"`
	Owner  string `json:"owner,omitempty"`
	Model  string `json:"model,omitempty"`
	Device string `json:"device,omitempty"`
	// Taken is when the BOM was made (RFC 3339).
	Taken string `json:"taken,omitempty"`
	// Digest is the BOM digest, as the passport carries it ("sha-256:<base64url>").
	Digest string `json:"digest,omitempty"`
	// Components is the number of artifacts the BOM lists.
	Components int    `json:"components"`
	Status     string `json:"status"`
	// Detail says why for every status but "ok".
	Detail  string   `json:"detail,omitempty"`
	Changes []Change `json:"changes,omitempty"`
	Skipped []string `json:"skipped,omitempty"`
}

// Summary is what scan and report carry of the agent BOMs: one entry per BOM
// file, checked against the configuration read on the same machine.
type Summary struct {
	Entries []Entry `json:"entries"`
	// Drifted counts the BOMs whose configuration changed.
	Drifted int `json:"drifted"`
	// Invalid counts the BOMs that could not be trusted.
	Invalid int `json:"invalid"`
}

// Attention is the number of BOMs a person should look at.
func (s *Summary) Attention() int { return s.Drifted + s.Invalid }

// Summarize counts the entries and puts those that need a look first.
func Summarize(entries []Entry) *Summary {
	s := &Summary{Entries: entries}
	rank := map[string]int{StatusInvalid: 0, StatusDrifted: 1, StatusSkipped: 2, StatusOK: 3}
	sort.SliceStable(s.Entries, func(i, j int) bool {
		a, b := s.Entries[i], s.Entries[j]
		if a.Status != b.Status {
			return rank[a.Status] < rank[b.Status]
		}
		if a.TagID != b.TagID {
			return a.TagID < b.TagID
		}
		return a.File < b.File
	})
	for _, e := range s.Entries {
		switch e.Status {
		case StatusDrifted:
			s.Drifted++
		case StatusInvalid:
			s.Invalid++
		}
	}
	return s
}

// Evaluate checks the BOM file data against the trusted keys and the
// configuration read on this machine.
func Evaluate(file string, data []byte, trusted []ed25519.PublicKey, cur *inventory.Inventory) Entry {
	e := Entry{File: file, Status: StatusInvalid}
	env, err := ParseEnvelope(data)
	if err != nil {
		e.Detail = err.Error()
		return e
	}
	body, err := env.Body()
	if err != nil {
		e.Detail = err.Error()
		return e
	}
	if env.PayloadType != PayloadType {
		e.Detail = fmt.Sprintf("the payload type is %q, not %s", env.PayloadType, PayloadType)
		return e
	}
	verified := false
	var last error
	for _, r := range env.Verify(trusted) {
		if r.Err == nil {
			verified = true
			break
		}
		last = r.Err
	}
	st, err := ParseStatement(body)
	if err != nil {
		e.Detail = err.Error()
		return e
	}
	doc, err := st.Document()
	if err != nil {
		e.Detail = err.Error()
		return e
	}
	h := doc.Harness()
	e.TagID, e.Agent, e.Kind, e.Owner = h.Property(PropTagID), h.Property(PropAgent), h.Property(PropKind), h.Property(PropOwner)
	e.Device, e.Taken = doc.metaProp(PropDevice), doc.Metadata.Timestamp
	if m := doc.Model(); m != nil {
		e.Model = m.Name
		if m.Supplier != nil {
			e.Model = m.Supplier.Name + "/" + m.Name
		}
	}
	if d, err := Digest(st.Predicate); err == nil {
		e.Digest = d.Alg + ":" + d.Val
	}
	for i := range doc.Components {
		if doc.Components[i].Property(PropArtifact) != "" {
			e.Components++
		}
	}
	if !verified {
		if last == nil {
			last = errors.New("no signature verified")
		}
		e.Detail = "not trusted: " + last.Error()
		return e
	}
	if e.Device != "" && cur.Device != "" && e.Device != cur.Device {
		e.Status = StatusSkipped
		e.Detail = fmt.Sprintf("the BOM was made on %s, the configuration was read on %s", e.Device, cur.Device)
		return e
	}
	drift := doc.Compare(cur)
	e.Changes, e.Skipped = drift.Changes, drift.Skipped
	if drift.Empty() {
		e.Status = StatusOK
		return e
	}
	e.Status = StatusDrifted
	if n := len(drift.Changes); n == 1 {
		e.Detail = "1 component differs from the BOM"
	} else {
		e.Detail = fmt.Sprintf("%d components differ from the BOM", n)
	}
	return e
}
