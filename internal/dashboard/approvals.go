package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
)

// Approval is a request that waits for a human approval, or has one: a tool
// call that the hook policy holds, or a gateway route that the gateway policy
// holds (docs/approvals.md). The dashboard shows it with the command that
// approves it, as text; it never approves anything.
type Approval struct {
	Request string `json:"request"`
	// Surface is "hook" or "gateway"; State "pending" or "approved".
	Surface string `json:"surface"`
	State   string `json:"state"`
	Tool    string `json:"tool"`
	Class   string `json:"tool_class,omitempty"`
	// Detail is the command, path, host or route as far as a person needs it
	// to decide, with secret-looking values replaced.
	Detail  string `json:"detail,omitempty"`
	Rule    string `json:"rule"`
	Message string `json:"message,omitempty"`
	TagID   string `json:"tag_id,omitempty"`
	// Owner and Agent are the owner and the agent name of the tag in the
	// store, so that a row says whose request it is and not only an id; empty
	// when the store does not hold the tag.
	Owner string `json:"owner,omitempty"`
	Agent string `json:"agent,omitempty"`
	Kind  string `json:"kind,omitempty"`
	Host  string `json:"host,omitempty"`
	// Launch is the launch id the request names (a claim of the agent's
	// environment); the page links it to the activity timeline of the launch.
	Launch  string `json:"launch_id,omitempty"`
	Session string `json:"session_id,omitempty"`
	// Count is how often the call was refused; Created and Last are RFC 3339.
	Count   int    `json:"count"`
	Created string `json:"created"`
	Last    string `json:"last"`
	// Expires, Once and ApprovedBy describe the approval of an approved
	// request (the key is a short key id).
	Expires    string `json:"expires,omitempty"`
	Once       bool   `json:"once,omitempty"`
	ApprovedBy string `json:"approved_by,omitempty"`
	// Previous says why an earlier approval of a pending request no longer
	// counts (expired, used or an error).
	Previous string `json:"previous,omitempty"`
	// Command is what a person runs to approve the request.
	Command string `json:"command"`
}

// ApprovalsPayload is the answer of /api/approvals.
type ApprovalsPayload struct {
	// Dir is the approvals directory that was read.
	Dir      string `json:"dir"`
	Pending  int    `json:"pending"`
	Approved int    `json:"approved"`
	// Requests lists the requests that wait for a person first, then the
	// approved ones, each newest first.
	Requests []Approval `json:"requests"`
	// Notes are problems of reading, such as approver keys that could not be
	// loaded.
	Notes []string `json:"notes,omitempty"`
}

// Tally fills Pending and Approved, and puts the requests that wait for a
// person first.
func (p *ApprovalsPayload) Tally() {
	p.Pending, p.Approved = 0, 0
	for _, r := range p.Requests {
		if r.State == "approved" {
			p.Approved++
		} else {
			p.Pending++
		}
	}
	sort.SliceStable(p.Requests, func(i, j int) bool {
		a, b := p.Requests[i], p.Requests[j]
		if (a.State == "approved") != (b.State == "approved") {
			return b.State == "approved"
		}
		return a.Last > b.Last
	})
	if p.Requests == nil {
		p.Requests = []Approval{}
	}
}

// serveApprovals answers /api/approvals; a dashboard without a source for
// approvals answers an empty list, so the page can say how to set them up.
func (s *Server) serveApprovals(w http.ResponseWriter, r *http.Request) {
	if s.src.Approvals == nil {
		s.sendJSON(w, r, &ApprovalsPayload{Requests: []Approval{}})
		return
	}
	b, err := s.approvalsBlob(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	s.send(w, r, jsonType, b, "")
}

// approvalsBlob returns the memoized answer of /api/approvals. The timeline
// reads the same answer, so that a tool call and its request show one state.
func (s *Server) approvalsBlob(ctx context.Context) (*blob, error) {
	b, _, err := s.approvalsMemo.get(ctx, s.now, memoOptions{TTL: scanTTL}, func(context.Context) (*blob, error) {
		p, err := s.src.Approvals(s.now())
		if err != nil {
			return nil, err
		}
		if p == nil {
			p = &ApprovalsPayload{}
		}
		s.nameApprovals(p)
		p.Tally()
		body, err := json.Marshal(p)
		if err != nil {
			return nil, err
		}
		return newBlob(body), nil
	})
	return b, err
}

// nameApprovals adds the owner and the agent name of the tag of each request,
// and drops a launch id that is not one, so that no row links to a page that
// cannot exist.
func (s *Server) nameApprovals(p *ApprovalsPayload) {
	type who struct{ owner, agent string }
	var byTag map[string]who
	if s.src.Tags != nil {
		if tags, err := s.src.Tags(); err == nil {
			byTag = make(map[string]who, len(tags))
			for _, t := range tags {
				byTag[t.ID] = who{clean(t.Owner, 128), clean(t.Agent, 128)}
			}
		}
	}
	for i := range p.Requests {
		r := &p.Requests[i]
		if w, ok := byTag[r.TagID]; ok && r.TagID != "" {
			r.Owner, r.Agent = w.owner, w.agent
		}
		if !audit.ValidLaunchID(r.Launch) {
			r.Launch = ""
		}
	}
}

// approvalsPayload returns the requests as the Approvals page shows them, or
// nil when the dashboard has no source for approvals or it cannot be read.
func (s *Server) approvalsPayload(ctx context.Context) *ApprovalsPayload {
	if s.src.Approvals == nil {
		return nil
	}
	b, err := s.approvalsBlob(ctx)
	if err != nil {
		return nil
	}
	var p ApprovalsPayload
	if json.Unmarshal(b.body, &p) != nil {
		return nil
	}
	return &p
}

// ApprovalsFunc reads the approvals directory at a time.
type ApprovalsFunc func(now time.Time) (*ApprovalsPayload, error)
