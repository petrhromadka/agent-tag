package catalog

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
)

// ClassCloud is an agent that runs on a vendor's servers, not on an endpoint:
// no process of it ever shows in endpoint telemetry. What it leaves behind
// are the audit log events, commits and pull requests of the platform it
// works on, so its entry carries an Identity instead of process names.
const ClassCloud = "cloud"

// Trailer kinds (Trailer.Kind).
const (
	// TrailerSession is a trailer whose value names the agent's session: a
	// session id or the URL of its logs.
	TrailerSession = "session"
	// TrailerCoAuthor is a Co-authored-by style trailer that names the agent
	// as a person, by the address the vendor documents.
	TrailerCoAuthor = "co-author"
)

// NoIdentityDocumented is the note of an agent whose vendor documents no way
// to tell its work from a person's.
const NoIdentityDocumented = "no identity documented"

// Identity is how an agent shows up on the platform it works on, as its
// vendor documents it: the actor of GitHub's audit log, the bot account, the
// author address of its commits and the trailers it adds. 'agent-tag
// reconcile --input github-audit:<file>' and '--input git:<repo>' recognize
// the agent by these shapes; a tag's identities claim says whose it is.
type Identity struct {
	// Documented is true when the vendor documents at least one shape below
	// that can tell the agent from a person. An agent that does not has a
	// Note ("no identity documented") and no shape: nothing in an audit log
	// or in a commit can be told from its user's own work.
	Documented bool `json:"documented"`
	// Actors are the values of "actor" of the audit log events whose
	// actor_is_agent is true ("Copilot").
	Actors []string `json:"actors,omitempty"`
	// Bots are the bot logins the agent acts as ("name[bot]"), also the
	// author of its commits when GitHub shows it so.
	Bots []string `json:"bots,omitempty"`
	// Authors are the addresses of the commits the agent authors.
	Authors []Address `json:"authors,omitempty"`
	// Trailers are the commit message trailers the agent adds.
	Trailers []Trailer `json:"trailers,omitempty"`
	// Note says what the vendor does document when it documents no shape that
	// can be matched.
	Note string `json:"note,omitempty"`
	// Sources say where the shapes come from.
	Sources []string `json:"sources,omitempty"`
}

// Address is a commit author or committer address. Email may hold one "*"
// ("*+Copilot@users.noreply.github.com": GitHub puts the account id before
// the "+" of its noreply addresses).
type Address struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email"`
}

// Trailer is a commit message trailer an agent adds.
type Trailer struct {
	// Key is the trailer's key, matched without regard to case.
	Key string `json:"key"`
	// Kind is TrailerSession or TrailerCoAuthor.
	Kind string `json:"kind"`
	// Email is, for TrailerCoAuthor, the address that names the agent; it may
	// hold one "*" like an Address.
	Email string `json:"email,omitempty"`
}

// MatchEmail reports whether an address matches a pattern with at most one
// "*", ignoring case.
func MatchEmail(pattern, email string) bool {
	pattern, email = strings.ToLower(pattern), strings.ToLower(strings.TrimSpace(email))
	pre, post, wild := strings.Cut(pattern, "*")
	if !wild {
		return pattern == email
	}
	return len(email) > len(pre)+len(post) && strings.HasPrefix(email, pre) && strings.HasSuffix(email, post)
}

func (a *Agent) checkIdentity() error {
	id := a.Identity
	if id == nil {
		if a.ClassOf() == ClassCloud {
			return fmt.Errorf("agent %s: a cloud agent needs an identity (documented, or a note that none is)", a.Name)
		}
		return nil
	}
	bad := func(format string, args ...any) error {
		return fmt.Errorf("agent %s: identity: %s", a.Name, fmt.Sprintf(format, args...))
	}
	shapes := len(id.Actors) + len(id.Bots) + len(id.Authors) + len(id.Trailers)
	switch {
	case id.Documented && shapes == 0:
		return bad("documented, and no shape listed")
	case !id.Documented && shapes > 0:
		return bad("not documented, and a shape listed")
	case !id.Documented && id.Note == "":
		return bad("an agent with no documented identity needs a note on what its vendor says")
	case len(id.Sources) == 0:
		return bad("sources are required")
	}
	for _, s := range id.Sources {
		if !strings.Contains(s, "http") {
			return bad("source %q names no URL", s)
		}
	}
	for _, b := range id.Bots {
		if !strings.HasSuffix(b, "[bot]") {
			return bad("bot %q is not a login ending in [bot]", b)
		}
	}
	for _, ad := range id.Authors {
		if err := checkEmailPattern(ad.Email); err != nil {
			return bad("author %q: %v", ad.Email, err)
		}
	}
	for _, t := range id.Trailers {
		if t.Key == "" || strings.ContainsAny(t.Key, ": \t") {
			return bad("trailer key %q is not a key", t.Key)
		}
		switch t.Kind {
		case TrailerSession:
			if t.Email != "" {
				return bad("session trailer %s names an address", t.Key)
			}
		case TrailerCoAuthor:
			if err := checkEmailPattern(t.Email); err != nil {
				return bad("co-author trailer %s: %v", t.Key, err)
			}
		default:
			return bad("trailer %s: kind must be %s or %s", t.Key, TrailerSession, TrailerCoAuthor)
		}
	}
	return nil
}

// checkEmailPattern accepts an address, or one with a single "*" in its local
// part, and nothing that a pattern could use to match every address.
func checkEmailPattern(p string) error {
	if strings.Count(p, "*") > 1 {
		return errors.New("more than one *")
	}
	probe := strings.Replace(p, "*", "x", 1)
	if a, err := mail.ParseAddress(probe); err != nil || a.Address != probe {
		return errors.New("not an address")
	}
	local, _, _ := strings.Cut(p, "@")
	if strings.Contains(p, "*") && !strings.Contains(local, "*") {
		return errors.New("the * must be in the local part")
	}
	if local == "*" {
		return errors.New("a bare * matches every address")
	}
	return nil
}

// WithIdentity returns the agents that have an identity, cloud agents and
// the others that document shapes, in catalog order.
func (c *Catalog) WithIdentity() []*Agent {
	var out []*Agent
	for i := range c.Agents {
		if c.Agents[i].Identity != nil {
			out = append(out, &c.Agents[i])
		}
	}
	return out
}

// CloudAgents returns the agents of ClassCloud, in catalog order.
func (c *Catalog) CloudAgents() []*Agent {
	var out []*Agent
	for i := range c.Agents {
		if c.Agents[i].ClassOf() == ClassCloud {
			out = append(out, &c.Agents[i])
		}
	}
	return out
}

// ActorAgent returns the agent whose documented identity names an audit log
// actor or a bot login, or nil. Names compare without regard to case.
func (c *Catalog) ActorAgent(actor string) *Agent {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return nil
	}
	for i := range c.Agents {
		id := c.Agents[i].Identity
		if id == nil {
			continue
		}
		for _, x := range id.Actors {
			if strings.EqualFold(x, actor) {
				return &c.Agents[i]
			}
		}
		for _, x := range id.Bots {
			if strings.EqualFold(x, actor) {
				return &c.Agents[i]
			}
		}
	}
	return nil
}

// AuthorAgent returns the agent whose documented commit author address
// matches email, or nil. A cloud agent comes first when several match.
func (c *Catalog) AuthorAgent(email string) *Agent {
	if strings.TrimSpace(email) == "" {
		return nil
	}
	var found *Agent
	for i := range c.Agents {
		id := c.Agents[i].Identity
		if id == nil {
			continue
		}
		for _, a := range id.Authors {
			if MatchEmail(a.Email, email) && (found == nil || c.Agents[i].ClassOf() == ClassCloud) {
				found = &c.Agents[i]
			}
		}
	}
	return found
}

// TrailerAgent returns the agent whose documented trailers include the commit
// trailer key: value, and the kind of the trailer (TrailerSession, or
// TrailerCoAuthor when the value names the agent's documented address). A
// cloud agent comes first when several match.
func (c *Catalog) TrailerAgent(key, value string) (*Agent, string) {
	var found *Agent
	kind := ""
	for i := range c.Agents {
		id := c.Agents[i].Identity
		if id == nil {
			continue
		}
		for _, t := range id.Trailers {
			if !strings.EqualFold(t.Key, key) {
				continue
			}
			if t.Kind == TrailerCoAuthor && !MatchEmail(t.Email, addressOf(value)) {
				continue
			}
			if found == nil || (c.Agents[i].ClassOf() == ClassCloud && found.ClassOf() != ClassCloud) {
				found, kind = &c.Agents[i], t.Kind
			}
		}
	}
	return found, kind
}

// CoAuthorAgent returns the agent whose documented co-author address matches
// email, or nil.
func (c *Catalog) CoAuthorAgent(email string) *Agent {
	for i := range c.Agents {
		id := c.Agents[i].Identity
		if id == nil {
			continue
		}
		for _, t := range id.Trailers {
			if t.Kind == TrailerCoAuthor && MatchEmail(t.Email, email) {
				return &c.Agents[i]
			}
		}
	}
	return nil
}

// addressOf returns the address of a "Name <email>" trailer value, or the
// value itself when it has no angle brackets.
func addressOf(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.LastIndexByte(v, '<'); i >= 0 {
		if j := strings.IndexByte(v[i:], '>'); j > 0 {
			return strings.TrimSpace(v[i+1 : i+j])
		}
	}
	return v
}
