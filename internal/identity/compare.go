package identity

import (
	"fmt"
	"strings"
)

// States of a link. A link is claimed when the tag's owner wrote it and
// nothing checked it. It is verified when a token that a key file vouches for
// says the same, and mismatch when such a token says something else.
const (
	StateClaimed  = "claimed"
	StateVerified = "verified"
	StateMismatch = "mismatch"
)

// Presented is what a verified identity token says about the agent, in the
// terms of the links a tag carries. A member the token does not carry is
// empty.
type Presented struct {
	// SPIFFEID is the SPIFFE ID of a JWT-SVID (its sub).
	SPIFFEID string
	// AgentID is the application id of a Microsoft Entra agent identity (the
	// token's azp or appid), ObjectID its service principal's object id when
	// the token is an app-only token (oid with idtyp app).
	AgentID  string
	ObjectID string
	// Blueprint is the agent identity blueprint (xms_par_app_azp), Tenant the
	// tenant (tid).
	Blueprint string
	Tenant    string
}

// Check is one link compared with a token.
type Check struct {
	// Name is the link name in the tag.
	Name  string `json:"name"`
	Label string `json:"label"`
	// Want is the tag's value, Got what the token says ("" when it says
	// nothing about it).
	Want  string `json:"want"`
	Got   string `json:"got,omitempty"`
	State string `json:"state"`
}

// Comparison is the result of comparing a tag's identity links with a token.
type Comparison struct {
	// State is StateVerified when a link that names the agent (spiffe_id or
	// entra_agent_id) matches the token and no link the token speaks to
	// differs, StateMismatch when any such link differs, and StateClaimed when
	// the token says nothing about the tag's links. It is empty when the tag
	// has no spiffe_id or entra_agent_id link to compare.
	State  string  `json:"state,omitempty"`
	Checks []Check `json:"checks,omitempty"`
	// Note says in words why the state is what it is, when that is not plain.
	Note string `json:"note,omitempty"`
}

// Compare compares the identity links of a tag with the claims of a token
// that was verified. Only the links the token can speak to are decided: a
// SPIFFE ID link by a JWT-SVID, the Entra links by an Entra agent token. A
// link the token says nothing about stays claimed and does not turn the
// whole comparison into a mismatch.
func Compare(links map[string]string, p Presented) Comparison {
	var c Comparison
	var named, verified, mismatch bool
	for _, l := range FromLinks(links) {
		ch := Check{Name: l.Name, Label: l.Label, Want: l.Value, State: StateClaimed}
		switch l.Name {
		case LinkSPIFFE:
			named = true
			ch.Got = p.SPIFFEID
			if p.SPIFFEID != "" {
				ch.State = decide(p.SPIFFEID == l.Value)
			}
		case LinkEntraAgent:
			named = true
			ch.Got = p.AgentID
			if p.AgentID != "" {
				match := strings.EqualFold(p.AgentID, l.Value) || (p.ObjectID != "" && strings.EqualFold(p.ObjectID, l.Value))
				ch.State = decide(match)
				if match && !strings.EqualFold(p.AgentID, l.Value) {
					ch.Got = p.ObjectID
				}
			}
		case LinkEntraBlueprint:
			ch.Got = p.Blueprint
			if p.Blueprint != "" {
				ch.State = decide(strings.EqualFold(p.Blueprint, l.Value))
			}
		case LinkEntraTenant:
			ch.Got = p.Tenant
			if p.Tenant != "" {
				ch.State = decide(strings.EqualFold(p.Tenant, l.Value))
			}
		}
		c.Checks = append(c.Checks, ch)
		switch {
		case ch.State == StateMismatch:
			mismatch = true
		case ch.State == StateVerified && (l.Name == LinkSPIFFE || l.Name == LinkEntraAgent):
			verified = true
		}
	}
	switch {
	case !named:
		c.Note = "the tag has no spiffe_id or entra_agent_id link, so the token is compared with nothing"
	case mismatch:
		c.State = StateMismatch
		for _, ch := range c.Checks {
			if ch.State == StateMismatch {
				c.Note = fmt.Sprintf("the tag's %s is %s, the token says %s", ch.Label, ch.Want, ch.Got)
				break
			}
		}
	case verified:
		c.State = StateVerified
	default:
		c.State = StateClaimed
		c.Note = "the token does not carry the kind of identity the tag links"
	}
	return c
}

func decide(match bool) string {
	if match {
		return StateVerified
	}
	return StateMismatch
}

// HasNamedLink reports whether the links include an id that names the agent in
// another identity system (spiffe_id or entra_agent_id), the ones a token can
// verify.
func HasNamedLink(links map[string]string) bool {
	_, a := links[LinkSPIFFE]
	_, b := links[LinkEntraAgent]
	return a || b
}
