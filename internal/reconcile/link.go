package reconcile

import (
	"strings"

	"github.com/petrhromadka/agent-tag/internal/identity"
)

// linkFacts is how a launcher says it checked the tag's identity link against
// an identity token (agent-tag run --identity-token): the state it reached,
// the identity the token proved, the kind of token and, when a token was not
// accepted, why. They come from the launch log, so they are the launcher's
// own words: the reconciler passes them on as "verified at launch" and never
// as something it checked.
type linkFacts struct {
	state, id, profile, problem string
}

// merge fills the members of l that are empty with those of o. A record that
// says nothing (an event from telemetry) leaves l as it is.
func (l *linkFacts) merge(o linkFacts) {
	fill(&l.state, o.state)
	fill(&l.id, o.id)
	fill(&l.profile, o.profile)
	fill(&l.problem, o.problem)
}

// linkState returns the state of one identity link of a row: claimed unless
// the launch log says a token verified it, or contradicted it. A verified
// token verifies the link whose value it proved; a mismatch is the state of
// the link of the kind of identity the token presented (SPIFFE for a
// jwt-svid, Entra for an Entra agent token).
func linkState(l identity.Link, state, id, profile string) string {
	switch state {
	case identity.StateVerified:
		if id != "" && (l.Value == id || (l.Kind == identity.KindEntra && strings.EqualFold(l.Value, id))) {
			return identity.StateVerified
		}
	case identity.StateMismatch:
		if (profile == "jwt-svid" && l.Kind == identity.KindSPIFFE) || (profile == "entra-agent" && l.Kind == identity.KindEntra) {
			return identity.StateMismatch
		}
	}
	return identity.StateClaimed
}
