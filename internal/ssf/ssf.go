// Package ssf speaks the OpenID Shared Signals Framework for agent-tag: it
// sends and receives Security Event Tokens (RFC 8417) that carry CAEP and RISC
// events, so that the revocation of an agent's tag reaches the identity
// provider and the SIEM as a standard signal, and a revocation or a session
// revocation that another system signals reaches the agents that run here.
//
// Out: Build makes the SET of an Occurrence (a revoked tag, a stop by
// 'watch --enforce', an expiry, a verdict that went from verified to invalid),
// Signer signs it with the owner key (EdDSA) or an RSA key (RS256, which the
// CAEP Interoperability Profile requires), and Transmitter hands it to every
// configured receiver: a push (RFC 8935, an HTTPS POST per SET, sent through
// the connector framework), a queue that Handler serves for poll (RFC 8936)
// on loopback, or a directory of files.
//
// In: Receiver verifies a SET against the keys of a configured transmitter
// (through package jose), refuses a replayed jti, a wrong issuer or audience
// and a key that is not the transmitter's, and keeps the accepted SET. State
// reads the kept SETs again, verifying them again, and says whether one
// revokes the agent of a scan row: that is the local revocation input that
// 'watch --enforce' and the gateway honour.
//
// Only the standard library and package jose are used, and nothing here
// fetches a key: the keys of a transmitter are a file the operator provides.
// See docs/shared-signals.md.
package ssf

import "time"

// Event type URIs. CAEP and RISC are the final 1.0 specifications of the
// OpenID Foundation; the WISE URIs are those of draft 04 of the WISE profile
// (Workload Identity Security Events) and are only used behind the wise
// option.
const (
	CAEPBase = "https://schemas.openid.net/secevent/caep/event-type/"
	RISCBase = "https://schemas.openid.net/secevent/risc/event-type/"
	WISEBase = "https://schemas.openid.net/secevent/wise/event-type/"

	EventSessionRevoked       = CAEPBase + "session-revoked"
	EventCredentialChange     = CAEPBase + "credential-change"
	EventCredentialCompromise = RISCBase + "credential-compromise"
	EventWISECredentialRevoke = WISEBase + "credential-revoked"
	EventWISEWorkloadDisabled = WISEBase + "workload-disabled"
)

// Short names of the events, as the launch log and the enforcement reasons
// say them.
//
//nolint:gosec // event names, not credentials
const (
	NameSessionRevoked       = "session-revoked"
	NameCredentialChange     = "credential-change"
	NameCredentialCompromise = "credential-compromise"
	NameWISECredentialRevoke = "credential-revoked"
	NameWISEWorkloadDisabled = "workload-disabled"
)

// ShortName returns the short name of an event type URI, or the URI itself
// for an event this package does not know.
func ShortName(eventURI string) string {
	switch eventURI {
	case EventSessionRevoked:
		return NameSessionRevoked
	case EventCredentialChange:
		return NameCredentialChange
	case EventCredentialCompromise:
		return NameCredentialCompromise
	case EventWISECredentialRevoke:
		return NameWISECredentialRevoke
	case EventWISEWorkloadDisabled:
		return NameWISEWorkloadDisabled
	}
	return eventURI
}

// SET constants.
const (
	// TypSET is the typ header of a Security Event Token (RFC 8417, section
	// 2.3; SSF requires explicit typing).
	TypSET = "secevent+jwt"
	// ContentType is the media type of a SET that is pushed (RFC 8935).
	ContentType = "application/secevent+jwt"
	// SpecVersion is the version of the Shared Signals Framework the
	// transmitter configuration metadata names.
	SpecVersion = "1_0"
	// DeliveryPush and DeliveryPoll are the delivery method URIs of SSF 1.0:
	// RFC 8935 and RFC 8936.
	DeliveryPush = "urn:ietf:rfc:8935"
	DeliveryPoll = "urn:ietf:rfc:8936"
	// WellKnown is the path of the transmitter configuration metadata, which
	// SSF 1.0 derives from the issuer URL.
	WellKnown = ".well-known/ssf-configuration"
	// JWKSName is the file 'publish' writes the public keys of the SET
	// signer to, beside the metadata.
	JWKSName = ".well-known/ssf-jwks.json"
)

// Defaults.
const (
	// DefaultMaxAge is how old the iat of a SET may be when it is received.
	DefaultMaxAge = 7 * 24 * time.Hour
	// futureSkew is how far in the future the iat of a SET may be.
	futureSkew = 5 * time.Minute
	// MaxSETSize bounds a SET that is received.
	MaxSETSize = 16 << 10
	// CredentialType is the credential_type of the credential-change and
	// credential-compromise events agent-tag sends. CAEP 1.0 allows "any
	// other credential type supported mutually by the Transmitter and the
	// Receiver"; a receiver that knows only the listed ones needs the
	// transmitter's credential_type option set to one of them.
	CredentialType = "agent-tag"
)

// Delivery names a way a SET reaches a receiver.
const (
	DeliverPush = "push"
	DeliverPoll = "poll"
	DeliverFile = "file"
)

// Initiating entities of CAEP.
const (
	InitiatedAdmin  = "admin"
	InitiatedPolicy = "policy"
	InitiatedSystem = "system"
)
