package gateway

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/httpsig"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Verdicts of a Result.
const (
	// VerdictVerified: a valid proof for a tag of one of the gateway's own keys.
	VerdictVerified = "verified"
	// VerdictOtherOwner: a valid proof for a tag of another trusted owner.
	VerdictOtherOwner = "other-owner"
	// VerdictClaimInvalid: a proof was presented and fails; Result.Reason says why.
	VerdictClaimInvalid = "claim-invalid"
	// VerdictUntagged: no proof was presented.
	VerdictUntagged = "untagged"
)

// Reasons of a claim-invalid verdict. Reasons that name a tag check use the
// words of the reconciler (agent-tag reconcile).
const (
	ReasonMalformed           = "malformed"
	ReasonDigestMismatch      = "digest-mismatch"
	ReasonStale               = "stale"
	ReasonUnknownTag          = "unknown-tag"
	ReasonBadSignature        = "bad-signature"
	ReasonExpired             = "expired"
	ReasonNotYetValid         = "not-yet-valid"
	ReasonRevoked             = "revoked"
	ReasonBindingHost         = "binding-mismatch:host"
	ReasonBindingLaunch       = "binding-mismatch:launch"
	ReasonRevocationsStale    = "revocations-stale"
	ReasonLaunchCertInvalid   = "launch-cert-invalid"
	ReasonLaunchCertExpired   = "launch-cert-expired"
	ReasonDelegationInvalid   = "delegation-invalid"
	ReasonDelegationExpired   = "delegation-expired"
	ReasonDelegationRevoked   = "delegation-revoked"
	ReasonUndelegatedDevice   = "undelegated-device"
	ReasonSignatureInvalid    = "signature-invalid"
	ReasonReplay              = "replay"
	ReasonNonceCacheFull      = "nonce-cache-full"
	ReasonVerifierUnavailable = "verifier-unavailable"
	// The reasons of --require-identity-token: the request carries no
	// identity token, the token does not verify, or it does not name the
	// identity the tag links.
	ReasonIdentityTokenMissing = "identity-token-missing"
	ReasonIdentityTokenInvalid = "identity-token-invalid"
	ReasonIdentityLinkMismatch = "identity-link-mismatch"
)

// Reasons of a claim-invalid verdict about the delegation receipts a launch
// runs under (spec section 17.6). "receipt-" is followed by the word of
// tag.ReceiptReason, except for the two the gateway adds.
const (
	ReasonReceiptMissing        = "receipt-missing"
	ReasonReceiptMalformed      = "receipt-malformed"
	ReasonReceiptUntrustedKey   = "receipt-untrusted-key"
	ReasonReceiptBadSignature   = "receipt-bad-signature"
	ReasonReceiptExpired        = "receipt-expired"
	ReasonReceiptNotYetValid    = "receipt-not-yet-valid"
	ReasonReceiptRevoked        = "receipt-revoked"
	ReasonReceiptHost           = "receipt-host"
	ReasonReceiptStatusUnusable = "receipt-status-unusable"
	ReasonReceiptWidened        = "receipt-widened"
	ReasonReceiptScopeWidened   = "receipt-scope-widened"
	ReasonReceiptOutlives       = "receipt-outlives-parent"
	ReasonReceiptPrincipal      = "receipt-principal-changed"
	ReasonReceiptDepth          = "receipt-depth-exceeded"
	ReasonReceiptParentMismatch = "receipt-parent-mismatch"
	ReasonReceiptChainMismatch  = "receipt-chain-mismatch"
)

// ClockSkew is how far in the future a signature's created time may lie.
const ClockSkew = 60 * time.Second

// DefaultMaxAge is the default age limit of a signature.
const DefaultMaxAge = 5 * time.Minute

var errNoTrust = errors.New("no trust loaded yet")

// ProofFields are the request fields the gateway consumes. A forwarded
// request never carries them; Authz lists them for the front proxy to remove.
var ProofFields = []string{"signature", "signature-input", "content-digest",
	"agent-tag-token", "agent-tag-launch", "agent-tag-delegation", "agent-tag-receipts", "agent-tag-approval", "agent-tag-identity-token", "x-agent-tag"}

// Result is the outcome of verifying one request: the verdict and, for
// claim-invalid, the reason, plus the claims that could be read from the
// proof (empty where the proof did not get that far).
type Result struct {
	Verdict string
	Reason  string // for claim-invalid: one of the Reason constants
	Detail  string // a human readable explanation
	Mine    bool   // the tag's key is one of the gateway's own keys

	TagID   string // tag id
	KID     string // fingerprint of the tag's owner key
	Owner   string
	Agent   string
	Kind    string
	Purpose string

	// Links are the links of the tag (spiffe_id, entra_agent_id, ...).
	Links map[string]string

	LaunchID     string
	LaunchIssued time.Time // when the launch certificate was issued: the start of the session
	Launch       string    // launch mode of the certificate: run or wrap
	Host         string    // host the launch was certified on
	Device       string    // fingerprint of the key that signed the launch certificate
	Delegation   string    // delegation id; empty in personal mode
	LaunchKey    string    // fingerprint of the per-launch key

	// IdentityLink, IdentityID and IdentityProfile are set when the gateway
	// requires an identity token (IdentityTokenOptions) and the request's
	// verified: IdentityLink is identity.StateVerified, IdentityID the
	// identity the token proved (a SPIFFE ID or an Entra agent id) and
	// IdentityProfile the kind of token.
	IdentityLink    string
	IdentityID      string
	IdentityProfile string

	// Receipt, Chain, ChainDepth, SubAgent and ReceiptRoutes describe the
	// delegation receipts the launch runs under, for a launch certificate
	// that names a chain: the id of the last receipt, the chain hash, the
	// number of receipts, the sub-agent's name and the routes the last
	// receipt allows (empty: it restricts none). The identity of the result
	// stays the tag's: a receipt only narrows what the tag may do.
	Receipt       string
	Chain         string
	ChainDepth    int
	SubAgent      string
	ReceiptRoutes []string

	// Scopes are the tool scopes that restrict the request: the tag's and,
	// for a launch under receipts, the last receipt's. The gateway maps their
	// hosts and mcp_servers members onto the route of the request.
	Scopes []ScopeRef
}

// ScopeRef is a tool scope that applies to a request, and whose it is.
type ScopeRef struct {
	// By is "tag" or "receipt <id>".
	By    string
	Scope *tag.ToolScope
}

// OK reports whether the request carries a valid proof.
func (r Result) OK() bool { return r.Verdict == VerdictVerified || r.Verdict == VerdictOtherOwner }

// Status is the HTTP status a require-mode gateway answers with when it
// refuses the request: 401 untagged, 403 claim-invalid, 503 when the gateway
// cannot decide (nonce cache full, trust unavailable), 200 for a valid proof.
func (r Result) Status() int {
	switch {
	case r.OK():
		return http.StatusOK
	case r.Verdict == VerdictUntagged:
		return http.StatusUnauthorized
	case r.Reason == ReasonNonceCacheFull || r.Reason == ReasonVerifierUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusForbidden
}

// VerifierOptions configure a Verifier. The zero value is usable.
type VerifierOptions struct {
	// MaxAge is the oldest a signature's created time may be (default
	// DefaultMaxAge). Nonces are remembered for MaxAge plus ClockSkew.
	MaxAge time.Duration
	// Nonces is the replay cache. Nil creates one of DefaultMaxNonces pairs.
	Nonces *NonceCache
	// PublicURL, for example https://gw.example.com, is the scheme and host
	// the sidecar signs requests for. Empty derives them from the request:
	// https when the connection is TLS, else http, and the Host header. Set
	// it when a TLS terminator sits in front of the gateway.
	PublicURL string
	// IdentityToken, when set, makes every proof also need an identity token
	// (a JWT-SVID, an Entra agent token) that verifies against its keys and
	// names the identity the tag links.
	IdentityToken *IdentityTokenOptions
}

// Verifier checks requests against the proof chain. It is safe for
// concurrent use.
type Verifier struct {
	trust  func() (*Trust, error)
	maxAge time.Duration
	nonces *NonceCache
	public *url.URL
	badPub error
	hasPub bool
	// identity is the identity token requirement, nil when there is none.
	identity *IdentityTokenOptions
}

// NewVerifier returns a Verifier that takes its trust from the function on
// every request (SwapTrust.Load, or a function returning a fixed Trust). A
// returned error makes every proof fail as verifier-unavailable until the
// function succeeds again.
func NewVerifier(trust func() (*Trust, error), opts VerifierOptions) *Verifier {
	v := &Verifier{trust: trust, maxAge: opts.MaxAge, nonces: opts.Nonces, identity: opts.IdentityToken}
	if v.maxAge <= 0 {
		v.maxAge = DefaultMaxAge
	}
	if v.nonces == nil {
		v.nonces = NewNonceCache(v.maxAge+ClockSkew, DefaultMaxNonces)
	}
	if opts.PublicURL != "" {
		u, err := url.Parse(opts.PublicURL)
		switch {
		case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "":
			v.badPub = fmt.Errorf("invalid public URL %q: want scheme://host[:port]", opts.PublicURL)
		default:
			v.public, v.hasPub = &url.URL{Scheme: u.Scheme, Host: u.Host}, true
		}
	}
	return v
}

// ValidatePublicURL reports whether the public URL given to NewVerifier is
// usable; a bad one makes every proof fail as verifier-unavailable.
func (v *Verifier) ValidatePublicURL() error { return v.badPub }

// MaxAge returns the signature age limit in force.
func (v *Verifier) MaxAge() time.Duration { return v.maxAge }

// Nonces returns the replay cache.
func (v *Verifier) Nonces() *NonceCache { return v.nonces }

// Verify checks the request r, whose body is body, at time now.
//
// The checks run in this order and the first failure decides the verdict
// claim-invalid with the reason in brackets:
//
//  1. no signature labelled agent-tag and no Agent-Tag-Token, Agent-Tag-Launch,
//     Agent-Tag-Delegation, Agent-Tag-Receipts or X-Agent-Tag field: untagged;
//  2. the signature and chain fields parse; the covered components include
//     @method, @target-uri and content-digest; created, nonce and keyid are
//     present; alg is ed25519 when present; tag is agent-tag (malformed);
//  3. Content-Digest matches the body (digest-mismatch);
//  4. created is within [now - max age, now + 60 s] and expires, when present,
//     lies ahead (stale);
//  5. the tag (format 2) verifies with the trust at now, for the host of the
//     launch certificate (unknown-tag, bad-signature, expired, not-yet-valid,
//     revoked, binding-mismatch:host), allows the launch mode of the
//     certificate (binding-mismatch:launch) and the trust's freshness hook
//     accepts the owner key (revocations-stale);
//  6. the launch certificate parses and names this tag (launch-cert-invalid);
//  7. its signer: in personal mode (no delegation) the tag's own trusted key
//     signed it; otherwise a delegation of the tag's key, valid, not revoked,
//     covering the tag and the host, names the device key that signed the
//     certificate (undelegated-device, delegation-invalid, delegation-expired,
//     delegation-revoked, launch-cert-invalid);
//  8. the certificate is within its validity (launch-cert-expired,
//     launch-cert-invalid);
//     8a. when the certificate names a receipt chain: the Agent-Tag-Receipts
//     field holds receipts that verify under the tag (VerifyReceipts) and
//     whose last one hashes to the certificate's chain (receipt-missing and
//     the receipt-* reasons, revocations-stale);
//  9. keyid is the fingerprint of the certificate's per-launch key and the
//     signature verifies over the request as received (signature-invalid);
//  10. the pair (per-launch key, nonce) was not seen within max age + 60 s
//     (replay), and the nonce cache has room (nonce-cache-full). The pair is
//     only recorded after step 9;
//     10a. with an identity token required (VerifierOptions.IdentityToken):
//     the request carries one, it verifies offline, and it names the
//     identity the tag's spiffe_id or entra_agent_id link names
//     (identity-token-missing, identity-token-invalid, identity-link-mismatch);
//  11. verdict verified, or other-owner when the tag's key is not one of the
//     gateway's own (Trust.Mine).
//
// A trust that cannot be loaded makes any request that carries a proof
// claim-invalid (verifier-unavailable). The target URI the signature covers
// is built from VerifierOptions.PublicURL or the request itself.
func (v *Verifier) Verify(r *http.Request, body []byte, now time.Time) Result {
	return v.verify(r, body, now, "")
}

// verify is Verify with an explicit scheme for the target URI (Authz takes
// it from X-Forwarded-Proto); "" derives it from the connection.
func (v *Verifier) verify(r *http.Request, body []byte, now time.Time, scheme string) Result {
	// Step 1.
	sig, sigErr := httpsig.Parse(r.Header, httpsig.Label)
	chain := hasChainFields(r.Header)
	if sigErr != nil && !chain && (errors.Is(sigErr, httpsig.ErrNoSignature) || errors.Is(sigErr, httpsig.ErrMalformed)) {
		return Result{Verdict: VerdictUntagged, Detail: "the request carries no agent-tag launch proof"}
	}
	res := Result{Verdict: VerdictClaimInvalid}
	fail := func(reason, format string, args ...any) Result {
		res.Verdict, res.Reason, res.Detail = VerdictClaimInvalid, reason, fmt.Sprintf(format, args...)
		return res
	}
	if v.badPub != nil {
		return fail(ReasonVerifierUnavailable, "%v", v.badPub)
	}
	trust, err := v.trust()
	if err == nil && trust == nil {
		err = errNoTrust
	}
	if err != nil {
		return fail(ReasonVerifierUnavailable, "trust is not available: %v", err)
	}
	ts, err := trust.trustSet()
	if err != nil {
		return fail(ReasonVerifierUnavailable, "trust is not usable: %v", err)
	}

	// Step 2.
	if sigErr != nil {
		return fail(ReasonMalformed, "signature fields: %v", sigErr)
	}
	if err := checkSignatureShape(sig); err != nil {
		return fail(ReasonMalformed, "%v", err)
	}
	tagTok, err := singleField(r.Header, "Agent-Tag-Token")
	if err != nil {
		return fail(ReasonMalformed, "%v", err)
	}
	launchTok, err := singleField(r.Header, "Agent-Tag-Launch")
	if err != nil {
		return fail(ReasonMalformed, "%v", err)
	}
	if len(r.Header.Values("Agent-Tag-Delegation")) > 1 {
		return fail(ReasonMalformed, "more than one Agent-Tag-Delegation field")
	}
	delTok := strings.TrimSpace(r.Header.Get("Agent-Tag-Delegation"))

	// Step 3.
	if err := httpsig.CheckContentDigest(strings.Join(r.Header.Values("Content-Digest"), ", "), body); err != nil {
		return fail(ReasonDigestMismatch, "%v", err)
	}

	// Step 4.
	created := time.Unix(sig.Params.Created, 0)
	switch {
	case now.Sub(created) > v.maxAge:
		return fail(ReasonStale, "signature created %s ago, the limit is %s", now.Sub(created).Round(time.Second), v.maxAge)
	case created.Sub(now) > ClockSkew:
		return fail(ReasonStale, "signature created %s in the future", created.Sub(now).Round(time.Second))
	case sig.Params.Expires != 0 && now.Unix() >= sig.Params.Expires:
		return fail(ReasonStale, "signature expired at %s", time.Unix(sig.Params.Expires, 0).UTC().Format(time.RFC3339))
	}

	// Step 5. The tag is checked for the host of the certificate, so the
	// certificate is parsed first; its errors are reported at step 6.
	t, err := tag.Parse(tagTok)
	if err != nil {
		return fail(ReasonMalformed, "Agent-Tag-Token: %v", err)
	}
	res.setTag(t)
	if t.V != tag.Version {
		return fail(ReasonMalformed, "Agent-Tag-Token: format %d tags cannot carry a launch proof", t.V)
	}
	cert, certErr := tag.ParseLaunchCert(launchTok)
	host := ""
	if cert != nil {
		res.setCert(cert)
		host = cert.Host
	}
	if _, err := tag.Verify(tagTok, ts, tag.VerifyOptions{Now: now, Host: host, Revocations: revoked(trust.Revoked), Statuses: trust.Status}); err != nil {
		if certErr == nil || !errors.Is(err, tag.ErrHostNotAllow) {
			reason, detail := tagReason(err)
			return fail(reason, "%s", detail)
		}
	}
	if cert != nil && len(t.Launch) > 0 && !anyLaunch(t.Launch, cert.Launch) {
		return fail(ReasonBindingLaunch, "launch mode %q is not allowed by the tag (it allows %s)", cert.Launch, strings.Join(t.Launch, "; "))
	}
	if trust.Fresh != nil {
		if err := trust.Fresh(t.KID, now); err != nil {
			return fail(ReasonRevocationsStale, "%v", err)
		}
	}
	if ref := t.StatusRef(); ref != nil && trust.FreshStatus != nil {
		if err := trust.FreshStatus(t.KID, *ref, now); err != nil {
			return fail(ReasonRevocationsStale, "%v", err)
		}
	}

	// Step 6.
	if certErr != nil {
		return fail(ReasonLaunchCertInvalid, "Agent-Tag-Launch: %v", certErr)
	}
	if cert.Tag != t.ID {
		return fail(ReasonLaunchCertInvalid, "the launch certificate is for tag %s, not %s", cert.Tag, t.ID)
	}

	// Step 7.
	ownerKey, _ := ts.Lookup(t.KID)
	if cert.Delegation == "" {
		if cert.KID != t.KID {
			return fail(ReasonUndelegatedDevice, "the launch certificate is signed by key %s, not by the key of tag %s, and names no delegation", cert.KID, t.ID)
		}
		if !cert.VerifySignature(ownerKey) {
			return fail(ReasonLaunchCertInvalid, "the launch certificate signature does not verify with the key of tag %s", t.ID)
		}
	} else if bad := v.checkDelegation(&res, cert, t, ts, trust, delTok, now); bad != nil {
		return *bad
	}

	// Step 8.
	if err := cert.CheckTime(now); err != nil {
		if now.Unix() >= cert.ExpiresAt {
			return fail(ReasonLaunchCertExpired, "%v", err)
		}
		return fail(ReasonLaunchCertInvalid, "%v", err)
	}

	// Step 8a.
	if cert.Chain != "" {
		if bad := v.checkReceipts(&res, cert, t, ts, trust, r.Header, now); bad != nil {
			return *bad
		}
	}

	// Step 9.
	launchKey := cert.LaunchKey()
	fp := tag.Fingerprint(launchKey)
	if sig.Params.KeyID != fp {
		return fail(ReasonSignatureInvalid, "keyid %q is not the per-launch key of the launch certificate", sig.Params.KeyID)
	}
	msg := httpsig.Message{Method: r.Method, TargetURI: v.targetURI(r, scheme), Header: r.Header}
	if err := sig.Verify(msg, launchKey); err != nil {
		return fail(ReasonSignatureInvalid, "%v (target %s)", err, msg.TargetURI)
	}

	// Step 10.
	switch err := v.nonces.Add(fp, sig.Params.Nonce, now); {
	case errors.Is(err, ErrReplay):
		return fail(ReasonReplay, "nonce already used by this launch within the last %s", v.maxAge+ClockSkew)
	case err != nil:
		return fail(ReasonNonceCacheFull, "%v (%d nonces)", err, v.nonces.Len())
	}

	// Step 10a.
	if v.identity != nil {
		if bad := v.checkIdentityToken(&res, t, r.Header, now); bad != nil {
			return *bad
		}
	}

	// Step 11.
	res.Verdict, res.Mine = VerdictVerified, trust.Mine == nil || trust.Mine(t.KID)
	if !res.Mine {
		res.Verdict = VerdictOtherOwner
	}
	return res
}

// checkDelegation runs the delegated-device branch of step 7. It returns the
// failing Result, or nil when the certificate is properly delegated.
func (v *Verifier) checkDelegation(res *Result, cert *tag.LaunchCert, t *tag.Tag, ts tag.TrustSet, trust *Trust, token string, now time.Time) *Result {
	fail := func(reason, format string, args ...any) *Result {
		res.Verdict, res.Reason, res.Detail = VerdictClaimInvalid, reason, fmt.Sprintf(format, args...)
		return res
	}
	if token == "" {
		return fail(ReasonUndelegatedDevice, "the launch certificate names delegation %s but no Agent-Tag-Delegation field came with it", cert.Delegation)
	}
	d, err := tag.ParseDelegation(token, ts)
	if err != nil {
		return fail(ReasonDelegationInvalid, "Agent-Tag-Delegation: %v", err)
	}
	switch {
	case d.ID != cert.Delegation:
		return fail(ReasonUndelegatedDevice, "the delegation is %s, the launch certificate names %s", d.ID, cert.Delegation)
	case d.KID != t.KID:
		return fail(ReasonUndelegatedDevice, "the delegation is from key %s, not from the key of tag %s", d.KID, t.ID)
	}
	if err := d.CheckTime(now); err != nil {
		return fail(ReasonDelegationExpired, "%v", err)
	}
	if trust.Revoked != nil && trust.Revoked(d.ID) {
		return fail(ReasonDelegationRevoked, "delegation %s is revoked", d.ID)
	}
	if !d.Covers(t.ID) {
		return fail(ReasonUndelegatedDevice, "delegation %s does not cover tag %s", d.ID, t.ID)
	}
	if !tag.HostAllowed(d.Hosts, cert.Host) {
		return fail(ReasonUndelegatedDevice, "delegation %s does not allow host %q", d.ID, cert.Host)
	}
	if d.Device() != cert.KID {
		return fail(ReasonUndelegatedDevice, "the launch certificate is signed by device %s, the delegation is for device %s", cert.KID, d.Device())
	}
	if !cert.VerifySignature(d.DeviceKey()) {
		return fail(ReasonLaunchCertInvalid, "the launch certificate signature does not verify with device key %s", cert.KID)
	}
	return nil
}

// checkReceipts runs step 8a. It returns the failing Result, or nil when the
// receipts verify under the tag and are the chain the certificate names; it
// then sets the receipt members of res.
func (v *Verifier) checkReceipts(res *Result, cert *tag.LaunchCert, t *tag.Tag, ts tag.TrustSet, trust *Trust, h http.Header, now time.Time) *Result {
	fail := func(reason, format string, args ...any) *Result {
		res.Verdict, res.Reason, res.Detail = VerdictClaimInvalid, reason, fmt.Sprintf(format, args...)
		return res
	}
	if len(h.Values("Agent-Tag-Receipts")) > 1 {
		return fail(ReasonMalformed, "more than one Agent-Tag-Receipts field")
	}
	var toks []string
	for _, tok := range strings.Split(h.Get("Agent-Tag-Receipts"), ",") {
		if tok = strings.TrimSpace(tok); tok != "" {
			toks = append(toks, tok)
		}
	}
	if len(toks) == 0 {
		return fail(ReasonReceiptMissing, "the launch certificate names the receipt chain %s but no Agent-Tag-Receipts field came with it", cert.Chain)
	}
	chain, err := tag.VerifyReceipts(t, toks, ts, tag.ChainOptions{Now: now, Host: cert.Host, Revocations: revoked(trust.Revoked), Statuses: trust.Status})
	if err != nil {
		return fail(receiptReason(err), "Agent-Tag-Receipts: %v", err)
	}
	if chain.Hash() != cert.Chain {
		return fail(ReasonReceiptChainMismatch, "the receipts hash to chain %s, the launch certificate names %s", chain.Hash(), cert.Chain)
	}
	if trust.FreshStatus != nil {
		for _, r := range chain.Receipts {
			if ref := r.StatusRef(); ref != nil {
				if err := trust.FreshStatus(r.KID, *ref, now); err != nil {
					return fail(ReasonRevocationsStale, "%v", err)
				}
			}
		}
	}
	leaf := chain.Leaf()
	res.Receipt, res.Chain, res.ChainDepth, res.SubAgent, res.ReceiptRoutes = leaf.ID, chain.Hash(), chain.Depth(), leaf.Agent, leaf.Routes
	if !leaf.ToolScope.Empty() {
		res.Scopes = append(res.Scopes, ScopeRef{By: "receipt " + leaf.ID, Scope: leaf.ToolScope})
	}
	return nil
}

// receiptReason is the reason of a receipt chain failure: "receipt-" and the
// word of tag.ReceiptReason.
func receiptReason(err error) string {
	switch word := tag.ReceiptReason(err); word {
	case tag.ReceiptReasonMalformed:
		return ReasonReceiptMalformed
	default:
		return "receipt-" + word
	}
}

// targetURI builds the @target-uri the signature covers: scheme and host
// from the public URL or the request, then the request-target as received.
func (v *Verifier) targetURI(r *http.Request, scheme string) string {
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	if v.hasPub {
		return v.public.Scheme + "://" + v.public.Host + uri
	}
	if scheme == "" {
		scheme = "http"
		if r.TLS != nil {
			scheme = "https"
		}
	}
	return scheme + "://" + r.Host + uri
}

// checkSignatureShape applies the profile of RFC 9421 that agent-tag uses.
func checkSignatureShape(s *httpsig.Signature) error {
	have := map[string]bool{}
	for _, c := range s.Components {
		have[c] = true
	}
	for _, want := range httpsig.Components {
		if !have[want] {
			return fmt.Errorf("the signature does not cover %q", want)
		}
	}
	p := s.Params
	switch {
	case p.Created <= 0:
		return errors.New("the signature has no created parameter")
	case p.Nonce == "" || len(p.Nonce) > 128:
		return errors.New("the signature needs a nonce of 1-128 characters")
	case p.KeyID == "":
		return errors.New("the signature has no keyid parameter")
	case p.Alg != "" && p.Alg != httpsig.Alg:
		return fmt.Errorf("unsupported alg %q", p.Alg)
	case p.Tag != httpsig.ProofTag:
		return fmt.Errorf("the signature tag must be %q", httpsig.ProofTag)
	}
	return nil
}

// hasChainFields reports whether the request carries any chain field.
func hasChainFields(h http.Header) bool {
	for _, n := range []string{"Agent-Tag-Token", "Agent-Tag-Launch", "Agent-Tag-Delegation", "Agent-Tag-Receipts", "X-Agent-Tag"} {
		if len(h.Values(n)) > 0 {
			return true
		}
	}
	return false
}

// singleField returns the one value of a required field.
func singleField(h http.Header, name string) (string, error) {
	vals := h.Values(name)
	switch len(vals) {
	case 0:
		return "", fmt.Errorf("no %s field", name)
	case 1:
		if v := strings.TrimSpace(vals[0]); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("empty %s field", name)
	}
	return "", fmt.Errorf("more than one %s field", name)
}

func anyLaunch(entries []string, mode string) bool {
	for _, e := range entries {
		if binding.LaunchMatches(e, mode) {
			return true
		}
	}
	return false
}

// tagReason maps a tag.Verify error to a reason in the reconciler's words.
func tagReason(err error) (reason, detail string) {
	detail = "Agent-Tag-Token: " + err.Error()
	switch {
	case errors.Is(err, tag.ErrUntrustedKey):
		return ReasonUnknownTag, detail
	case errors.Is(err, tag.ErrBadSignature):
		return ReasonBadSignature, detail
	case errors.Is(err, tag.ErrExpired):
		return ReasonExpired, detail
	case errors.Is(err, tag.ErrNotYetValid):
		return ReasonNotYetValid, detail
	case errors.Is(err, tag.ErrRevoked):
		return ReasonRevoked, detail
	case errors.Is(err, tag.ErrHostNotAllow):
		return ReasonBindingHost, detail
	case errors.Is(err, tag.ErrStatusBad):
		return ReasonRevocationsStale, detail
	}
	return ReasonMalformed, detail
}

func (r *Result) setTag(t *tag.Tag) {
	r.TagID, r.KID, r.Owner, r.Agent, r.Kind, r.Purpose = t.ID, t.KID, t.Owner, t.Agent, t.Kind, t.Purpose
	r.Links = t.Links
	r.Scopes = nil
	if !t.ToolScope.Empty() {
		r.Scopes = []ScopeRef{{By: "tag", Scope: t.ToolScope}}
	}
}

func (r *Result) setCert(c *tag.LaunchCert) {
	r.LaunchID, r.Launch, r.Host, r.Device, r.Delegation = c.LaunchID, c.Launch, c.Host, c.KID, c.Delegation
	r.LaunchIssued = c.Issued()
	if k := c.LaunchKey(); k != nil {
		r.LaunchKey = tag.Fingerprint(k)
	}
}
