package jose

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/identity"
)

// Profile is one kind of agent identity token: the algorithms it may be
// signed with, the typ header it carries, and the claims it must have. The
// profiles are pinned to the documents they were read from; a later revision
// of a draft may differ.
type Profile struct {
	Name string
	// Doc is the document and revision the profile follows.
	Doc string
	// Algs is the strict allow-list of signature algorithms.
	Algs []string
	// Typ is the required typ header, "" when the profile does not set one.
	Typ string

	check func(t *Token, r *Result) error
}

// Profile names.
const (
	ProfileAuto     = "auto"
	ProfileJWTSVID  = "jwt-svid"
	ProfileEntra    = "entra-agent"
	ProfileAWS      = "aws-sts"
	ProfileIDJAG    = "id-jag"
	ProfileTxnToken = "txn-token"
)

// awsNamespace is the claim under which AWS STS puts its identity claims.
const awsNamespace = "https://sts.amazonaws.com/"

// Profiles are the profiles in display order.
var Profiles = []Profile{
	{
		Name: ProfileJWTSVID, Doc: "SPIFFE JWT-SVID (spiffe/spiffe standards/JWT-SVID.md)",
		Algs:  []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"},
		check: checkJWTSVID,
	},
	{
		Name: ProfileEntra, Doc: "Microsoft Entra agent token claims (entra-docs agent-id/agent-token-claims.md)",
		Algs:  []string{"RS256"},
		check: checkEntra,
	},
	{
		Name: ProfileAWS, Doc: "AWS STS GetWebIdentityToken (IAM user guide, outbound identity federation)",
		Algs:  []string{"ES384", "RS256"},
		check: checkAWS,
	},
	{
		Name: ProfileIDJAG, Doc: "draft-ietf-oauth-identity-assertion-authz-grant-06 (ID-JAG)",
		Algs: []string{"RS256", "ES256", "PS256", "EdDSA"}, Typ: "oauth-id-jag+jwt",
		check: checkIDJAG,
	},
	{
		Name: ProfileTxnToken, Doc: "draft-ietf-oauth-transaction-tokens-11 (Txn-Token)",
		Algs: []string{"RS256", "ES256", "ES384", "PS256", "EdDSA"}, Typ: "txntoken+jwt",
		check: checkTxnToken,
	},
}

// ProfileByName returns a profile by its name.
func ProfileByName(name string) (Profile, bool) {
	for _, p := range Profiles {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// ProfileNames lists the profile names, then "auto".
func ProfileNames() []string {
	names := make([]string, 0, len(Profiles)+1)
	for _, p := range Profiles {
		names = append(names, p.Name)
	}
	return append(names, ProfileAuto)
}

// Detect picks the profile a token claims to be, from its typ header and its
// claims. The token is not verified yet, so the pick is a statement of what
// the token says it is: every profile still demands a good signature, and a
// policy that expects one kind of token names the profile instead of auto.
func Detect(t *Token) (Profile, error) {
	switch normalizeTyp(t.Header.Typ) {
	case "oauth-id-jag+jwt":
		return mustProfile(ProfileIDJAG), nil
	case "txntoken+jwt":
		return mustProfile(ProfileTxnToken), nil
	}
	if _, ok := t.Claims["xms_act_fct"]; ok {
		return mustProfile(ProfileEntra), nil
	}
	if _, ok := t.Claims["xms_par_app_azp"]; ok {
		return mustProfile(ProfileEntra), nil
	}
	if _, ok := t.Claims[awsNamespace]; ok {
		return mustProfile(ProfileAWS), nil
	}
	if sub, _ := t.Claims.String("sub"); strings.HasPrefix(sub, "spiffe://") {
		return mustProfile(ProfileJWTSVID), nil
	}
	return Profile{}, fail(ErrProfile, "cannot tell what kind of token this is; pass one of %s", strings.Join(ProfileNames()[:len(Profiles)], ", "))
}

func mustProfile(name string) Profile {
	p, _ := ProfileByName(name)
	return p
}

// normalizeTyp lowercases a typ and drops the optional "application/" prefix
// (RFC 7515, section 4.1.9).
func normalizeTyp(typ string) string {
	return strings.TrimPrefix(strings.ToLower(typ), "application/")
}

// Options say what a token must satisfy beyond its signature.
type Options struct {
	// Profile is a profile name, or "" or "auto" to detect it.
	Profile string
	// Audience, when set, must be one of the token's aud values.
	Audience string
	// Issuer, when set, must equal the token's iss.
	Issuer string
	// At is the time to check exp, nbf and iat at (default: now).
	At time.Time
	// Leeway is the clock skew tolerated at both ends of the lifetime.
	Leeway time.Duration
	// Algs replaces the profile's algorithm allow-list, for an issuer that
	// signs with another asymmetric algorithm. It cannot add "none" or an
	// HMAC algorithm: those are refused whatever it says.
	Algs []string
}

// Fact is one normalised claim for display.
type Fact struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Identity is what a token says about who the agent is, in the terms of the
// links a tag carries.
type Identity struct {
	SPIFFEID  string `json:"spiffe_id,omitempty"`
	AgentID   string `json:"entra_agent_id,omitempty"`
	ObjectID  string `json:"entra_object_id,omitempty"`
	Blueprint string `json:"entra_blueprint_id,omitempty"`
	Tenant    string `json:"entra_tenant_id,omitempty"`
}

// Result is a verified token.
type Result struct {
	Profile  string
	Doc      string
	Header   Header
	KeyID    string
	Subject  string
	Issuer   string
	Audience []string
	// AudienceChecked and IssuerChecked say whether Options asked for them.
	AudienceChecked bool
	IssuerChecked   bool
	IssuedAt        time.Time
	NotBefore       time.Time
	Expires         time.Time
	Identity        Identity
	Facts           []Fact
	Claims          Claims
	// Notes are things worth saying about a token that is accepted.
	Notes []string
}

func (r *Result) fact(name, value string) {
	if value != "" {
		r.Facts = append(r.Facts, Fact{name, value})
	}
}

// VerifyToken parses a token, checks its signature against the key set with
// the profile's algorithm allow-list, then its type, lifetime, audience,
// issuer and the claims the profile needs, and returns the normalised claims.
// The signature is checked before any claim is looked at, so a claim error
// never describes a token that was not signed by a key of the set.
func VerifyToken(compact string, ks *KeySet, o Options) (*Result, error) {
	t, err := Parse(strings.TrimSpace(compact))
	if err != nil {
		return nil, err
	}
	var p Profile
	if o.Profile == "" || o.Profile == ProfileAuto {
		if p, err = Detect(t); err != nil {
			return nil, err
		}
	} else {
		var ok bool
		if p, ok = ProfileByName(o.Profile); !ok {
			return nil, fail(ErrProfile, "unknown profile %q (want %s)", o.Profile, strings.Join(ProfileNames(), ", "))
		}
	}
	algs := p.Algs
	if len(o.Algs) > 0 {
		algs = o.Algs
	}
	key, err := t.Verify(ks, algs)
	if err != nil {
		return nil, err
	}
	if p.Typ != "" && normalizeTyp(t.Header.Typ) != p.Typ {
		return nil, fail(ErrType, "profile %s needs typ %q, the token has %q", p.Name, p.Typ, t.Header.Typ)
	}
	r := &Result{Profile: p.Name, Doc: p.Doc, Header: t.Header, KeyID: key.KID, Claims: t.Claims}
	if err := checkLifetime(t, r, o); err != nil {
		return nil, err
	}
	r.Subject, _ = t.Claims.String("sub")
	r.Issuer, _ = t.Claims.String("iss")
	r.Audience, _ = t.Claims.Strings("aud")
	if o.Audience != "" {
		r.AudienceChecked = true
		if !contains(r.Audience, o.Audience) {
			return nil, fail(ErrAudience, "the token is for %s, not %q", describeList(r.Audience), o.Audience)
		}
	}
	if o.Issuer != "" {
		r.IssuerChecked = true
		if r.Issuer != o.Issuer {
			return nil, fail(ErrIssuer, "the token is from %q, not %q", r.Issuer, o.Issuer)
		}
	}
	if err := p.check(t, r); err != nil {
		return nil, err
	}
	return r, nil
}

func describeList(l []string) string {
	if len(l) == 0 {
		return "no audience"
	}
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(q, ", ")
}

// checkLifetime requires exp, and refuses a token that has expired, is not
// valid yet (nbf) or was issued in the future (iat), with the leeway at both
// ends.
func checkLifetime(t *Token, r *Result, o Options) error {
	now := o.At
	if now.IsZero() {
		now = time.Now()
	}
	var ok, present bool
	if r.Expires, present, ok = t.Claims.Time("exp"); !present {
		return fail(ErrClaim, "exp is missing; a token without an expiry is never accepted")
	} else if !ok {
		return fail(ErrClaim, "exp is not a number")
	}
	if r.NotBefore, present, ok = t.Claims.Time("nbf"); present && !ok {
		return fail(ErrClaim, "nbf is not a number")
	}
	if r.IssuedAt, present, ok = t.Claims.Time("iat"); present && !ok {
		return fail(ErrClaim, "iat is not a number")
	}
	if !now.Before(r.Expires.Add(o.Leeway)) {
		return fail(ErrExpired, "expired at %s", r.Expires.Format(time.RFC3339))
	}
	if !r.NotBefore.IsZero() && now.Add(o.Leeway).Before(r.NotBefore) {
		return fail(ErrNotYetValid, "not valid before %s", r.NotBefore.Format(time.RFC3339))
	}
	if !r.IssuedAt.IsZero() && now.Add(o.Leeway).Before(r.IssuedAt) {
		return fail(ErrNotYetValid, "issued at %s, which is in the future", r.IssuedAt.Format(time.RFC3339))
	}
	return nil
}

// need returns a required string claim.
func need(t *Token, name string) (string, error) {
	s, ok := t.Claims.String(name)
	if !ok || s == "" {
		return "", fail(ErrClaim, "%s is missing or not a string", name)
	}
	return s, nil
}

func checkJWTSVID(t *Token, r *Result) error {
	if t.Header.Typ != "" && t.Header.Typ != "JWT" && t.Header.Typ != "JOSE" {
		return fail(ErrType, "a JWT-SVID has typ JWT or JOSE, the token has %q", t.Header.Typ)
	}
	sub, err := need(t, "sub")
	if err != nil {
		return err
	}
	td, _, err := identity.ParseSPIFFE(sub)
	if err != nil {
		return fail(ErrClaim, "sub %q is not a SPIFFE ID: %v", sub, err)
	}
	if len(r.Audience) == 0 {
		return fail(ErrClaim, "aud is missing; a JWT-SVID names its audience")
	}
	r.Identity.SPIFFEID = sub
	r.fact("SPIFFE ID", sub)
	r.fact("trust domain", td)
	r.fact("audience", strings.Join(r.Audience, " "))
	return nil
}

func checkEntra(t *Token, r *Result) error {
	tid, err := need(t, "tid")
	if err != nil {
		return err
	}
	if err := identity.CheckGUID(tid); err != nil {
		return fail(ErrClaim, "tid is not a GUID")
	}
	if len(r.Audience) == 0 {
		return fail(ErrClaim, "aud is missing")
	}
	act, _ := t.Claims.String("xms_act_fct")
	if !hasToken(act, "11") {
		return fail(ErrClaim, "not an agent identity token: xms_act_fct is %q and lacks 11 (AgentIdentity)", act)
	}
	if r.Issuer != "" {
		if iss := issuerTenant(r.Issuer); iss != "" && !strings.EqualFold(iss, tid) {
			return fail(ErrIssuer, "the issuer names tenant %s but tid is %s", iss, tid)
		}
	}
	agent, _ := t.Claims.String("azp")
	if agent == "" {
		agent, _ = t.Claims.String("appid")
	}
	if err := identity.CheckGUID(agent); err != nil {
		return fail(ErrClaim, "azp or appid (the agent identity) is missing or not a GUID")
	}
	r.Identity.AgentID, r.Identity.Tenant = strings.ToLower(agent), strings.ToLower(tid)
	r.fact("Entra agent identity", agent)
	if bp, ok := t.Claims.String("xms_par_app_azp"); ok && bp != "" {
		if err := identity.CheckGUID(bp); err != nil {
			return fail(ErrClaim, "xms_par_app_azp (the blueprint) is not a GUID")
		}
		r.Identity.Blueprint = strings.ToLower(bp)
		r.fact("blueprint (xms_par_app_azp)", bp)
	}
	r.fact("tenant", tid)
	r.fact("facets (xms_act_fct)", act)
	if sub, ok := t.Claims.String("xms_sub_fct"); ok {
		note := sub
		if hasToken(sub, "13") {
			note += " (the subject is the agent's user account)"
		}
		r.fact("subject facets (xms_sub_fct)", note)
	}
	idtyp, _ := t.Claims.String("idtyp")
	r.fact("subject type (idtyp)", idtyp)
	if oid, ok := t.Claims.String("oid"); ok && identity.CheckGUID(oid) == nil {
		r.fact("subject object id (oid)", oid)
		if idtyp == "app" {
			r.Identity.ObjectID = strings.ToLower(oid)
		}
	}
	r.fact("audience", strings.Join(r.Audience, " "))
	return nil
}

// issuerTenant returns the tenant GUID in an Entra issuer URL
// (https://login.microsoftonline.com/<tid>/v2.0, https://sts.windows.net/<tid>/),
// or "".
func issuerTenant(iss string) string {
	u, err := url.Parse(iss)
	if err != nil {
		return ""
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if identity.CheckGUID(seg) == nil {
			return seg
		}
	}
	return ""
}

func checkAWS(t *Token, r *Result) error {
	if _, err := need(t, "iss"); err != nil {
		return err
	}
	sub, err := need(t, "sub")
	if err != nil {
		return err
	}
	if len(r.Audience) == 0 {
		return fail(ErrClaim, "aud is missing")
	}
	if _, _, ok := t.Claims.Time("iat"); !ok || r.IssuedAt.IsZero() {
		return fail(ErrClaim, "iat is missing")
	}
	ns, ok := t.Claims[awsNamespace].(map[string]any)
	if !ok {
		return fail(ErrClaim, "the %s claim (the AWS identity claims) is missing", awsNamespace)
	}
	r.fact("principal (sub)", sub)
	str := func(name string) string { s, _ := ns[name].(string); return s }
	r.fact("AWS account", str("aws_account"))
	r.fact("source region", str("source_region"))
	r.fact("organization", str("org_id"))
	r.fact("OU path", str("ou_path"))
	r.fact("lambda function", str("lambda_source_function_arn"))
	for _, name := range []string{"principal_tags", "request_tags"} {
		if v, present := ns[name]; present {
			r.fact(name, compactJSON(v, 200))
		}
	}
	for _, name := range []string{"origin_identity", "transaction_context"} {
		if v, present := ns[name]; present {
			r.fact(name, compactJSON(v, 200))
		} else if v, present := t.Claims[name]; present {
			r.fact(name, compactJSON(v, 200))
		}
	}
	if scope, ok := t.Claims.String("scope"); ok {
		r.fact("scope", scope)
	}
	r.fact("audience", strings.Join(r.Audience, " "))
	if strings.HasPrefix(sub, "spiffe://") {
		r.Notes = append(r.Notes, "this is a JWT-SVID token type; verify it with --profile jwt-svid to read its SPIFFE ID")
	}
	return nil
}

func checkIDJAG(t *Token, r *Result) error {
	for _, name := range []string{"iss", "sub", "client_id", "jti"} {
		if _, err := need(t, name); err != nil {
			return err
		}
	}
	if len(r.Audience) != 1 {
		return fail(ErrClaim, "aud must name exactly one authorization server, the token has %d", len(r.Audience))
	}
	if _, present, _ := t.Claims.Time("iat"); !present {
		return fail(ErrClaim, "iat is missing")
	}
	if res, ok := t.Claims["resource"]; ok {
		if _, isStr := res.(string); !isStr {
			if list, _ := t.Claims.Strings("resource"); len(list) == 0 {
				return fail(ErrClaim, "resource is not a string or a non-empty array of strings")
			}
		}
	}
	if sc, ok := t.Claims["scope"]; ok {
		if _, isStr := sc.(string); !isStr {
			return fail(ErrClaim, "scope is not a string")
		}
	}
	r.fact("issuer", r.Issuer)
	r.fact("subject (end user)", r.Subject)
	r.fact("client_id", t.Claims.Compact("client_id", 200))
	r.fact("audience (resource authorization server)", r.Audience[0])
	r.fact("resource", t.Claims.Compact("resource", 200))
	r.fact("scope", t.Claims.Compact("scope", 200))
	r.fact("tenant", t.Claims.Compact("tenant", 100))
	r.fact("actor (act)", t.Claims.Compact("act", 200))
	r.fact("jti", t.Claims.Compact("jti", 100))
	return nil
}

func checkTxnToken(t *Token, r *Result) error {
	txn, err := need(t, "txn")
	if err != nil {
		return err
	}
	for _, name := range []string{"sub", "scope", "req_wl"} {
		if _, err := need(t, name); err != nil {
			return err
		}
	}
	if len(r.Audience) == 0 {
		return fail(ErrClaim, "aud is missing; it names the trust domain")
	}
	if _, present, _ := t.Claims.Time("iat"); !present {
		return fail(ErrClaim, "iat is missing")
	}
	for _, name := range []string{"tctx", "rctx"} {
		if v, ok := t.Claims[name]; ok {
			if _, isObj := v.(map[string]any); !isObj {
				return fail(ErrClaim, "%s is not a JSON object", name)
			}
		}
	}
	r.fact("txn", txn)
	r.fact("subject", r.Subject)
	r.fact("scope", t.Claims.Compact("scope", 200))
	if purp := t.Claims.Compact("purp", 200); purp != "" {
		r.fact("purp (earlier drafts)", purp)
	}
	r.fact("requesting workload (req_wl)", t.Claims.Compact("req_wl", 200))
	r.fact("trust domain (aud)", strings.Join(r.Audience, " "))
	r.fact("tctx", t.Claims.Compact("tctx", 300))
	r.fact("issuer", r.Issuer)
	return nil
}

func compactJSON(v any, limit int) string {
	return Claims{"v": v}.Compact("v", limit)
}
