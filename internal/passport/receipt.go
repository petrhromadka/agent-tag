package passport

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Delegation Receipts of draft-le-agent-passport-03 (section 5), rendered
// from agent-tag's delegation receipts (spec section 17) and checked back.
// A native receipt (package tag) is the signed form agent-tag itself uses;
// the export is the form the draft defines, signed by the owner key at every
// hop. spec section 17.8 and docs/standards.md list where the two differ.

// ReceiptType is the "typ" of a Delegation Receipt's JWS header.
const ReceiptType = "agent-delegation+jwt"

// MaxReceipts is the longest chain the draft allows (section 5.8, step 1).
const MaxReceipts = 8

// DefaultMethods are the methods an exported grant names when the caller
// gives none: the model API calls a gateway forwards are POSTs, where the
// draft's own default is GET and HEAD.
var DefaultMethods = []string{"POST"}

// Grant is one grant object of dlg_grants (draft section 5.3).
type Grant struct {
	Host         string   `json:"host"`
	Port         int      `json:"port,omitempty"`
	Methods      []string `json:"methods,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	Tools        []string `json:"tools,omitempty"`
	MaxBodyBytes int64    `json:"max_body_bytes,omitempty"`
}

var grantMembers = map[string]bool{"host": true, "port": true, "methods": true, "paths": true, "tools": true, "max_body_bytes": true}

// ReceiptCnf is the confirmation claim of a receipt: the JWK thumbprint of
// the delegate's holder key.
type ReceiptCnf struct {
	JKT string `json:"jkt"`
}

// ReceiptExt is agent-tag's own claim of an exported receipt, `agent_tag`:
// what the native receipt says that the draft's claims have no place for, so
// that an exported receipt can be joined back to the native chain. A relying
// party that does not know the claim ignores it, as JWT requires.
type ReceiptExt struct {
	ReceiptID string   `json:"receipt_id"`
	TagID     string   `json:"tag_id"`
	KID       string   `json:"kid"`
	Agent     string   `json:"agent"`
	Parent    string   `json:"parent"`
	Depth     int      `json:"depth"`
	MaxDepth  int      `json:"max_depth"`
	Purposes  []string `json:"purposes,omitempty"`
	Routes    []string `json:"routes,omitempty"`
	Hosts     []string `json:"hosts,omitempty"`
	Chain     string   `json:"chain"`
}

// ReceiptClaims is the claim set of a Delegation Receipt.
type ReceiptClaims struct {
	Iss       string          `json:"iss"`
	Sub       string          `json:"sub"`
	Cnf       ReceiptCnf      `json:"cnf"`
	DlgParent *Digest         `json:"dlg_parent,omitempty"`
	DlgBuild  *Digest         `json:"dlg_build,omitempty"`
	DlgGrants []Grant         `json:"dlg_grants"`
	Purp      string          `json:"purp,omitempty"`
	Aud       []string        `json:"aud,omitempty"`
	Iat       int64           `json:"iat"`
	Exp       int64           `json:"exp"`
	JTI       string          `json:"jti"`
	Status    json.RawMessage `json:"status,omitempty"`
	AgentTag  *ReceiptExt     `json:"agent_tag,omitempty"`
}

// ReceiptOptions are the inputs of ExportReceipts.
type ReceiptOptions struct {
	// Issuer is the iss of the first receipt, an HTTPS URL: the party that
	// speaks for the principal. The owner key signs it.
	Issuer string
	// GrantHost is the DNS host name the grants are for, the host the
	// gateway forwards to or the API the sub-agent calls (required).
	GrantHost string
	// Methods are the HTTP methods the grants name (DefaultMethods).
	Methods []string
	// Audience, when set, becomes aud of every receipt.
	Audience []string
	// Holder is the public key of the leaf delegate. Every other hop
	// delegates to the owner key, as a passport made in personal mode does.
	Holder ed25519.PublicKey
}

// GrantsOf renders what a scope allows as the grants of a receipt: one grant
// for host, with the routes as path patterns ("/anthropic/" becomes
// "/anthropic/*"; a route without a trailing slash becomes the narrower
// "<route>/*", which is safe: the draft's pattern matches whole path
// segments, the gateway's route a string prefix) and every path when the
// scope names no route.
func GrantsOf(s tag.Scope, host string, methods []string) []Grant {
	if len(methods) == 0 {
		methods = DefaultMethods
	}
	paths := []string{"/*"}
	if len(s.Routes) > 0 {
		paths = paths[:0]
		for _, r := range s.Routes {
			paths = append(paths, pathPattern(r))
		}
	}
	return []Grant{{Host: strings.ToLower(host), Methods: append([]string(nil), methods...), Paths: paths}}
}

func pathPattern(route string) string {
	r := strings.TrimSuffix(route, "/")
	if r == "" {
		return "/*"
	}
	return r + "/*"
}

// ExportReceipts renders the receipts of a verified chain as signed
// Delegation Receipts, root to leaf, and returns the tokens with their
// claims. The first receipt is the draft's root receipt; each next one names
// the digest of the exported token before it as dlg_parent, which is why the
// receipts are always signed.
func ExportReceipts(c *tag.Chain, owner ed25519.PrivateKey, o ReceiptOptions) ([]string, []*ReceiptClaims, error) {
	if len(c.Receipts) == 0 {
		return nil, nil, errors.New("the chain has no receipts to export")
	}
	if err := CheckIssuerURL(o.Issuer); err != nil {
		return nil, nil, fmt.Errorf("issuer: %w", err)
	}
	if o.GrantHost == "" {
		return nil, nil, errors.New("a grant host is needed: the DNS name of the API the sub-agent calls, for example api.anthropic.com or your gateway")
	}
	ownerPub := owner.Public().(ed25519.PublicKey)
	if tag.Fingerprint(ownerPub) != c.Root.KID {
		return nil, nil, fmt.Errorf("the key is not the owner key of tag %s", c.Root.ID)
	}
	ownerJKT := Thumbprint(ownerPub)
	var tokens []string
	var claims []*ReceiptClaims
	for i, r := range c.Receipts {
		holder := ownerJKT
		if i == len(c.Receipts)-1 && len(o.Holder) == ed25519.PublicKeySize {
			holder = Thumbprint(o.Holder)
		}
		iss := o.Issuer
		if i > 0 {
			iss = ThumbprintURI(claims[i-1].Cnf.JKT)
		}
		rc := &ReceiptClaims{
			Iss: iss, Sub: r.Owner, Cnf: ReceiptCnf{JKT: holder},
			DlgGrants: GrantsOf(r.Scope(), o.GrantHost, o.Methods),
			Purp:      strings.Join(r.Purposes, "; "), Aud: o.Audience,
			Iat: r.IssuedAt, Exp: r.ExpiresAt, JTI: r.ID,
			AgentTag: &ReceiptExt{
				ReceiptID: r.ID, TagID: r.Root, KID: r.KID, Agent: r.Agent, Parent: r.Parent, Depth: r.Depth, MaxDepth: r.MaxDepth,
				Purposes: r.Purposes, Routes: r.Routes, Hosts: r.Hosts, Chain: tag.ChainHash(r.Token),
			},
		}
		if i > 0 {
			d := SHA256Digest([]byte(tokens[i-1]))
			rc.DlgParent = &d
		}
		if r.Status != nil {
			raw, err := json.Marshal(r.Status)
			if err != nil {
				return nil, nil, err
			}
			rc.Status = raw
		}
		tok, err := signJWS(ReceiptType, owner, rc)
		if err != nil {
			return nil, nil, err
		}
		tokens, claims = append(tokens, tok), append(claims, rc)
	}
	return tokens, claims, nil
}

// signJWS signs v as a compact JWS with EdDSA, the given typ and the signing
// key's fingerprint as kid.
func signJWS(typ string, priv ed25519.PrivateKey, v any) (string, error) {
	h, err := json.Marshal(header{Alg: "EdDSA", Typ: typ, Kid: tag.Fingerprint(priv.Public().(ed25519.PublicKey))})
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(body)
	return input + "." + b64.EncodeToString(ed25519.Sign(priv, []byte(input))), nil
}

// ReceiptToken is a parsed Delegation Receipt. Parsing checks nothing about
// trust: CheckReceiptChain does.
type ReceiptToken struct {
	Claims        ReceiptClaims
	Raw           map[string]any
	Token         string
	Kid, Alg, Typ string
	signingInput  []byte
	signature     []byte
}

// ParseReceiptToken reads a Delegation Receipt as a compact JWS.
func ParseReceiptToken(data string) (*ReceiptToken, error) {
	data = strings.TrimSpace(data)
	parts := strings.Split(data, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a receipt: expected <header>.<claims>.<signature>")
	}
	hraw, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("not a receipt: header is not base64url")
	}
	var h map[string]any
	if err := json.Unmarshal(hraw, &h); err != nil {
		return nil, errors.New("not a receipt: header is not a JSON object")
	}
	if _, ok := h["crit"]; ok {
		return nil, errors.New("header has a crit member, which is not supported")
	}
	t := &ReceiptToken{Token: data, signingInput: []byte(parts[0] + "." + parts[1])}
	t.Alg, _ = h["alg"].(string)
	t.Typ, _ = h["typ"].(string)
	t.Kid, _ = h["kid"].(string)
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("not a receipt: claims are not base64url")
	}
	if t.signature, err = b64.DecodeString(parts[2]); err != nil {
		return nil, errors.New("not a receipt: signature is not base64url")
	}
	if err := json.Unmarshal(payload, &t.Claims); err != nil {
		return nil, fmt.Errorf("claims do not parse: %w", err)
	}
	if err := json.Unmarshal(payload, &t.Raw); err != nil {
		return nil, fmt.Errorf("claims do not parse: %w", err)
	}
	return t, nil
}

// VerifySignature reports whether pub made the signature.
func (t *ReceiptToken) VerifySignature(pub ed25519.PublicKey) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, t.signingInput, t.signature)
}

// ParseReceiptTokens reads a list of receipts: a JSON array of tokens, or
// one token per line (blank lines and lines starting with # are skipped).
func ParseReceiptTokens(data string) ([]*ReceiptToken, error) {
	data = strings.TrimSpace(data)
	var raw []string
	if strings.HasPrefix(data, "[") {
		if err := json.Unmarshal([]byte(data), &raw); err != nil {
			return nil, fmt.Errorf("not a JSON array of receipts: %w", err)
		}
	} else {
		for _, l := range strings.Split(data, "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				raw = append(raw, l)
			}
		}
	}
	var out []*ReceiptToken
	for i, s := range raw {
		t, err := ParseReceiptToken(s)
		if err != nil {
			return nil, fmt.Errorf("receipt %d: %w", i+1, err)
		}
		out = append(out, t)
	}
	return out, nil
}

// ---- attenuation (draft section 5.3) ----

func lowerHost(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }

// hostCovers is the draft's host rule: equal, or the parent is "*", or the
// parent is "*.D" and the child's host, with any leading "*." removed, ends
// with ".D".
func hostCovers(parent, child string) bool {
	p, c := lowerHost(parent), lowerHost(child)
	switch {
	case p == c, p == "*":
		return true
	case strings.HasPrefix(p, "*."):
		return strings.HasSuffix(strings.TrimPrefix(c, "*."), p[1:])
	}
	return false
}

// pathCovers is the draft's path rule: an exact parent path covers only the
// identical exact path; a parent pattern "p/*" covers a path or pattern that
// equals p or begins with p/.
func pathCovers(parent, child string) bool {
	if !strings.HasSuffix(parent, "/*") {
		return parent == child
	}
	base := strings.TrimSuffix(parent, "/*")
	c := strings.TrimSuffix(child, "/*")
	return c == base || strings.HasPrefix(c, base+"/")
}

func subset(child, parent []string) bool {
	for _, c := range child {
		found := false
		for _, p := range parent {
			if c == p {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (g Grant) port() int {
	if g.Port == 0 {
		return 443
	}
	return g.Port
}

func (g Grant) methods() []string {
	if len(g.Methods) == 0 {
		return []string{"GET", "HEAD"}
	}
	return g.Methods
}

func (g Grant) paths() []string {
	if len(g.Paths) == 0 {
		return []string{"/*"}
	}
	return g.Paths
}

// GrantCovers reports whether the parent grant covers the child grant, by
// the conservative test of draft section 5.3: it may refuse a child that is
// narrower, never accepts one that is broader.
func GrantCovers(parent, child Grant) bool {
	if !hostCovers(parent.Host, child.Host) || parent.port() != child.port() || !subset(child.methods(), parent.methods()) {
		return false
	}
	for _, c := range child.paths() {
		covered := false
		for _, p := range parent.paths() {
			if pathCovers(p, c) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	if len(parent.Tools) > 0 && (len(child.Tools) == 0 || !subset(child.Tools, parent.Tools)) {
		return false
	}
	return child.MaxBodyBytes <= parent.MaxBodyBytes
}

// AttenuatesGrants reports whether every grant of the child is covered by at
// least one grant of the parent, and names the first one that is not.
func AttenuatesGrants(parent, child []Grant) error {
	for _, c := range child {
		ok := false
		for _, p := range parent {
			if GrantCovers(p, c) {
				ok = true
				break
			}
		}
		if !ok {
			raw, _ := json.Marshal(c)
			return fmt.Errorf("the grant %s is not covered by a grant of the parent", raw)
		}
	}
	return nil
}

// ---- chain validation (draft section 5.8, offline) ----

// ChainContext is what CheckReceiptChain needs from the machine.
type ChainContext struct {
	Now time.Time
	// Key returns the trusted public key for a JWS kid.
	Key func(kid string) (ed25519.PublicKey, bool)
	// HolderJKT is the thumbprint of the holder key of the passport the
	// chain is presented with: the leaf's cnf.jkt must be that key.
	HolderJKT string
	// BuildDigest is the build digest of that passport, for a receipt with
	// dlg_build.
	BuildDigest *Digest
	// Status looks a status claim up: whether the lists know the entry, and
	// what they say. A nil Status skips the check.
	Status func(kid string, ref statuslist.Ref, now time.Time) (value uint8, found bool, err error)
}

// CheckReceiptChain runs the offline steps of draft section 5.8 on receipts
// ordered root to leaf and returns one check per step (all named
// "delegation"). A chain that cannot be evaluated fails: an unknown member,
// a budget or an approval that agent-tag does not check is a failure, not a
// pass, because ignoring it could widen authority.
func CheckReceiptChain(toks []*ReceiptToken, ctx ChainContext) []Check {
	var out []Check
	add := func(state, format string, args ...any) {
		out = append(out, Check{Name: "delegation", State: state, Detail: fmt.Sprintf(format, args...)})
	}
	now := ctx.Now
	if now.IsZero() {
		now = time.Now()
	}
	if len(toks) == 0 || len(toks) > MaxReceipts {
		add(Fail, "the chain has %d receipts; the draft allows 1 to %d", len(toks), MaxReceipts)
		return out
	}

	// Members agent-tag cannot evaluate, and the members of a grant it does not know.
	for i, t := range toks {
		for _, k := range []string{"dlg_budget", "dlg_approval", "dlg_principal"} {
			if _, ok := t.Raw[k]; ok {
				add(Fail, "receipt %d has %s, which agent-tag does not check; the draft requires rejecting what a verifier cannot evaluate", i+1, k)
				return out
			}
		}
		if gs, ok := t.Raw["dlg_grants"].([]any); ok {
			for _, g := range gs {
				obj, _ := g.(map[string]any)
				var unknown []string
				for k := range obj {
					if !grantMembers[k] {
						unknown = append(unknown, k)
					}
				}
				sort.Strings(unknown)
				if len(unknown) > 0 {
					add(Fail, "receipt %d has the grant member %s, which this verifier does not know (the draft requires rejecting it)", i+1, strings.Join(unknown, ", "))
					return out
				}
			}
		}
		if len(t.Claims.DlgGrants) == 0 {
			add(Fail, "receipt %d has no dlg_grants", i+1)
			return out
		}
		switch {
		case t.Typ != ReceiptType:
			add(Fail, "receipt %d: typ is %q, want %q", i+1, t.Typ, ReceiptType)
			return out
		case t.Alg != "EdDSA":
			add(Fail, "receipt %d: alg is %q; this verifier supports EdDSA only", i+1, t.Alg)
			return out
		case t.Claims.Iss == "" || t.Claims.Sub == "" || t.Claims.Cnf.JKT == "" || t.Claims.JTI == "" || t.Claims.Iat == 0 || t.Claims.Exp == 0:
			add(Fail, "receipt %d is missing iss, sub, cnf.jkt, jti, iat or exp", i+1)
			return out
		}
	}
	add(OK, "%d receipt(s), root to leaf; each has typ %s, alg EdDSA, grants and the required claims", len(toks), ReceiptType)

	// Signatures: each by a trusted key.
	for i, t := range toks {
		key, ok := ctx.Key(t.Kid)
		switch {
		case !ok:
			add(Fail, "receipt %d is signed with key %s, which this machine does not trust", i+1, short(t.Kid))
			return out
		case !t.VerifySignature(key):
			add(Fail, "receipt %d: the signature does not verify with key %s", i+1, short(t.Kid))
			return out
		}
	}
	add(OK, "every signature verifies with a trusted key")

	// Links: parent digests, principal, delegator.
	for i, t := range toks {
		c := &t.Claims
		if i == 0 {
			if c.DlgParent != nil {
				add(Fail, "receipt 1 is the root of the chain and has a dlg_parent")
				return out
			}
			if err := CheckIssuerURL(c.Iss); err != nil {
				add(Fail, "receipt 1: iss: %v", err)
				return out
			}
			continue
		}
		prev := toks[i-1]
		want := SHA256Digest([]byte(prev.Token))
		switch {
		case c.DlgParent == nil || c.DlgParent.Alg != want.Alg || c.DlgParent.Val != want.Val:
			add(Fail, "receipt %d: dlg_parent is not the SHA-256 digest of receipt %d (the chain is spliced or reordered)", i+1, i)
			return out
		case c.Sub != toks[0].Claims.Sub:
			add(Fail, "receipt %d names the principal %q, the root receipt %q", i+1, c.Sub, toks[0].Claims.Sub)
			return out
		case c.Iss != ThumbprintURI(prev.Claims.Cnf.JKT):
			add(Fail, "receipt %d: iss is not the thumbprint URI of the holder receipt %d delegates to", i+1, i)
			return out
		}
		key, _ := ctx.Key(t.Kid)
		if Thumbprint(key) != prev.Claims.Cnf.JKT {
			add(Fail, "receipt %d is signed by key %s, which is not the holder key (%s) that receipt %d delegates to: agent-tag signs every receipt with the owner key, so a chain verifies in this form only where each delegate's holder key is the owner key", i+1, short(t.Kid), short(prev.Claims.Cnf.JKT), i)
			return out
		}
	}
	add(OK, "dlg_parent digests, the principal and each delegator link up")

	// Holder binding of the leaf.
	leaf := toks[len(toks)-1]
	if ctx.HolderJKT != "" && leaf.Claims.Cnf.JKT != ctx.HolderJKT {
		add(Fail, "the last receipt delegates to holder %s, the passport's holder key is %s", short(leaf.Claims.Cnf.JKT), short(ctx.HolderJKT))
		return out
	}
	if leaf.Claims.DlgBuild != nil && ctx.BuildDigest != nil && (leaf.Claims.DlgBuild.Alg != ctx.BuildDigest.Alg || leaf.Claims.DlgBuild.Val != ctx.BuildDigest.Val) {
		add(Fail, "the last receipt's dlg_build is not the build digest of the passport")
		return out
	}
	add(OK, "the last receipt delegates to the passport's holder key (%s)", short(leaf.Claims.Cnf.JKT))

	// Attenuation and expiry.
	for i := 1; i < len(toks); i++ {
		p, c := &toks[i-1].Claims, &toks[i].Claims
		if err := AttenuatesGrants(p.DlgGrants, c.DlgGrants); err != nil {
			add(Fail, "receipt %d widens receipt %d: %v", i+1, i, err)
			return out
		}
		if c.Exp > p.Exp {
			add(Fail, "receipt %d outlives receipt %d (%s after %s)", i+1, i, time.Unix(c.Exp, 0).UTC().Format(time.RFC3339), time.Unix(p.Exp, 0).UTC().Format(time.RFC3339))
			return out
		}
		if len(p.Aud) > 0 && (len(c.Aud) == 0 || !subset(c.Aud, p.Aud)) {
			add(Fail, "receipt %d has no aud, or one wider than receipt %d", i+1, i)
			return out
		}
	}
	add(OK, "each receipt narrows the one before it and ends no later")

	// Time.
	for i, t := range toks {
		c := &t.Claims
		switch {
		case c.Exp <= c.Iat:
			add(Fail, "receipt %d: exp is not after iat", i+1)
			return out
		case !now.Before(time.Unix(c.Exp, 0)):
			add(Fail, "receipt %d expired at %s", i+1, time.Unix(c.Exp, 0).UTC().Format(time.RFC3339))
			return out
		case time.Unix(c.Iat, 0).After(now.Add(Skew)):
			add(Fail, "receipt %d was issued in the future (%s)", i+1, time.Unix(c.Iat, 0).UTC().Format(time.RFC3339))
			return out
		}
	}
	add(OK, "every receipt is within its validity, the last until %s", time.Unix(leaf.Claims.Exp, 0).UTC().Format(time.RFC3339))

	// Status.
	if ctx.Status == nil {
		return out
	}
	checked, missing := 0, 0
	for i, t := range toks {
		if len(t.Claims.Status) == 0 {
			continue
		}
		claim, err := statuslist.ParseClaim(t.Claims.Status)
		if err != nil || claim.StatusList == nil {
			add(Fail, "receipt %d: the status claim is invalid", i+1)
			return out
		}
		v, found, err := ctx.Status(t.Kid, *claim.StatusList, now)
		switch {
		case err != nil:
			add(Fail, "receipt %d: the status list cannot be used: %v", i+1, err)
			return out
		case !found:
			missing++
		case v != statuslist.Valid:
			add(Fail, "receipt %d is %s at entry %d of %s", i+1, statuslist.Name(v), claim.StatusList.Idx, claim.StatusList.URI)
			return out
		default:
			checked++
		}
	}
	switch {
	case missing > 0:
		add(Skip, "%d receipt(s) have a status claim whose list this machine does not hold (pull the owner's registry, or pass --status-list <file>)", missing)
	case checked > 0:
		add(OK, "the status lists say every receipt is valid")
	}
	return out
}
