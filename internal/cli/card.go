package cli

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/card"
	"github.com/petrhromadka/agent-tag/internal/passport"
	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

const cardUsage = `Usage: agent-tag card sign|verify [flags]

  agent-tag card sign <tag> --card agent-card.json [flags]
  agent-tag card verify <agent-card.json> [flags]

sign adds a detached JWS signature of the owner key to an A2A v1.0 Agent Card, over its RFC 8785
canonical form, as the A2A specification (section 8.4) and its reference library define it.
verify checks every signature of a card against this machine's trust only: it never fetches the
jku of a signature, and it checks that the card's name and provider are the tag's agent and owner.
Run 'agent-tag help card sign' or 'agent-tag help card verify' for the flags.

Example:
  agent-tag card verify agent-card.json
`

func (a *App) card(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, cardUsage)
		return exitUsage
	}
	switch args[0] {
	case "sign":
		return a.cardSign(args[1:])
	case "verify":
		return a.cardVerify(args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(a.Stdout, cardUsage)
		return exitOK
	}
	a.errorf("card: unknown subcommand %q (want sign or verify)", args[0])
	fmt.Fprint(a.Stderr, cardUsage)
	return exitUsage
}

// cardSignJSON is card sign's --json output.
type cardSignJSON struct {
	Card      string   `json:"card"`
	Kid       string   `json:"kid"`
	Alg       string   `json:"alg"`
	Jku       string   `json:"jku,omitempty"`
	Tag       string   `json:"tag"`
	Signature int      `json:"signatures"`
	Defaults  []string `json:"default_valued_members,omitempty"`
}

func (a *App) cardSign(args []string) int {
	fs, home := a.flags("card sign")
	cardFile := fs.String("card", "", "the Agent Card to sign: a JSON file (required)")
	out := fs.String("out", "", "write the signed card here instead of into --card; '-' writes it to standard output")
	jku := fs.String("jku", "", "HTTPS URL of the key set to name in the signature's jku (information for readers; verifiers must not fetch it)")
	keyRef := fs.String("key", "", "owner key id, fingerprint or key file (default: the key that signed the tag)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 || *cardFile == "" {
		a.failf("name the tag and the card: 'agent-tag card sign <tag id> --card agent-card.json'", "card sign needs a tag and --card")
		return exitUsage
	}
	if *jku != "" {
		if err := cardHTTPS(*jku); err != nil {
			a.errorf("--jku: %v", err)
			return exitUsage
		}
	}
	data, err := os.ReadFile(*cardFile)
	if err != nil {
		a.errorf("--card: %v", err)
		return exitUsage
	}
	doc, err := card.Parse(data)
	if err != nil {
		a.errorf("%s: %v", *cardFile, err)
		return exitInvalid
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	h, _ := os.Hostname()
	t, _, _, err := a.verifyRef(s, pos[0], nil, nil, h)
	if err != nil {
		a.failf("check the tag with 'agent-tag verify "+pos[0]+"'; a card is signed only for a tag that is valid and not revoked here",
			"the tag is not valid, so its card is not signed: %v", err)
		return exitInvalid
	}
	if problems := identityProblems(doc, t); len(problems) > 0 {
		a.failf("make the card say who the tag says (name = the tag's agent, provider.organization = its owner), or issue a tag for this card",
			"the card does not describe tag %s: %s", t.ID, strings.Join(problems, "; "))
		return exitInvalid
	}
	ref := *keyRef
	if ref == "" {
		ref = t.KID
	}
	priv, err := s.LoadPrivate(ref)
	if err != nil {
		a.failf("run this on the machine that holds the owner key, or name it with --key <key id>", "the owner key is needed to sign: %v", err)
		return exitInvalid
	}
	pub := priv.Public().(ed25519.PublicKey)
	if tag.KeyID(pub) != tag.ShortKeyID(t.KID) {
		a.errorf("key %s did not sign tag %s (key %s did): a card is signed by the key of its tag", tag.KeyID(pub), t.ID, tag.ShortKeyID(t.KID))
		return exitInvalid
	}
	kid := passport.Thumbprint(pub)
	sig, err := card.Sign(doc, priv, kid, *jku)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	signed, err := doc.WithSignature(sig)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	dest := *out
	if dest == "" {
		dest = *cardFile
	}
	if dest == "-" {
		if _, err := a.Stdout.Write(signed); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	} else if err := safefile.Write(dest, signed, 0o644); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	defaults := doc.Defaults()
	if *asJSON {
		if dest == "-" {
			a.errorf("note: --json and --out - both want standard output; the card was written there and the summary is skipped")
			return exitOK
		}
		res := cardSignJSON{Card: dest, Kid: kid, Alg: card.Alg, Jku: *jku, Tag: t.ID, Signature: len(doc.Signatures) + 1, Defaults: defaults}
		for _, s := range doc.Signatures {
			if s.KID() == kid {
				res.Signature--
				break
			}
		}
		return a.printJSON(res)
	}
	st := a.errStyle()
	fmt.Fprintf(a.Stderr, "%s %s with the owner key of tag %s\n", st.green("signed"), dest, t.ID)
	fields := []field{{"kid", kid}, {"alg", card.Alg}, {"card", fmt.Sprintf("name %q, provider %q", doc.Name, doc.Org)}}
	if *jku != "" {
		fields = append(fields, field{"jku", *jku + " (information only)"})
	}
	writeFields(a.Stderr, st, "  ", fields)
	if len(defaults) > 0 {
		a.errorf("note: %s hold an empty value; A2A section 8.4.1 has a verifier leave out members with default values before it canonicalizes, so remove them from the card and sign again, or another implementation will not verify this signature", strings.Join(defaults, ", "))
	}
	return exitOK
}

// identityProblems compares the card with the tag it is for.
func identityProblems(doc *card.Document, t *tag.Tag) []string {
	var p []string
	switch {
	case doc.Name == "":
		p = append(p, "the card has no name")
	case doc.Name != t.Agent:
		p = append(p, fmt.Sprintf("name %q is not the tag's agent %q", doc.Name, t.Agent))
	}
	switch {
	case doc.Org == "":
		p = append(p, "the card has no provider.organization")
	case doc.Org != t.Owner:
		p = append(p, fmt.Sprintf("provider.organization %q is not the tag's owner %q", doc.Org, t.Owner))
	}
	return p
}

func cardHTTPS(v string) error {
	if !strings.HasPrefix(v, "https://") || len(v) <= len("https://") {
		return fmt.Errorf("%q is not an https URL", v)
	}
	return nil
}

// cardVerifyJSON is card verify's --json output.
type cardVerifyJSON struct {
	Valid      bool             `json:"valid"`
	Name       string           `json:"name"`
	Provider   string           `json:"provider"`
	Signatures []cardSigJSON    `json:"signatures"`
	Checks     []passport.Check `json:"checks"`
	Tag        *tagInfo         `json:"tag,omitempty"`
}

type cardSigJSON struct {
	Kid      string `json:"kid,omitempty"`
	Alg      string `json:"alg,omitempty"`
	Jku      string `json:"jku,omitempty"`
	Verified bool   `json:"verified"`
	Error    string `json:"error,omitempty"`
}

func (a *App) cardVerify(args []string) int {
	fs, home := a.flags("card verify")
	var pub repeated
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable)")
	tagRef := fs.String("tag", "", "the tag the card must describe: id, file or token (default: a tag of the signing key whose agent and owner are the card's name and provider)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.errorf("card verify needs one Agent Card: a file, or '-' for standard input")
		return exitUsage
	}
	var data []byte
	var err error
	if pos[0] == "-" {
		data, err = io.ReadAll(a.Stdin)
	} else {
		data, err = os.ReadFile(pos[0])
	}
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	doc, err := card.Parse(data)
	if err != nil {
		a.errorf("%s: %v", pos[0], err)
		return exitInvalid
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	v, verr := a.loadVerifier(s, pub, nil)
	if verr != nil {
		a.errorf("%v", verr)
		return exitInvalid
	}
	// kid names a key by its RFC 7638 thumbprint, as the key directory does; the tag key id and
	// fingerprint are accepted too. Only keys this machine trusts are looked at.
	resolve := func(kid string) (ed25519.PublicKey, bool) {
		for _, k := range v.trust {
			if passport.Thumbprint(k) == kid {
				return k, true
			}
		}
		return v.trust.Lookup(kid)
	}
	results := doc.Verify(resolve)

	res := cardVerifyJSON{Name: doc.Name, Provider: doc.Org, Signatures: []cardSigJSON{}}
	add := func(name, state, format string, args ...any) {
		res.Checks = append(res.Checks, passport.Check{Name: name, State: state, Detail: fmt.Sprintf(format, args...)})
	}
	var signers []ed25519.PublicKey
	switch {
	case len(results) == 0:
		add("signature", passport.Fail, "the card carries no signature (agent-tag card sign <tag> --card %s)", pos[0])
	default:
		for _, r := range results {
			res.Signatures = append(res.Signatures, cardSigJSON{Kid: r.Kid, Alg: r.Alg, Jku: r.Jku, Verified: r.Err == nil, Error: errString(r.Err)})
			if r.Err != nil {
				add("signature", passport.Fail, "signature %d: %v", r.Index+1, r.Err)
				continue
			}
			signers = append(signers, r.Key)
			add("signature", passport.OK, "signature %d: EdDSA, signed by trusted key %s", r.Index+1, tag.KeyID(r.Key))
		}
	}
	for _, r := range results {
		if r.Jku != "" {
			add("jku", passport.Skip, "%s is not fetched: a card's own jku never decides which keys to trust", r.Jku)
			break
		}
	}
	if len(signers) > 0 {
		res.Checks = append(res.Checks, a.cardTagChecks(s, v, doc, *tagRef, signers, &res)...)
	} else {
		add("tag", passport.Skip, "no signature verified, so no tag is looked for")
	}
	if d := doc.Defaults(); len(d) > 0 {
		add("canonical", passport.Skip, "%s hold an empty value; a verifier that drops default values (A2A 8.4.1) computes another payload than the one signed", strings.Join(d, ", "))
	}

	res.Valid = true
	for _, c := range res.Checks {
		if c.State == passport.Fail {
			res.Valid = false
		}
	}
	if *asJSON {
		a.printJSON(res)
	} else {
		a.printCardResult(&res)
	}
	if !res.Valid {
		return exitInvalid
	}
	return exitOK
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// cardTagChecks ties the card to a tag of the key that signed it: the tag verifies on this
// machine, the key is the tag's, and the card's name and provider are the tag's agent and
// owner. Without --tag, a valid tag of a signing key that fits the card is looked for in the
// tag store.
func (a *App) cardTagChecks(s *store.Store, v *verifier, doc *card.Document, ref string, signers []ed25519.PublicKey, res *cardVerifyJSON) []passport.Check {
	h, _ := os.Hostname()
	now := time.Now()
	fail := func(format string, args ...any) []passport.Check {
		return []passport.Check{{Name: "tag", State: passport.Fail, Detail: fmt.Sprintf(format, args...)}}
	}
	signedBy := func(t *tag.Tag) bool {
		for _, k := range signers {
			if tag.KeyID(k) == tag.ShortKeyID(t.KID) {
				return true
			}
		}
		return false
	}
	var t *tag.Tag
	if ref != "" {
		token, _, err := v.resolve(s, ref, a.Stdin)
		if err != nil {
			return fail("%s: %v", ref, err)
		}
		if t, err = v.verify(token, h, now); err != nil {
			return fail("%s is not valid on this machine: %v", ref, err)
		}
		if !signedBy(t) {
			return fail("tag %s is signed by key %s, which did not sign the card", t.ID, tag.ShortKeyID(t.KID))
		}
	} else {
		all, err := s.Tags()
		if err != nil {
			return fail("%v", err)
		}
		var near []string
		for _, c := range all {
			if !signedBy(c) || c.Agent != doc.Name || c.Owner != doc.Org {
				continue
			}
			if _, err := v.verify(c.Token, h, now); err != nil {
				near = append(near, fmt.Sprintf("%s (%v)", c.ID, err))
				continue
			}
			t = c
			break
		}
		if t == nil {
			detail := fmt.Sprintf("no valid tag of the signing key has agent %q and owner %q", doc.Name, doc.Org)
			if len(near) > 0 {
				detail += "; " + strings.Join(near, "; ")
			}
			return fail("%s", detail)
		}
	}
	res.Tag = infoOf(t)
	out := []passport.Check{{Name: "tag", State: passport.OK, Detail: fmt.Sprintf("%s is valid and not revoked, signed by the key that signed the card", t.ID)}}
	if p := identityProblems(doc, t); len(p) > 0 {
		for _, m := range p {
			out = append(out, passport.Check{Name: "identity", State: passport.Fail, Detail: m})
		}
		return out
	}
	out = append(out,
		passport.Check{Name: "name", State: passport.OK, Detail: fmt.Sprintf("%q is the tag's agent", doc.Name)},
		passport.Check{Name: "provider", State: passport.OK, Detail: fmt.Sprintf("%q is the tag's owner", doc.Org)})
	return out
}

func (a *App) printCardResult(res *cardVerifyJSON) {
	st := a.outStyle()
	state := st.green("valid")
	if !res.Valid {
		state = st.red("not valid")
	}
	fmt.Fprintf(a.Stdout, "agent card %s (checked offline)\n", state)
	fields := []field{{"name", res.Name}, {"provider", res.Provider}}
	if res.Tag != nil {
		fields = append(fields, field{"tag", res.Tag.ID})
	}
	writeFields(a.Stdout, st, "  ", fields)
	fmt.Fprintf(a.Stdout, "\n%s\n", st.bold("Checks"))
	width := 0
	for _, ch := range res.Checks {
		width = max(width, len(ch.Name))
	}
	for _, ch := range res.Checks {
		fmt.Fprintf(a.Stdout, "  %s  %s  %s\n", pad(st.state(ch.State), 4, false), pad(ch.Name, width, false), ch.Detail)
	}
}

// exportSigAgentCard writes a Signature Agent Card for a tag: client metadata that is also an
// MCP Client ID Metadata Document.
func (a *App) exportSigAgentCard(args []string) int {
	fs, home := a.flags("export sig-agent-card")
	clientID := fs.String("client-id", "", "HTTPS URL the card will be served from; the card's client_id (required)")
	jwks := fs.String("jwks-uri", "", "HTTPS URL of the key directory (default: <origin of --client-id>/"+".well-known/http-message-signatures-directory)")
	name := fs.String("client-name", "", "client_name (default: the tag's agent name and owner)")
	clientURI := fs.String("client-uri", "", "client_uri: a page that says what the agent does")
	logo := fs.String("logo-uri", "", "logo_uri")
	var contacts, redirects multi
	fs.Var(&contacts, "contact", "a contact URI such as mailto:bot-support@example.com (repeatable)")
	fs.Var(&redirects, "redirect-uri", "an OAuth redirect URI, for a client that also runs an MCP authorization flow (repeatable)")
	ua := fs.String("expected-user-agent", "", "web_bot_auth expected-user-agent")
	product := fs.String("product-token", "", "web_bot_auth rfc9309-product-token")
	compliance := fs.String("robots-compliance", "", "web_bot_auth rfc9309-compliance: true or false (default: left out)")
	trigger := fs.String("trigger", "", "web_bot_auth trigger: fetcher (a user starts the request) or crawler")
	purpose := fs.String("purpose", "", "web_bot_auth purpose (default: the tag's purpose)")
	targeted := fs.String("targeted-content", "", "web_bot_auth targeted-content")
	rateControl := fs.String("rate-control", "", "web_bot_auth rate-control")
	rate := fs.String("rate-expectation", "", "web_bot_auth rate-expectation, e.g. avg=10rps;max=100rps")
	ips := fs.String("ips-uri", "", "web_bot_auth ips_uri: HTTPS URL of the agent's IP address list")
	var known multi
	fs.Var(&known, "known-url", "web_bot_auth known-urls entry (repeatable)")
	outFile := fs.String("out", "", "also write the card to this file")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 || *clientID == "" {
		a.failf("name the tag and where the card will be served: 'agent-tag export sig-agent-card <tag id> --client-id https://agents.example.com/bot'", "export sig-agent-card needs a tag and --client-id")
		return exitUsage
	}
	if err := card.CheckClientID(*clientID); err != nil {
		a.errorf("--client-id: %v", err)
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	h, _ := os.Hostname()
	t, _, _, err := a.verifyRef(s, pos[0], nil, nil, h)
	if err != nil {
		a.failf("check the tag with 'agent-tag verify "+pos[0]+"'; a card is made only for a tag that is valid and not revoked here",
			"the tag is not valid, so no card is made for it: %v", err)
		return exitInvalid
	}
	jwksURI := *jwks
	if jwksURI == "" {
		origin := *clientID
		if i := strings.Index(origin[len("https://"):], "/"); i >= 0 {
			origin = origin[:len("https://")+i]
		}
		jwksURI = origin + "/.well-known/http-message-signatures-directory"
	}
	c := card.SigAgent{
		ClientID: *clientID, ClientName: *name, ClientURI: *clientURI, LogoURI: *logo,
		Contacts: contacts, RedirectURIs: redirects, JWKSURI: jwksURI,
		WebBotAuth: card.WebBotAuth{
			ExpectedUserAgent: *ua, RFC9309Token: *product, Trigger: *trigger, Purpose: *purpose,
			TargetedContent: *targeted, RateControl: *rateControl, RateExpectation: *rate, KnownURLs: known, IPsURI: *ips,
		},
	}
	if c.ClientName == "" {
		c.ClientName = t.Agent + " (" + t.Owner + ")"
	}
	if c.WebBotAuth.Purpose == "" {
		c.WebBotAuth.Purpose = t.Purpose
	}
	switch *compliance {
	case "":
	case "true", "false":
		b := *compliance == "true"
		c.WebBotAuth.RFC9309Compliance = &b
	default:
		a.errorf("--robots-compliance: want true or false, not %q", *compliance)
		return exitUsage
	}
	if len(c.WebBotAuth.KnownURLs) == 0 && c.WebBotAuth.ExpectedUserAgent == "" && c.WebBotAuth.RFC9309Token == "" &&
		c.WebBotAuth.Trigger == "" && c.WebBotAuth.Purpose == "" && c.WebBotAuth.TargetedContent == "" &&
		c.WebBotAuth.RateControl == "" && c.WebBotAuth.RateExpectation == "" && c.WebBotAuth.IPsURI == "" {
		// The draft wants at least one parameter; web_bot_auth marks the card as a signature
		// agent's. A tag always has an owner and an agent, so say so.
		c.WebBotAuth.Purpose = "agent run by " + t.Owner
	}
	body, err := c.Build()
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	if *outFile != "" {
		if err := os.WriteFile(*outFile, body, 0o644); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	if *asJSON {
		var doc any
		_ = json.Unmarshal(body, &doc)
		return a.printJSON(doc)
	}
	_, _ = a.Stdout.Write(body)
	st := a.errStyle()
	fmt.Fprintf(a.Stderr, "%s for %s\n", st.green("signature agent card"), t.ID)
	writeFields(a.Stderr, st, "  ", []field{{"client_id", c.ClientID}, {"jwks_uri", c.JWKSURI}})
	a.errorf("note: serve it at %s as application/json, and run 'agent-tag publish --sig-agent-card <file>' to put it beside the key directory; the key directory must be served at %s", c.ClientID, c.JWKSURI)
	return exitOK
}
