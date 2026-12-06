package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/identity"
	"github.com/petrhromadka/agent-tag/internal/jose"
)

const verifyHelpText = `Usage: agent-tag token verify <token|file> --keys <jwks|spiffe-bundle> [flags]

verify checks, offline, an identity token that another system issued for an agent (a SPIFFE
JWT-SVID, a Microsoft Entra agent token, an AWS STS web identity token, an OAuth Identity
Assertion JWT Authorization Grant, a Transaction Token) against a key file you provide, and prints
its normalised claims. Keys are never fetched. Run 'agent-tag help token verify' for the flags.

Example:
  agent-tag token verify svid.jwt --keys bundle.json
`

func (a *App) tokenCmd(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, verifyHelpText)
		return exitUsage
	}
	switch args[0] {
	case "verify":
		return a.tokenVerify(args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(a.Stdout, verifyHelpText)
		return exitOK
	}
	a.errorf("token: unknown subcommand %q (want verify)", args[0])
	fmt.Fprint(a.Stderr, verifyHelpText)
	return exitUsage
}

// tokenJSON is token verify's --json output.
type tokenJSON struct {
	Valid   bool   `json:"valid"`
	Reason  string `json:"reason,omitempty"`
	Error   string `json:"error,omitempty"`
	Fix     string `json:"fix,omitempty"`
	Profile string `json:"profile,omitempty"`
	// Doc is the document and revision the profile follows.
	Doc             string         `json:"doc,omitempty"`
	Alg             string         `json:"alg,omitempty"`
	KeyID           string         `json:"kid,omitempty"`
	Type            string         `json:"typ,omitempty"`
	Issuer          string         `json:"issuer,omitempty"`
	Subject         string         `json:"subject,omitempty"`
	Audience        []string       `json:"audience,omitempty"`
	AudienceChecked bool           `json:"audience_checked"`
	IssuerChecked   bool           `json:"issuer_checked"`
	IssuedAt        string         `json:"issued_at,omitempty"`
	NotBefore       string         `json:"not_before,omitempty"`
	Expires         string         `json:"expires,omitempty"`
	Identity        *jose.Identity `json:"identity,omitempty"`
	Claims          []jose.Fact    `json:"claims,omitempty"`
	Notes           []string       `json:"notes,omitempty"`
	KeyNotes        []string       `json:"key_notes,omitempty"`
	CheckedAt       string         `json:"checked_at"`
	// Link and LinkTag say how the token compares with the links of --tag.
	Link    *linkInfo `json:"link,omitempty"`
	LinkTag string    `json:"link_tag,omitempty"`
}

func (a *App) tokenVerify(args []string) int {
	fs, home := a.flags("token verify")
	keys := fs.String("keys", "", "the JWKS or SPIFFE bundle file that verifies the token (required; a file, never fetched)")
	profile := fs.String("profile", jose.ProfileAuto, "what kind of token it is: "+strings.Join(jose.ProfileNames(), ", ")+" (a policy that expects one kind names it: auto only reads what the token says it is)")
	aud := fs.String("aud", "", "require this audience")
	iss := fs.String("iss", "", "require this issuer")
	at := fs.String("at", "", "check the lifetime at this time, RFC 3339 or Unix seconds (default: now)")
	leeway := fs.Duration("leeway", identityLeeway, "clock skew tolerated at both ends of the token's lifetime")
	var algs repeated
	fs.Var(&algs, "alg", "replace the profile's allow-list of signature algorithms (repeatable), for an issuer that signs with another: "+strings.Join(jose.SupportedAlgs(), ", ")+". none and the HMAC algorithms are refused whatever is listed")
	tagRef := fs.String("tag", "", "also compare the token with this tag's spiffe_id or entra_agent_id link: a tag id from the store, or a tag file")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 || *keys == "" {
		a.failf("pass the token (or a file that holds it, or '-' for stdin) and the key file: 'agent-tag token verify svid.jwt --keys bundle.json'", "token verify needs a token and --keys")
		return exitUsage
	}
	now := time.Now()
	if *at != "" {
		t, err := parseAt(*at)
		if err != nil {
			a.errorf("--at: %v", err)
			return exitUsage
		}
		now = t
	}
	token, fromFile, err := a.tokenArg(pos[0])
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if !fromFile {
		a.errorf("note: the token is on this command line, where other local users and EDR can read it; pass a file instead")
	}
	out := tokenJSON{CheckedAt: now.UTC().Format(time.RFC3339)}
	ks, err := readKeyFile(*keys)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	out.KeyNotes = ks.Notes
	opts := jose.Options{Profile: *profile, Audience: *aud, Issuer: *iss, At: now, Leeway: *leeway, Algs: algs}
	res, verr := jose.VerifyToken(token, ks, opts)
	if verr != nil {
		out.Reason, out.Error = jose.Reason(verr), verr.Error()
		out.Fix = tokenFix(verr)
		return a.tokenDone(out, nil, *asJSON, exitInvalid)
	}
	fillToken(&out, res)
	if *tagRef != "" {
		s, ok := a.open(*home)
		if !ok {
			return exitInvalid
		}
		host, _ := os.Hostname()
		t, _, _, terr := a.verifyRef(s, *tagRef, nil, nil, host)
		if terr != nil {
			a.errorf("--tag: %v", terr)
			return exitInvalid
		}
		cmp := identity.Compare(t.Links, presentedOf(res))
		lo := &linkOutcome{State: identity.StateClaimed, Profile: res.Profile, Issuer: res.Issuer, Compare: cmp}
		if cmp.State == identity.StateVerified || cmp.State == identity.StateMismatch {
			lo.State, lo.ID = cmp.State, proved(cmp)
		}
		out.Link, out.LinkTag = linkInfoOf(lo), t.ID
	}
	return a.tokenDone(out, res, *asJSON, exitOK)
}

// tokenArg returns the token from the argument: a file, standard input for
// '-', or else the token itself (fromFile is then false).
func (a *App) tokenArg(arg string) (token string, fromFile bool, err error) {
	if arg == "-" {
		token, err = readLimited("-", jose.MaxTokenSize+1024, a.Stdin)
		return token, true, err
	}
	if st, serr := os.Stat(arg); serr == nil && st.Mode().IsRegular() {
		token, err = readLimited(arg, jose.MaxTokenSize+1024, nil)
		return token, true, err
	}
	if strings.Count(arg, ".") != 2 {
		return "", false, fmt.Errorf("%q is neither a file nor a token (a compact token has three dot-separated parts)", arg)
	}
	return strings.TrimSpace(arg), false, nil
}

func parseAt(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= 0 {
		return time.Unix(n, 0), nil
	}
	return time.Time{}, fmt.Errorf("%q is neither an RFC 3339 time (2026-12-06T12:00:00Z) nor Unix seconds", s)
}

func fillToken(out *tokenJSON, r *jose.Result) {
	out.Valid = true
	out.Profile, out.Doc = r.Profile, r.Doc
	out.Alg, out.KeyID, out.Type = r.Header.Alg, r.KeyID, r.Header.Typ
	out.Issuer, out.Subject, out.Audience = r.Issuer, r.Subject, r.Audience
	out.AudienceChecked, out.IssuerChecked = r.AudienceChecked, r.IssuerChecked
	out.IssuedAt, out.NotBefore, out.Expires = rfc3339(r.IssuedAt), rfc3339(r.NotBefore), rfc3339(r.Expires)
	if r.Identity != (jose.Identity{}) {
		id := r.Identity
		out.Identity = &id
	}
	out.Claims, out.Notes = r.Facts, r.Notes
}

func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// tokenFix is the next step for each way a token fails.
func tokenFix(err error) string {
	switch jose.Reason(err) {
	case "expired", "not-yet-valid":
		return "get a fresh token, or check this machine's clock (--at checks the lifetime at another time)"
	case "kid-not-found", "kid-required", "no-keys", "key-type":
		return "give the key file of the issuer that signed this token (its JWKS, or the SPIFFE bundle), downloaded from a source you trust"
	case "alg-none", "alg-hmac":
		return "a token that is unsigned or signed with a shared secret is never accepted; ask the issuer for an asymmetric signature"
	case "alg-not-allowed":
		return "the profile lists the algorithms its document allows; --alg replaces the list for an issuer you know signs with another"
	case "audience", "issuer":
		return "the token was issued for another audience or by another issuer than the one asked for"
	case "profile":
		return "name the kind of token with --profile (" + strings.Join(jose.ProfileNames(), ", ") + ")"
	}
	return "check the token and the key file, then try again"
}

func (a *App) tokenDone(out tokenJSON, res *jose.Result, asJSON bool, code int) int {
	if asJSON {
		a.printJSON(&out)
		return code
	}
	if code != exitOK {
		a.report("invalid: "+out.Error, out.Fix)
		return code
	}
	st := a.outStyle()
	fmt.Fprintln(a.Stdout, st.bold(st.state("valid")))
	fields := []field{{"profile", out.Profile + "  (" + out.Doc + ")"}}
	key := "key " + kidOrNone(out.KeyID) + ", " + out.Alg
	fields = append(fields, field{"signed by", key})
	if out.Issuer != "" {
		fields = append(fields, field{"issuer", checked(out.Issuer, out.IssuerChecked, "pass --iss to require one")})
	}
	if out.Subject != "" {
		fields = append(fields, field{"subject", out.Subject})
	}
	if len(out.Audience) > 0 {
		fields = append(fields, field{"audience", checked(strings.Join(out.Audience, " "), out.AudienceChecked, "pass --aud to require one")})
	}
	if out.IssuedAt != "" {
		fields = append(fields, field{"issued", out.IssuedAt})
	}
	if out.NotBefore != "" {
		fields = append(fields, field{"not before", out.NotBefore})
	}
	fields = append(fields, field{"expires", out.Expires + "  (" + untilText(res.Expires, out.CheckedAt) + ")"})
	writeFieldsMin(a.Stdout, st, "  ", 10, fields)
	if len(out.Claims) > 0 {
		fmt.Fprintln(a.Stdout, "\nclaims")
		cf := make([]field, 0, len(out.Claims))
		for _, c := range out.Claims {
			cf = append(cf, field{c.Name, c.Value})
		}
		writeFieldsMin(a.Stdout, st, "  ", 10, cf)
	}
	if out.Link != nil {
		fmt.Fprintf(a.Stdout, "\nlinked identity of tag %s: %s\n", out.LinkTag, out.Link.State)
		for _, ch := range out.Link.Checks {
			line := fmt.Sprintf("  %-18s %s  [%s]", ch.Label, ch.Want, ch.State)
			if ch.State == identity.StateMismatch {
				line += "  the token says " + ch.Got
			}
			fmt.Fprintln(a.Stdout, line)
		}
		if out.Link.Note != "" {
			fmt.Fprintf(a.Stdout, "  %s\n", out.Link.Note)
		}
	}
	for _, n := range append(append([]string(nil), out.Notes...), out.KeyNotes...) {
		fmt.Fprintf(a.Stdout, "\nnote: %s\n", n)
	}
	return code
}

func kidOrNone(s string) string {
	if s == "" {
		return "(no kid)"
	}
	return s
}

func checked(v string, was bool, hint string) string {
	if was {
		return v + "  (matches what was asked for)"
	}
	return v + "  (not checked: " + hint + ")"
}

func untilText(exp time.Time, checkedAt string) string {
	now, err := time.Parse(time.RFC3339, checkedAt)
	if err != nil {
		return ""
	}
	d := exp.Sub(now).Round(time.Second)
	if d < 0 {
		return "inside the leeway, expired " + (-d).String() + " before the checked time"
	}
	return "in " + d.String()
}
