package cli

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/bom"
	"github.com/petrhromadka/agent-tag/internal/identity"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/passport"
	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

const exportUsage = `Usage: agent-tag export passport|sig-agent-card|verify [flags]

  agent-tag export passport <tag> --issuer <url> --controller <origin> --model <vendor/model> [flags]
  agent-tag export passport --receipt <receipt> --grant-host <host> --receipts-out <file> ... (a sub-agent and its Delegation Receipts)
  agent-tag export sig-agent-card <tag> --client-id <url> [flags]
  agent-tag export verify <passport> [flags]

passport renders a tag, and optionally one launch of it, as the claim set of an
Agent Passport (draft-le-agent-passport-03), unsigned or signed with the owner key.
sig-agent-card renders a Signature Agent Card (draft-meunier-webbotauth-registry-04) that is also
an OAuth Client ID Metadata Document, with a jwks_uri that points at the key directory.
With --receipt it renders a sub-agent: the passport of the last receipt's agent and, in --receipts-out, the
chain of Delegation Receipts (draft section 5), signed by the owner key.
verify checks a passport or claim set offline against this machine's trust, and with --receipts the
receipts it is presented with.
Run 'agent-tag help export passport', 'export sig-agent-card' or 'export verify' for the flags.

Example:
  agent-tag export verify passport.json
`

func (a *App) export(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, exportUsage)
		return exitUsage
	}
	switch args[0] {
	case "passport":
		return a.exportPassport(args[1:])
	case "sig-agent-card":
		return a.exportSigAgentCard(args[1:])
	case "verify":
		return a.exportVerify(args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(a.Stdout, exportUsage)
		return exitOK
	}
	a.errorf("export: unknown format %q (want passport, sig-agent-card or verify)", args[0])
	fmt.Fprint(a.Stderr, exportUsage)
	return exitUsage
}

func (a *App) exportPassport(args []string) int {
	fs, home := a.flags("export passport")
	issuer := fs.String("issuer", "", "HTTPS URL of the passport issuer, the draft's iss (required)")
	controller := fs.String("controller", "", "HTTPS origin of the accountable controller, e.g. https://example.com (required)")
	model := fs.String("model", "", "the model the agent runs, as vendor/model-id (required: agent-tag does not know it)")
	holder := fs.String("holder", "", "public key file of the agent's holder key (default: the owner key, as in personal mode)")
	config := fs.String("config", "", "JSON file with the agent's configuration object (default: the tag's own policy, see spec 15.2)")
	launch := fs.String("launch", "", "record this launch (a launch id from the launch log): its executable hash and host")
	logFile := fs.String("launch-log", "", "launch log to read (default: this machine's)")
	ttl := fs.String("ttl", "1h", "lifetime, at most 24h, cut at the tag's expiry")
	sign := fs.Bool("sign", false, "sign the passport with the owner key and print the JWT instead of the claim set")
	out := fs.String("out", "", "also write the result to this file")
	keyRef := fs.String("key", "", "owner key id, fingerprint or key file (default: the key that signed the tag)")
	var tools multi
	fs.Var(&tools, "tool", "a tool of the build: <id> or <id>=sha256:<hex> or <id>=<attestation file> (repeatable)")
	receiptRef := fs.String("receipt", "", "render the sub-agent of this delegation receipt (an id from the store, a chain file, or the token): the passport is the sub-agent's, and its chain becomes Delegation Receipts, written to --receipts-out")
	receiptsOut := fs.String("receipts-out", "", "with --receipt: write the Delegation Receipts, one signed JWT per line, root to leaf, to this file (required unless --json)")
	grantHost := fs.String("grant-host", "", "with --receipt: the DNS name of the API the sub-agent calls, the host of the receipts' grants (required)")
	var grantMethods, audience repeated
	fs.Var(&grantMethods, "grant-method", "with --receipt: an HTTP method the grants name (repeatable; default POST)")
	fs.Var(&audience, "audience", "with --receipt: an RP the receipts are for, their aud (repeatable; default none)")
	bomFile := fs.String("bom", "", "the signed agent BOM of this tag ('agent-tag bom'): its digest goes into agent_build.tools as the tool agent-tag:bom")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if *receiptRef != "" {
		if len(pos) > 1 || *issuer == "" || *controller == "" || *model == "" || *grantHost == "" || (*receiptsOut == "" && !*asJSON) {
			a.failf("name the receipt and the API: 'agent-tag export passport --receipt <receipt id> --issuer https://issuer.example --controller https://example.com --model vendor/model-id --grant-host api.anthropic.com --receipts-out receipts.txt'",
				"export passport --receipt needs --issuer, --controller, --model, --grant-host and --receipts-out (or --json)")
			return exitUsage
		}
	} else if len(pos) != 1 || *issuer == "" || *controller == "" || *model == "" {
		a.failf("name the tag and who vouches for it: 'agent-tag export passport <tag id> --issuer https://issuer.example --controller https://example.com --model vendor/model-id'",
			"export passport needs a tag and --issuer, --controller and --model")
		return exitUsage
	}
	life, err := parseTTL(*ttl)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	var cfg json.RawMessage
	if *config != "" {
		if cfg, err = os.ReadFile(*config); err != nil {
			a.errorf("--config: %v", err)
			return exitUsage
		}
	}
	toolList, err := parseTools(tools)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	h, _ := os.Hostname()
	var (
		t     *tag.Tag
		chain *tag.Chain
	)
	if *receiptRef != "" {
		v, err := a.loadVerifier(s, nil, nil)
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		refs, err := a.loadChainRefs(s, v, *receiptRef)
		if err == nil && len(refs.Receipts) == 0 {
			err = errors.New("--receipt names a tag; pass a receipt id, a chain file or a receipt token")
		}
		if err == nil {
			chain, err = v.verifyChain(refs, h, true, time.Now())
		}
		if err != nil {
			a.failf("check the chain with 'agent-tag verify --chain "+*receiptRef+"'; a passport is made only for a chain that is valid and not revoked here",
				"the delegation chain is not valid, so no passport is made for it: %v", err)
			return exitInvalid
		}
		t = chain.Root
		if len(pos) == 1 && pos[0] != t.ID {
			a.errorf("%s is not the tag at the root of the receipt chain, which is %s", pos[0], t.ID)
			return exitUsage
		}
	} else {
		var err error
		t, _, _, err = a.verifyRef(s, pos[0], nil, nil, h)
		if err != nil {
			a.failf("check the tag with 'agent-tag verify "+pos[0]+"'; a passport is made only for a tag that is valid and not revoked here",
				"the tag is not valid, so no passport is made for it: %v", err)
			return exitInvalid
		}
	}

	var bomDigest *passport.Digest
	if *bomFile != "" {
		if chain != nil {
			a.failf("drop one of the two; the BOM is the root agent's, the passport the sub-agent's", "--bom and --receipt cannot be combined")
			return exitUsage
		}
		v, err := a.loadVerifier(s, nil, nil)
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		d, err := bomDigestOf(*bomFile, t, v)
		if err != nil {
			a.failf("make it with 'agent-tag bom "+t.ID+" --model vendor/model-id'", "--bom: %v", err)
			return exitInvalid
		}
		bomDigest = &d
	}

	var facts *passport.Facts
	if *launch != "" {
		path := *logFile
		if path == "" {
			dir, derr := marker.Dir()
			if derr != nil {
				a.errorf("%v", derr)
				return exitInvalid
			}
			path = launchlog.Path(dir)
		}
		rec, err := findLaunch(path, *launch)
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		if rec.TagID != t.ID {
			a.errorf("launch %s ran tag %s, not %s", *launch, rec.TagID, t.ID)
			return exitInvalid
		}
		mode := rec.Launch
		if mode == "" {
			mode = launchlog.LaunchRun
		}
		facts = &passport.Facts{LaunchID: rec.LaunchID, Host: rec.Host, Launch: mode, ExeSHA256: rec.ExeSHA256, Link: rec.Link, LinkID: rec.LinkID}
	}

	var priv ed25519.PrivateKey
	ref := *keyRef
	if ref == "" {
		ref = t.KID
	}
	priv, perr := s.LoadPrivate(ref)
	if perr != nil && (*sign || *holder == "") {
		what := "name the holder (or pass --holder <key.pub>)"
		if *sign {
			what = "sign"
		}
		a.failf("run this on the machine that holds the owner key, or name it with --key <key id>", "the owner key is needed to %s: %v", what, perr)
		return exitInvalid
	}
	var holderKey ed25519.PublicKey
	if *holder != "" {
		data, err := os.ReadFile(*holder)
		if err != nil {
			a.errorf("--holder: %v", err)
			return exitUsage
		}
		if holderKey, err = tag.ParsePublicKey(string(data)); err != nil {
			a.errorf("--holder: %v", err)
			return exitUsage
		}
	} else {
		holderKey = priv.Public().(ed25519.PublicKey)
	}

	claims, err := passport.BuildClaims(t, passport.Options{
		Issuer: *issuer, Controller: *controller, Model: *model, Holder: holderKey,
		Config: cfg, Tools: toolList, BOM: bomDigest, TTL: life, Facts: facts, Chain: chain,
	})
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	var receiptTokens []string
	var receiptClaims []*passport.ReceiptClaims
	if chain != nil {
		if perr != nil {
			a.failf("run this on the machine that holds the owner key, or name it with --key <key id>", "the owner key is needed to sign the Delegation Receipts: %v", perr)
			return exitInvalid
		}
		receiptTokens, receiptClaims, err = passport.ExportReceipts(chain, priv, passport.ReceiptOptions{
			Issuer: *issuer, GrantHost: *grantHost, Methods: grantMethods, Audience: audience, Holder: holderKey,
		})
		if err != nil {
			a.errorf("%v", err)
			return exitUsage
		}
		if *receiptsOut != "" {
			if err := os.WriteFile(*receiptsOut, []byte(strings.Join(receiptTokens, "\n")+"\n"), 0o644); err != nil { //nolint:gosec // Delegation Receipts are signed statements, not secrets; the other accounts of the host read them
				a.errorf("%v", err)
				return exitInvalid
			}
		}
	}
	body, err := json.MarshalIndent(claims, "", "  ")
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	result, token := string(body), ""
	if *sign {
		if token, err = passport.Sign(priv, claims); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		result = token
	}
	if *asJSON {
		b, _ := json.MarshalIndent(struct {
			Passport      string                    `json:"passport,omitempty"`
			Claims        *passport.Claims          `json:"claims"`
			Receipts      []string                  `json:"receipts,omitempty"`
			ReceiptClaims []*passport.ReceiptClaims `json:"receipt_claims,omitempty"`
		}{token, claims, receiptTokens, receiptClaims}, "", "  ")
		result = string(b)
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(result+"\n"), 0o644); err != nil { //nolint:gosec // a passport is a signed statement, not a secret; the other accounts of the host read it
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	fmt.Fprintln(a.Stdout, result)
	if !*asJSON {
		a.passportSummary(claims, *sign)
		if chain != nil {
			a.errorf("note: %d Delegation Receipt(s) written to %s: signed by the owner key at every hop, the first issued by %s", len(receiptTokens), *receiptsOut, *issuer)
		}
	}
	return exitOK
}

// passportSummary tells on stderr what was made, so that stdout stays the
// claim set or the token alone.
func (a *App) passportSummary(c *passport.Claims, signed bool) {
	st := a.errStyle()
	kind := "unsigned claim set"
	if signed {
		kind = "signed passport"
	}
	fmt.Fprintf(a.Stderr, "%s for %s (expires %s)\n", st.green(kind), c.AgentTag.TagID, stampOf(c.Exp))
	fields := []field{{"issuer", c.Iss}, {"controller", c.AgentController}, {"holder", strings.TrimPrefix(c.Sub, passport.ThumbprintURI(""))}}
	for _, al := range c.AgentAliases {
		fields = append(fields, field{"alias", al})
	}
	if d := c.AgentBuild.BOMDigest(); d != nil {
		fields = append(fields, field{"agent BOM", digestText(*d) + " (agent_build tool " + passport.ToolBOM + ")"})
	}
	if c.AgentTag.LaunchID != "" {
		fields = append(fields, field{"launch", fmt.Sprintf("%s on %s (%s)", c.AgentTag.LaunchID, c.AgentTag.Host, c.AgentTag.Launch)})
	}
	if c.AgentTag.Receipt != "" {
		fields = append(fields, field{"sub-agent", fmt.Sprintf("%s, receipt %s (%s)", c.AgentTag.SubAgent, c.AgentTag.Receipt, plural(c.AgentTag.ChainDepth, "receipt"))})
	}
	if len(c.Status) > 0 {
		if ref, err := statuslist.ParseClaim(c.Status); err == nil {
			fields = append(fields, field{"status", fmt.Sprintf("entry %d of %s (revoking the tag revokes the passport)", ref.StatusList.Idx, ref.StatusList.URI)})
		}
	}
	writeFields(a.Stderr, st, "  ", fields)
	if !signed {
		a.errorf("note: not signed; add --sign to sign it with the owner key (the draft wants a JWT)")
	}
	if len(c.Status) == 0 {
		a.errorf("note: no status claim: the tag was issued without a status list entry (issue a new tag; without --no-status it gets one), so nothing says whether the passport is revoked")
	}
}

// parseTools reads --tool values: id, id=sha256:<hex> or id=<file>.
func parseTools(vals []string) ([]passport.Tool, error) {
	var out []passport.Tool
	for _, v := range vals {
		id, att, has := strings.Cut(v, "=")
		if id == "" {
			return nil, fmt.Errorf("--tool %q: no tool id", v)
		}
		t := passport.Tool{ID: id}
		if has {
			var d passport.Digest
			if h, ok := strings.CutPrefix(att, "sha256:"); ok {
				var err error
				if d, err = passport.DigestFromHex(h); err != nil {
					return nil, fmt.Errorf("--tool %s: %w", id, err)
				}
			} else {
				data, err := os.ReadFile(att)
				if err != nil {
					return nil, fmt.Errorf("--tool %s: %w", id, err)
				}
				d = passport.SHA256Digest(data)
			}
			t.Attestation = &d
		}
		out = append(out, t)
	}
	return out, nil
}

// findLaunch returns the start or attach record of a launch id in a launch
// log.
func findLaunch(path, launchID string) (*launchlog.Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("launch log: %w", err)
	}
	defer f.Close()
	var found *launchlog.Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var r launchlog.Record
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.LaunchID != launchID {
			continue
		}
		if r.Event == launchlog.Start || r.Event == launchlog.Attach {
			rec := r
			found = &rec
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if found == nil {
		return nil, fmt.Errorf("no launch %s in %s", launchID, path)
	}
	return found, nil
}

// exportResult is what export verify reports.
type exportResult struct {
	Valid  bool             `json:"valid"`
	Signed bool             `json:"signed"`
	Checks []passport.Check `json:"checks"`
	Claims *passport.Claims `json:"claims,omitempty"`
	Tag    *tagInfo         `json:"tag,omitempty"`
	Error  string           `json:"error,omitempty"`
}

func (a *App) exportVerify(args []string) int {
	fs, home := a.flags("export verify")
	var pub repeated
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable)")
	ctrl := fs.String("controller-doc", "", "the controller's /.well-known/agent-controller document, saved as a file, to check iss against")
	var statusFiles repeated
	fs.Var(&statusFiles, "status-list", "also read this status list file (RFC-to-be 10100), to check the passport's status claim offline (repeatable)")
	receiptsFile := fs.String("receipts", "", "the Delegation Receipts the passport is presented with (the file 'export passport --receipts-out' wrote, or a JSON array), checked by the rules of draft section 5.8")
	bomFile := fs.String("bom", "", "the signed agent BOM the passport's agent_build lists the digest of ('agent-tag bom'), to check the digest against")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.errorf("export verify needs one passport: a file, '-' for stdin, or the token itself")
		return exitUsage
	}
	data, err := readPassport(pos[0], a.Stdin)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	tok, err := passport.Parse(data)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	now := time.Now()
	res := exportResult{Signed: tok.Signed, Claims: &tok.Claims}
	res.Checks = tok.Checks(now)
	v, verr := a.loadVerifier(s, pub, statusFiles)

	// Signature: the passport's kid must name a key this machine trusts.
	switch {
	case !tok.Signed:
		res.Checks = append(res.Checks, passport.Check{Name: "signature", State: passport.Fail, Detail: "this is a claim set, not a signed passport"})
	case verr != nil:
		res.Checks = append(res.Checks, passport.Check{Name: "signature", State: passport.Fail, Detail: verr.Error()})
	default:
		key, trusted := v.trust.Lookup(tok.Kid)
		switch {
		case !trusted:
			res.Checks = append(res.Checks, passport.Check{Name: "signature", State: passport.Fail, Detail: "kid " + tok.Kid + " is not a trusted key (agent-tag trust <key file>, or agent-tag pull)"})
		case !tok.VerifySignature(key):
			res.Checks = append(res.Checks, passport.Check{Name: "signature", State: passport.Fail, Detail: "the signature does not verify with key " + tag.ShortKeyID(tok.Kid)})
		default:
			res.Checks = append(res.Checks, passport.Check{Name: "signature", State: passport.OK, Detail: "EdDSA, signed by trusted key " + tag.ShortKeyID(tok.Kid)})
		}
	}

	if *ctrl != "" {
		doc, err := os.ReadFile(*ctrl)
		if err != nil {
			res.Checks = append(res.Checks, passport.Check{Name: "controller", State: passport.Fail, Detail: err.Error()})
		} else {
			res.Checks = append(res.Checks, tok.CheckController(doc))
		}
	} else {
		res.Checks = append(res.Checks, passport.Check{Name: "controller", State: passport.Skip,
			Detail: "needs " + tok.Claims.AgentController + "/.well-known/agent-controller (save it and pass --controller-doc)"})
	}

	res.Checks = append(res.Checks, a.tagChecks(s, v, verr, tok, &res, now)...)
	if c, ok := bomCheck(tok, *bomFile, v, verr); ok {
		res.Checks = append(res.Checks, c)
	}
	res.Checks = append(res.Checks, a.receiptChecks(s, v, verr, tok, *receiptsFile, now)...)
	sort.SliceStable(res.Checks, func(i, j int) bool { return checkOrder[res.Checks[i].Name] < checkOrder[res.Checks[j].Name] })

	res.Checks = append(res.Checks, statusCheck(v, verr, tok, now))

	res.Valid = true
	for _, c := range res.Checks {
		if c.State == passport.Fail {
			res.Valid = false
		}
	}
	if *asJSON {
		a.printJSON(res)
	} else {
		a.printExportResult(&res)
	}
	if !res.Valid {
		return exitInvalid
	}
	return exitOK
}

// statusCheck is the draft's status step, run offline: the passport's status
// claim names an entry of the owner's Token Status List, and a list this
// machine holds (from a pulled registry, the store, or --status-list) says
// whether the entry is still valid. Without such a list the step is skipped,
// not passed.
func statusCheck(v *verifier, verr error, tok *passport.Token, now time.Time) passport.Check {
	c := passport.Check{Name: "status"}
	if len(tok.Claims.Status) == 0 {
		c.State, c.Detail = passport.Skip, "no status claim; the tag was issued without a status list entry, so nothing says whether the passport is revoked"
		return c
	}
	claim, err := statuslist.ParseClaim(tok.Claims.Status)
	if err != nil {
		c.State, c.Detail = passport.Fail, err.Error()
		return c
	}
	ref := *claim.StatusList
	if verr != nil {
		c.State, c.Detail = passport.Skip, "no status lists could be loaded: "+verr.Error()
		return c
	}
	kid := tok.Kid
	if key, ok := v.trust.Lookup(tok.Kid); ok {
		kid = tag.Fingerprint(key)
	}
	res, err := v.status.Lookup(kid, ref, now)
	switch {
	case err != nil:
		c.State, c.Detail = passport.Fail, err.Error()
	case !res.Found:
		c.State, c.Detail = passport.Skip, fmt.Sprintf("this machine holds no list %s of key %s (pull the owner's registry with 'agent-tag pull', or pass the list with --status-list <file>)", ref.URI, tag.ShortKeyID(kid))
	case res.Value != statuslist.Valid:
		c.State, c.Detail = passport.Fail, fmt.Sprintf("the status list says %s at entry %d (list seq %d, signed %s)", statuslist.Name(res.Value), ref.Idx, res.Token.Seq(), res.Token.SignedAt().Format(time.RFC3339))
	default:
		c.State, c.Detail = passport.OK, fmt.Sprintf("valid at entry %d of %s (list seq %d, signed %s)", ref.Idx, ref.URI, res.Token.Seq(), res.Token.SignedAt().Format(time.RFC3339))
		if v.policy != nil && v.policy.RequireRevocations != nil {
			if err := v.freshStatus(kid, ref, now, v.policy.RequireRevocations.MaxAge); err != nil {
				c.State, c.Detail = passport.Fail, err.Error()
			}
		}
	}
	return c
}

// checkOrder is the order checks are listed in: the passport's own, then
// what ties it to the outside.
var checkOrder = map[string]int{"header": 0, "signature": 1, "claims": 2, "lifetime": 3, "holder-key": 4,
	"issuer": 5, "build": 6, "bom": 6, "controller": 7, "tag": 8, "config": 9, "delegation": 10, "status": 11}

func readPassport(ref string, stdin io.Reader) (string, error) {
	if ref == "-" {
		data, err := io.ReadAll(stdin)
		return string(data), err
	}
	data, err := os.ReadFile(ref)
	if err == nil {
		return string(data), nil
	}
	// Not a file: the token or the claim set itself.
	if strings.HasPrefix(ref, "{") || strings.Count(ref, ".") == 2 && !strings.ContainsAny(ref, "/\\ ") {
		return ref, nil
	}
	return "", fmt.Errorf("cannot read passport %q: %w", ref, err)
}

// tagChecks joins the passport to the tag its aliases name: the tag must
// verify on this machine, the passport must be signed by the tag's key, and
// its configuration digest and lifetime must agree with the tag.
func (a *App) tagChecks(s *store.Store, v *verifier, verr error, tok *passport.Token, res *exportResult, now time.Time) []passport.Check {
	id := tok.Claims.AliasTagID()
	if id == "" {
		return []passport.Check{{Name: "tag", State: passport.Skip, Detail: "no agent-tag: alias, so the passport is not tied to a tag"}}
	}
	fail := func(format string, args ...any) []passport.Check {
		return []passport.Check{{Name: "tag", State: passport.Fail, Detail: fmt.Sprintf(format, args...)}}
	}
	if verr != nil {
		return fail("%v", verr)
	}
	token, _, err := v.resolve(s, id, nil)
	if err != nil {
		return fail("%s: %v", id, err)
	}
	h, _ := os.Hostname()
	t, err := v.verify(token, h, now)
	if err != nil {
		return fail("%s is not valid on this machine: %v", id, err)
	}
	res.Tag = infoOf(t)
	var out []passport.Check
	ok := func(f string, args ...any) {
		out = append(out, passport.Check{Name: "tag", State: passport.OK, Detail: fmt.Sprintf(f, args...)})
	}
	bad := func(f string, args ...any) {
		out = append(out, passport.Check{Name: "tag", State: passport.Fail, Detail: fmt.Sprintf(f, args...)})
	}
	ok("%s is valid and not revoked (owner %q, agent %s)", t.ID, t.Owner, t.Agent)
	if tok.Signed && tag.ShortKeyID(tok.Kid) != tag.ShortKeyID(t.KID) {
		bad("the passport is signed by key %s, the tag by key %s", tag.ShortKeyID(tok.Kid), tag.ShortKeyID(t.KID))
	}
	if tok.Claims.Exp > t.ExpiresAt {
		bad("the passport outlives the tag (%s after %s)", stampOf(tok.Claims.Exp), stampOf(t.ExpiresAt))
	}
	want, err := passport.ConfigDigest(t)
	switch {
	case tok.Claims.AliasReceiptID() != "":
		// A sub-agent's configuration is the chain's: receiptChecks compares it.
	case err != nil:
		bad("%v", err)
	case want == tok.Claims.AgentBuild.Config:
		out = append(out, passport.Check{Name: "config", State: passport.OK, Detail: "the digest is that of the tag's own policy"})
	default:
		out = append(out, passport.Check{Name: "config", State: passport.Skip,
			Detail: "the digest is not the tag's policy digest, so it covers a configuration of the agent framework's own; agent-tag cannot check it"})
	}
	for _, l := range identity.FromLinks(t.Links) {
		if !l.Valid {
			continue
		}
		alias := l.Value
		if l.Name == identity.LinkEntraAgent {
			alias = passport.AliasEntraPrefix + strings.ToLower(l.Value)
		}
		if l.Name != identity.LinkSPIFFE && l.Name != identity.LinkEntraAgent {
			continue
		}
		found := false
		for _, al := range tok.Claims.AgentAliases {
			if al == alias {
				found = true
			}
		}
		if !found {
			bad("the tag links %s %s, which the passport does not list as an alias", l.Label, l.Value)
		}
	}
	return out
}

func (a *App) printExportResult(res *exportResult) {
	st := a.outStyle()
	c := res.Claims
	state := st.green("valid")
	switch {
	case !res.Valid && !res.Signed:
		state = st.red("not valid") + ": unsigned claim set"
	case !res.Valid:
		state = st.red("not valid")
	}
	fmt.Fprintf(a.Stdout, "passport %s (checked offline)\n", state)
	var fields []field
	if c.AgentTag != nil {
		fields = append(fields, field{"agent", c.AgentTag.Agent + ", owner " + c.AgentTag.Owner})
	}
	fields = append(fields, field{"issuer", c.Iss}, field{"controller", c.AgentController}, field{"model", c.AgentBuild.Model},
		field{"holder", strings.TrimPrefix(c.Sub, passport.ThumbprintURI(""))})
	for _, al := range c.AgentAliases {
		fields = append(fields, field{"alias", al})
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

// receiptChecks joins a passport of a sub-agent to its delegation chain: the
// native chain it names (an alias) must verify on this machine and agree with
// the passport, and the Delegation Receipts it is presented with, when given,
// must satisfy the draft's chain rules and be the exported form of that chain.
func (a *App) receiptChecks(s *store.Store, v *verifier, verr error, tok *passport.Token, receiptsFile string, now time.Time) []passport.Check {
	id := tok.Claims.AliasReceiptID()
	var out []passport.Check
	add := func(state, format string, args ...any) {
		out = append(out, passport.Check{Name: "delegation", State: state, Detail: fmt.Sprintf(format, args...)})
	}
	if id == "" && receiptsFile == "" {
		return nil
	}
	if receiptsFile != "" && id == "" {
		add(passport.Fail, "receipts were given, but the passport names no receipt (no %s alias): it is not the passport of a sub-agent", passport.AliasReceiptPrefix)
	}
	var chain *tag.Chain
	if id != "" {
		switch {
		case verr != nil:
			add(passport.Fail, "%v", verr)
		default:
			h, _ := os.Hostname()
			refs, err := a.loadChainRefs(s, v, id)
			if err == nil {
				chain, err = v.verifyChain(refs, h, true, now)
			}
			if err != nil {
				add(passport.Fail, "the delegation chain of receipt %s does not verify on this machine: %v", id, err)
				chain = nil
				break
			}
			add(passport.OK, "the chain of %s under tag %s verifies: every receipt narrows its parent, ends no later, keeps owner %q and is not revoked", plural(chain.Depth(), "receipt"), chain.Root.ID, chain.Root.Owner)
			ext := tok.Claims.AgentTag
			switch {
			case ext == nil || ext.Chain != chain.Hash():
				add(passport.Fail, "the passport's chain hash does not match the chain (%s)", chain.Hash())
			case tok.Claims.AliasTagID() != chain.Root.ID:
				add(passport.Fail, "the passport names tag %s, the chain is under %s", tok.Claims.AliasTagID(), chain.Root.ID)
			case tok.Claims.Exp > chain.Expires().Unix():
				add(passport.Fail, "the passport outlives the chain (%s after %s)", stampOf(tok.Claims.Exp), stampOf(chain.Expires().Unix()))
			}
			if want, err := passport.ChainConfigDigest(chain); err == nil {
				if want == tok.Claims.AgentBuild.Config {
					out = append(out, passport.Check{Name: "config", State: passport.OK, Detail: "the digest is that of the chain's own policy (the sub-agent's narrowed purposes, routes and hosts)"})
				} else {
					out = append(out, passport.Check{Name: "config", State: passport.Skip, Detail: "the digest is not the chain's policy digest, so it covers a configuration of the agent framework's own; agent-tag cannot check it"})
				}
			}
		}
	}
	if receiptsFile == "" {
		add(passport.Skip, "the Delegation Receipts are not given (pass the file 'export passport --receipts-out' wrote with --receipts), so the draft's chain rules were not run on them")
		return out
	}
	data, err := os.ReadFile(receiptsFile)
	if err != nil {
		add(passport.Fail, "%v", err)
		return out
	}
	toks, err := passport.ParseReceiptTokens(string(data))
	if err != nil {
		add(passport.Fail, "%v", err)
		return out
	}
	if verr != nil {
		add(passport.Fail, "%v", verr)
		return out
	}
	build, _ := tok.Claims.AgentBuild.Digest()
	ctx := passport.ChainContext{
		Now: now, HolderJKT: passport.JWKThumbprint(tok.Claims.Cnf.JWK), BuildDigest: &build,
		Key: func(kid string) (ed25519.PublicKey, bool) { return v.trust.Lookup(kid) },
		Status: func(kid string, ref statuslist.Ref, at time.Time) (uint8, bool, error) {
			res, err := v.status.Lookup(kid, ref, at)
			if err != nil {
				return 0, false, err
			}
			return res.Value, res.Found, nil
		},
	}
	checks := passport.CheckReceiptChain(toks, ctx)
	out = append(out, checks...)
	failed := false
	for _, c := range checks {
		failed = failed || c.State == passport.Fail
	}
	// The exported receipts must be this chain: the same ids, in the same order.
	if chain != nil && !failed {
		same := len(toks) == chain.Depth()
		for i := 0; same && i < len(toks); i++ {
			ext := toks[i].Claims.AgentTag
			same = ext != nil && ext.ReceiptID == chain.Receipts[i].ID && ext.Chain == tag.ChainHash(chain.Receipts[i].Token)
		}
		if same {
			add(passport.OK, "the receipts are the exported form of the chain %s", chain.Hash())
		} else {
			add(passport.Fail, "the receipts are not the exported form of the chain the passport names (%s)", chain.Hash())
		}
	}
	return out
}

// bomDigestOf reads a signed agent BOM and returns the digest of the BOM in it. The BOM must be the
// one of this tag, signed by the tag's own key, which this machine trusts: a passport that lists
// the digest of a BOM nobody can check would only look as if it covered the agent's parts.
func bomDigestOf(file string, t *tag.Tag, v *verifier) (passport.Digest, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return passport.Digest{}, err
	}
	st, err := openBOM(data, trustKeys(v.trust), t.ID, tag.ShortKeyID(t.KID))
	if err != nil {
		return passport.Digest{}, fmt.Errorf("%s: %w", file, err)
	}
	return bom.Digest(st.Predicate)
}

// openBOM parses a signed BOM and checks that it is the BOM of the tag and that a trusted key
// signed it: the key named by signer (a short key id) or, when signer is empty, any trusted key.
func openBOM(data []byte, trusted []ed25519.PublicKey, tagID, signer string) (*bom.Statement, error) {
	env, err := bom.ParseEnvelope(data)
	if err != nil {
		return nil, err
	}
	if env.PayloadType != bom.PayloadType {
		return nil, fmt.Errorf("the payload type is %q, not %s", env.PayloadType, bom.PayloadType)
	}
	body, err := env.Body()
	if err != nil {
		return nil, err
	}
	signed := false
	var last error
	for _, r := range env.Verify(trusted) {
		switch {
		case r.Err != nil:
			last = r.Err
		case signer == "" || tag.KeyID(r.Key) == signer:
			signed = true
		}
	}
	if !signed {
		if last == nil {
			last = fmt.Errorf("no signature of key %s", signer)
		}
		return nil, fmt.Errorf("not signed by a trusted key: %w", last)
	}
	st, err := bom.ParseStatement(body)
	if err != nil {
		return nil, err
	}
	doc, err := st.Document()
	if err != nil {
		return nil, err
	}
	if id := doc.Harness().Property(bom.PropTagID); id != tagID {
		return nil, fmt.Errorf("the BOM is for tag %s, not %s", id, tagID)
	}
	return st, nil
}

// bomCheck is the passport check of the agent BOM digest: with a BOM file the digest must be that
// of the BOM, signed by a key this machine trusts and made for the passport's tag; without one it
// says that the digest was not checked. It reports nothing for a passport that lists no BOM and
// was given none.
func bomCheck(tok *passport.Token, file string, v *verifier, verr error) (passport.Check, bool) {
	c := passport.Check{Name: "bom", State: passport.Fail}
	listed := tok.Claims.AgentBuild.BOMDigest()
	switch {
	case listed == nil && file == "":
		return c, false
	case listed == nil:
		c.Detail = "--bom was given, but the passport's agent_build lists no " + passport.ToolBOM + " digest"
		return c, true
	case file == "":
		c.State, c.Detail = passport.Skip, fmt.Sprintf("agent_build lists the agent BOM digest %s; pass --bom <file> to check it against the BOM", digestText(*listed))
		return c, true
	case verr != nil:
		c.Detail = verr.Error()
		return c, true
	}
	id := tok.Claims.AliasTagID()
	data, err := os.ReadFile(file)
	if err == nil && id == "" {
		err = errors.New("the passport names no tag, so the BOM cannot be tied to it")
	}
	var st *bom.Statement
	if err == nil {
		st, err = openBOM(data, trustKeys(v.trust), id, "")
	}
	if err != nil {
		c.Detail = err.Error()
		return c, true
	}
	got, err := bom.Digest(st.Predicate)
	switch {
	case err != nil:
		c.Detail = err.Error()
	case got != *listed:
		c.Detail = fmt.Sprintf("the digest of the BOM is %s, the passport lists %s", digestText(got), digestText(*listed))
	default:
		c.State, c.Detail = passport.OK, "the passport lists the digest of this BOM, signed by a trusted key: "+digestText(got)
	}
	return c, true
}
