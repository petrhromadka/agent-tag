package cli

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/identity"
	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/ssf"
	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

func (a *App) keygen(args []string) int {
	fs, home := a.flags("keygen")
	approver := fs.Bool("approver", false, "create an approver key pair instead: the key of a person who approves tool calls and gateway routes ('agent-tag approve'); it cannot sign tags")
	ssfRSA := fs.Bool("ssf-rsa", false, "create an RSA key (RS256) instead, to sign Shared Signals events with: the CAEP Interoperability Profile requires RS256 of a transmitter (docs/shared-signals.md); it cannot sign tags")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("keygen takes no arguments")
		return exitUsage
	}
	if *approver && *ssfRSA {
		a.errorf("--approver and --ssf-rsa exclude each other")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	if *ssfRSA {
		return a.ssfKeygen(s, *asJSON)
	}
	pub, priv, err := tag.GenerateKey()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if *approver {
		return a.keygenApprover(s, pub, priv, *asJSON)
	}
	kid, err := s.SaveKeyPair(pub, priv)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	priv0, pub0 := filepath.Join(s.Root, "keys", kid+".key"), filepath.Join(s.Root, "keys", kid+".pub")
	if *asJSON {
		return a.printJSON(struct {
			KeyID       string `json:"key_id"`
			Fingerprint string `json:"fingerprint"`
			PrivateKey  string `json:"private_key"`
			PublicKey   string `json:"public_key"`
		}{kid, tag.Fingerprint(pub), priv0, pub0})
	}
	st := a.outStyle()
	fmt.Fprintf(a.Stdout, "%s owner key %s\n\n", st.green("created"), st.bold(kid))
	writeFields(a.Stdout, st, "  ", []field{
		{"key id", kid},
		{"fingerprint", tag.Fingerprint(pub)},
		{"private key", priv0 + st.dim("  (keep it secret)")},
		{"public key", pub0},
	})
	fmt.Fprintf(a.Stdout, "\nShare the public key so others can verify your tags ('agent-tag trust <file>'),\n")
	fmt.Fprintf(a.Stdout, "and put the key id in your EDR allow-list. Next: agent-tag issue --owner <you> --agent <name>\n")
	return exitOK
}

// keygenApprover saves and reports a new approver key pair.
func (a *App) keygenApprover(s *store.Store, pub ed25519.PublicKey, priv ed25519.PrivateKey, asJSON bool) int {
	kid, err := s.SaveApproverKeyPair(pub, priv)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	priv0, pub0 := filepath.Join(s.Root, "approver-keys", kid+".key"), filepath.Join(s.Root, "approver-keys", kid+".pub")
	if asJSON {
		return a.printJSON(struct {
			Kind        string `json:"kind"`
			KeyID       string `json:"key_id"`
			Fingerprint string `json:"fingerprint"`
			PrivateKey  string `json:"private_key"`
			PublicKey   string `json:"public_key"`
		}{"approver", kid, tag.Fingerprint(pub), priv0, pub0})
	}
	st := a.outStyle()
	fmt.Fprintf(a.Stdout, "%s approver key %s\n\n", st.green("created"), st.bold(kid))
	writeFields(a.Stdout, st, "  ", []field{
		{"key id", kid},
		{"fingerprint", tag.Fingerprint(pub)},
		{"private key", priv0 + st.dim("  (keep it secret)")},
		{"public key", pub0},
	})
	fmt.Fprintf(a.Stdout, "\nThis machine trusts the key as an approver now. Machines that should accept its approvals run\n")
	fmt.Fprintf(a.Stdout, "'agent-tag trust --approver <file>' with the public key, or follow a trust bundle that lists it.\n")
	fmt.Fprintf(a.Stdout, "An agent that runs as this account can read the private key: keep it where the agent cannot (docs/approvals.md).\n")
	return exitOK
}

func (a *App) issue(args []string) int {
	fs, home := a.flags("issue")
	owner := fs.String("owner", "", "who owns the agent: a person, team or organisation (required)")
	agent := fs.String("agent", "", "agent name, e.g. release-bot (required)")
	kind := fs.String("kind", "", "agent kind, e.g. claude-code, codex, custom")
	purpose := fs.String("purpose", "", "what the agent is for")
	ttl := fs.String("ttl", "90d", "validity, e.g. 90d, 24h")
	keyRef := fs.String("key", "", "owner key id, fingerprint or key file (default: the only key in the store)")
	out := fs.String("out", "", "also write the tag to this file")
	asJSON := a.jsonFlag(fs)
	var hosts, launch, modes repeated
	var users, exes, exeFiles, signers, links, identities, repos, requesters multi
	fs.Var(&hosts, "host", "allow only this host name (repeatable, \"*.example.com\" allowed)")
	fs.Var(&users, "user", "allow only this account: uid:<n>, sid:<S-1-...>, user:<name> or upn:<name@domain> (repeatable)")
	thisUser := fs.Bool("this-user", false, "allow only the account running this command (its uid, or its SID on Windows)")
	fs.Var(&exes, "exe", "allow only this executable: sha256:<hex>, signer:<publisher> or team:<Apple team id> (repeatable)")
	fs.Var(&exeFiles, "exe-file", "allow only this executable or script file, by its SHA-256 (repeatable)")
	fs.Var(&signers, "signer", "allow only executables with a valid code signature of this publisher, same as --exe signer:<publisher> (repeatable)")
	fs.Var(&launch, "launch", "allow only these launch modes: run (agent-tag run), wrap, gateway, attach or attach:<kind> (repeatable)")
	fs.Var(&modes, "mode", "allow the agent to run in this permission mode and the ones below it: interactive (default), auto-approve or bypass (repeatable). 'run' refuses a command line that asks for a looser mode ('agent-tag catalog show <kind>' lists the flags)")
	listenClaim := fs.String("listen", "", "for a local model runner or a daemon, how it may listen: loopback (only on loopback addresses) or any. 'scan' and 'watch' check the listening sockets against it (docs/runners.md)")
	configClaim := fs.String("config", "", "approved: 'run', 'wrap' and 'attach' refuse to start or tag the agent while its configuration (hooks, MCP servers, skills, rules files) has artifacts on no trusted allow-list, whatever --config-gate says (see docs/inventory.md)")
	fs.Var(&links, "link", "record an id of this agent in another system as name=value, e.g. oidc_sub=<id> (repeatable)")
	fs.Var(&identities, "cloud-identity", "name a cloud agent this tag vouches for, which runs on no endpoint: github-app:<slug>, github-bot:<login>[bot] or github-actor-agent:<name> (repeatable; 'agent-tag reconcile --input github-audit:<file>' and 'git:<repo>' judge it, docs/cloud-agents.md)")
	fs.Var(&repos, "repo", "with --cloud-identity: the repositories the cloud agent may work in, owner/name or owner/* (repeatable)")
	fs.Var(&requesters, "requester", "with --cloud-identity: the people who may ask the cloud agent to act, github-user:<login> (repeatable)")
	scopeFile := fs.String("scope", "", "sign what the agent may do: a JSON file of allow and deny lists over tools, classes, commands, paths, mcp_servers, mcp_tools, hosts and args, or - for stdin ('agent-tag hook' enforces it, docs/approvals.md)")
	statusURI := fs.String("status-uri", "", "the URI of the key's status list (RFC-to-be 10100) the tag points at, for a list you publish at a URL; chosen once per key, default urn:agent-tag:status-list:<key id>")
	noStatus := fs.Bool("no-status", false, "leave out the status claim: the tag can then only be revoked through the revocation list")
	spiffeID := fs.String("spiffe-id", "", "link the agent's SPIFFE ID, spiffe://<trust domain>/<path> (same as --link spiffe_id=...)")
	entraID := fs.String("entra-agent-id", "", "link the agent's Microsoft Entra Agent ID, the object id of its agent identity (same as --link entra_agent_id=...)")
	identityBinding := fs.String("identity", "", "the identity binding: 'required' makes 'run' and 'attach' refuse to start the agent unless they verified an identity token (--identity-token) that matches the tag's SPIFFE ID or Entra agent id link; needs one of those links")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || *owner == "" || *agent == "" {
		a.errorf("issue needs --owner and --agent")
		return exitUsage
	}
	d, err := parseTTL(*ttl)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	if *thisUser {
		users = append(users, binding.CurrentUserEntry(proc.CurrentUser()))
	}
	for _, s := range signers {
		exes = append(exes, "signer:"+s)
	}
	for _, f := range exeFiles {
		h, err := proc.FileSHA256(f)
		if err != nil {
			a.errorf("--exe-file: %v", err)
			return exitUsage
		}
		exes = append(exes, "sha256:"+h)
	}
	if *spiffeID != "" {
		links = append(links, identity.LinkSPIFFE+"="+*spiffeID)
	}
	if *entraID != "" {
		links = append(links, identity.LinkEntraAgent+"="+*entraID)
	}
	linkMap, err := parseLinks(links)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	if err := (&tag.Payload{Identities: identities, Requesters: requesters}).CheckIssuable(); err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	toolScope, err := a.readToolScope(*scopeFile)
	if err != nil {
		a.errorf("--scope: %v", err)
		return exitUsage
	}
	for _, l := range identity.FromLinks(linkMap) {
		if !l.Valid {
			fix := "write a workload id such as spiffe://example.org/agent/release-bot (lowercase trust domain, a path, no port)"
			if l.Kind == identity.KindEntra {
				fix = "pass the object id of the Entra agent identity, a GUID such as 6f1c0a52-3d0b-4c7e-9a1e-2b8f4d5c7e10 (Entra admin center or Microsoft Graph)"
			}
			a.failf(fix, "the link %s is not valid: %s", l.Name, l.Problem)
			return exitUsage
		}
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	priv, err := s.LoadPrivate(*keyRef)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	kid := tag.Fingerprint(priv.Public().(ed25519.PublicKey))
	id, err := tag.NewID(kid)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	now := time.Now()
	if *noStatus && *statusURI != "" {
		a.errorf("--status-uri and --no-status cannot be combined")
		return exitUsage
	}
	var status *statuslist.Claim
	var slot store.StatusSlot
	if !*noStatus {
		if slot, err = s.ReserveStatus(priv, *statusURI, now); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		status = statuslist.NewClaim(slot.URI, slot.Idx)
	}
	release := func() {
		if status != nil {
			s.ReleaseStatus(kid, slot)
		}
	}
	token, err := tag.Sign(priv, tag.Payload{
		V: tag.Version, ID: id, KID: kid, Owner: *owner, Agent: *agent, Kind: *kind,
		Purpose: *purpose, IssuedAt: now.Unix(), ExpiresAt: now.Add(d).Unix(), Hosts: hosts,
		Users: users, Exe: exes, Launch: launch, Modes: modes, Listen: *listenClaim, Config: *configClaim, Identity: *identityBinding,
		Identities: identities, Repos: repos, Requesters: requesters, Links: linkMap, ToolScope: toolScope, Status: status,
	})
	if err != nil {
		release()
		if msg := err.Error(); errors.Is(err, tag.ErrMalformed) && (strings.Contains(msg, "identities") || strings.Contains(msg, "repos") || strings.Contains(msg, "requesters")) {
			a.failf("--cloud-identity takes github-app:<slug>, github-bot:<login>[bot], github-actor-agent:<name> or git-email:<address>, --repo owner/name or owner/*, --requester github-user:<login>, and a wildcard only as the name of a repo (docs/cloud-agents.md)", "%v", err)
		} else {
			a.errorf("%v", err)
		}
		return exitUsage
	}
	t, err := tag.Parse(token)
	if err != nil {
		release()
		a.errorf("%v", err)
		return exitInvalid
	}
	if err := s.SaveTag(t); err != nil {
		release()
		a.errorf("%v", err)
		return exitInvalid
	}
	if status != nil {
		if err := s.BindStatus(kid, slot, t.ID); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(token+"\n"), 0o600); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	if *asJSON {
		return a.printJSON(struct {
			Token string   `json:"token"`
			Tag   *tagInfo `json:"tag"`
		}{token, infoOf(t)})
	}
	st := a.errStyle()
	fmt.Fprintf(a.Stderr, "%s %s (expires %s)\n", st.green("issued"), st.bold(t.ID), t.Expires().Format(time.RFC3339))
	fmt.Fprintln(a.Stdout, token)
	return exitOK
}

// parseLinks turns name=value flags into the links member.
func parseLinks(links []string) (map[string]string, error) {
	if len(links) == 0 {
		return nil, nil
	}
	m := map[string]string{}
	for _, l := range links {
		k, v, ok := strings.Cut(l, "=")
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("--link %q: want name=value", l)
		}
		if _, dup := m[k]; dup {
			return nil, fmt.Errorf("--link %s given twice", k)
		}
		m[k] = v
	}
	return m, nil
}

type verifyResult struct {
	Valid    bool     `json:"valid"`
	Error    string   `json:"error,omitempty"`
	Fix      string   `json:"fix,omitempty"`
	Tag      *tagInfo `json:"tag,omitempty"`
	Exe      *exeInfo `json:"exe,omitempty"`
	Registry string   `json:"registry,omitempty"`
	Policy   string   `json:"policy,omitempty"`
	// StatusList says what the status list of the tag, if it has a status
	// claim, answered.
	StatusList string `json:"status_list,omitempty"`
	// Link is what checking --identity-token against the tag's links found.
	Link    *linkInfo `json:"identity_token,omitempty"`
	Checked string    `json:"checked_at"`
}

type tagInfo struct {
	V       int      `json:"v"`
	ID      string   `json:"id"`
	KID     string   `json:"kid"`
	Owner   string   `json:"owner"`
	Agent   string   `json:"agent"`
	Kind    string   `json:"kind,omitempty"`
	Purpose string   `json:"purpose,omitempty"`
	Issued  string   `json:"issued"`
	Expires string   `json:"expires"`
	Hosts   []string `json:"hosts,omitempty"`
	Users   []string `json:"users,omitempty"`
	Exe     []string `json:"exe,omitempty"`
	Launch  []string `json:"launch,omitempty"`
	Modes   []string `json:"modes,omitempty"`
	Listen  string   `json:"listen,omitempty"`
	Config  string   `json:"config,omitempty"`
	// Identities, Repos and Requesters are the cloud claims: the GitHub
	// identities the tag vouches for, where they may work and who may ask them.
	Identities []string `json:"identities,omitempty"`
	Repos      []string `json:"repos,omitempty"`
	Requesters []string `json:"requesters,omitempty"`
	// IdentityBinding is "required" for a tag with the identity binding: the
	// launcher refuses to start the agent without a verified identity token.
	IdentityBinding string            `json:"identity_binding,omitempty"`
	Links           map[string]string `json:"links,omitempty"`
	// Scope is the tool scope the owner signed: what the agent may do.
	Scope *tag.ToolScope `json:"scope,omitempty"`
	// Status is where the tag's status list entry is: the owner's list and
	// the tag's index in it (RFC-to-be 10100).
	Status *statuslist.Ref `json:"status,omitempty"`
	// Identity lists the links that name the agent in SPIFFE or Microsoft
	// Entra, checked for their shape only: the tag's owner signed them, and
	// nobody asked SPIRE or Entra.
	Identity []identity.Link `json:"identity,omitempty"`
}

// exeInfo is what verify --exe found out about an executable.
type exeInfo struct {
	Path         string `json:"path"`
	SHA256       string `json:"sha256"`
	Signed       bool   `json:"signed"`
	ValidSig     bool   `json:"valid_signature"`
	Signer       string `json:"signer,omitempty"`
	TeamID       string `json:"team_id,omitempty"`
	ScriptPath   string `json:"script_path,omitempty"`
	ScriptSHA256 string `json:"script_sha256,omitempty"`
}

// infoOf describes a tag. Its identity links are claimed: nothing has checked
// them yet (setLinkStates records what a token said).
func infoOf(t *tag.Tag) *tagInfo {
	ti := &tagInfo{
		V: t.V, ID: t.ID, KID: t.KID, Owner: t.Owner, Agent: t.Agent, Kind: t.Kind, Purpose: t.Purpose,
		Issued: t.Issued().Format(time.RFC3339), Expires: t.Expires().Format(time.RFC3339), Hosts: t.Hosts,
		Users: t.Users, Exe: t.Exe, Launch: t.Launch, Modes: t.Modes, Listen: t.Listen, Config: t.Config, IdentityBinding: t.Identity, Links: t.Links, Scope: nonEmptyScope(t.ToolScope), Status: t.StatusRef(), Identity: identity.FromLinks(t.Links),
		Identities: t.Identities, Repos: t.Repos, Requesters: t.Requesters,
	}
	ti.setLinkStates(nil)
	return ti
}

func (a *App) verify(args []string) int {
	fs, home := a.flags("verify")
	var pub, revs repeated
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable; not allowed under a machine policy)")
	fs.Var(&revs, "revocations", "also read this revocation list file (repeatable)")
	host := fs.String("host", "", "check the tag's host restriction against this host name (default: this machine)")
	exe := fs.String("exe", "", "also check the tag's executable bindings against this program (a path or a command name)")
	chain := fs.Bool("chain", false, "check a delegation chain: the tag and every receipt under it, for a receipt id, its token or a chain file (a receipt implies it)")
	idf := addIdentityFlags(fs)
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.failf("pass a tag id from 'agent-tag list --tags', a tag file, '-' to read stdin, or the token", "verify needs one tag: an id, a file, '-' for stdin, or the token itself")
		return exitUsage
	}
	if err := idf.check(); err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	h := *host
	if h == "" {
		h, _ = os.Hostname()
	}
	if *chain || isReceiptRef(pos[0]) {
		if *exe != "" {
			a.errorf("--exe checks a tag's executable bindings; run 'agent-tag verify --exe <program> <tag id>' on the tag at the root of the chain")
			return exitUsage
		}
		return a.verifyChainCmd(s, pos[0], pub, revs, h, false, *asJSON)
	}
	now := time.Now()
	res := verifyResult{Checked: now.UTC().Format(time.RFC3339)}
	t, v, from, err := a.verifyRef(s, pos[0], pub, revs, h)
	res.Registry = from
	if v != nil {
		res.Policy = v.policyNote(t)
		if t != nil {
			res.StatusList = v.statusNote(t, now)
		}
		if t != nil {
			if note := v.registryNote(t, now); note != "" {
				a.errorf("note: %s", note)
			}
		}
	}
	if err == nil && *exe != "" {
		var x *binding.Exe
		if x, err = inspectCommand(*exe, true); err == nil {
			res.Exe = exeInfoOf(x)
			err = binding.Check(t, binding.Facts{Exe: x})
		}
	}
	res.Valid = err == nil
	var link *linkOutcome
	if t != nil {
		res.Tag = infoOf(t)
		if err == nil {
			if link = idf.run(t, now); link != nil {
				res.Link = linkInfoOf(link)
				res.Tag.setLinkStates(link.states())
			}
		}
	}
	if err != nil {
		res.Error, res.Fix = err.Error(), a.fixFor(err.Error())
	}
	if *asJSON {
		a.printJSON(res)
	} else if err != nil {
		a.report("invalid: "+err.Error(), res.Fix)
	} else {
		var extra []field
		if res.Exe != nil {
			extra = append(extra, field{"checked", res.Exe.Path + " is allowed"})
		}
		if res.Registry != "" {
			extra = append(extra, field{"from", "registry " + res.Registry})
		}
		if res.Policy != "" {
			extra = append(extra, field{"trust", res.Policy})
		}
		if res.StatusList != "" {
			extra = append(extra, field{"status", res.StatusList})
		}
		if link != nil {
			extra = append(extra, field{"identity token", link.note()})
		}
		a.printTagLinks("valid", t, extra, link.states())
	}
	if err != nil {
		return exitInvalid
	}
	return exitOK
}

// inspectCommand resolves a program the way run does and gathers its facts.
func inspectCommand(name string, withSignature bool) (*binding.Exe, error) {
	bin, err := exec.LookPath(name)
	if err != nil {
		return nil, err
	}
	if abs, err := filepath.Abs(bin); err == nil {
		bin = abs
	}
	return binding.InspectExe(bin, withSignature)
}

func exeInfoOf(x *binding.Exe) *exeInfo {
	return &exeInfo{
		Path: x.Path, SHA256: x.SHA256, Signed: x.SignErr == nil && x.Sign.Signed, ValidSig: x.SignErr == nil && x.Sign.Valid,
		Signer: x.Sign.Signer, TeamID: x.Sign.TeamID, ScriptPath: x.ScriptPath, ScriptSHA256: x.ScriptSHA256,
	}
}

// verifyRef resolves ref and runs the full verification. The returned tag is
// non-nil whenever it could be parsed, even when verification failed; the
// verifier is non-nil whenever trust could be loaded. from names the pulled
// registry the tag came from, if it did.
func (a *App) verifyRef(s *store.Store, ref string, pub, revs []string, host string) (t *tag.Tag, v *verifier, from string, err error) {
	v, err = a.loadVerifier(s, pub, revs)
	if err != nil {
		if token, rerr := s.Resolve(ref, a.Stdin); rerr == nil {
			t, _ = tag.Parse(token)
		}
		return t, nil, "", err
	}
	token, from, err := v.resolve(s, ref, a.Stdin)
	if err != nil {
		return nil, v, "", err
	}
	t, err = v.verify(token, host, time.Now())
	return t, v, from, err
}

// printTagLinks prints a verified tag: its state, then the facts of the tag as
// an aligned block, then extra lines about how it was checked. states holds
// the state of each identity link (see linkOutcome.states): a link is claimed
// unless a token said otherwise.
func (a *App) printTagLinks(state string, t *tag.Tag, extra []field, states map[string]string) {
	st := a.outStyle()
	fmt.Fprintln(a.Stdout, st.bold(st.state(state)))
	agent := t.Agent
	if t.Kind != "" {
		agent += " (" + t.Kind + ")"
	}
	fields := []field{{"id", t.ID}, {"owner", t.Owner}, {"agent", agent}}
	if t.Purpose != "" {
		fields = append(fields, field{"purpose", t.Purpose})
	}
	fields = append(fields, field{"issued", t.Issued().Format(time.RFC3339)}, field{"expires", t.Expires().Format(time.RFC3339)})
	lists := []struct {
		name    string
		entries []string
	}{{"hosts", t.Hosts}, {"users", t.Users}, {"exe", t.Exe}, {"launch", t.Launch}, {"modes", t.Modes},
		{"cloud identities", t.Identities}, {"repos", t.Repos}, {"requesters", t.Requesters}}
	for _, l := range lists {
		if len(l.entries) > 0 {
			fields = append(fields, field{l.name, strings.Join(l.entries, "; ")})
		}
	}
	if sum := t.ToolScope.Summary(); sum != "" {
		fields = append(fields, field{"scope", sum})
	}
	if t.Listen != "" {
		fields = append(fields, field{"listen", t.Listen})
	}
	if t.Config != "" {
		fields = append(fields, field{"config", t.Config})
	}
	if t.Identity != "" {
		fields = append(fields, field{"identity", t.Identity + " (run and attach refuse to start without a verified identity token)"})
	}
	for _, l := range identity.FromLinks(t.Links) {
		l.State = linkStateOf(states, l.Name)
		switch l.Name {
		case identity.LinkSPIFFE:
			fields = append(fields, field{"spiffe", l.Text()})
		case identity.LinkEntraAgent:
			fields = append(fields, field{"entra", l.Text()})
		default:
			fields = append(fields, field{"link", l.Name + "=" + l.Text()})
		}
	}
	for _, k := range identity.Other(t.Links) {
		fields = append(fields, field{"link", k + "=" + t.Links[k]})
	}
	fields = append(fields, field{"key id", t.KID}, field{"format", strconv.Itoa(t.V)})
	writeFieldsMin(a.Stdout, st, "  ", 8, append(fields, extra...))
}

func (a *App) revoke(args []string) int {
	fs, home := a.flags("revoke")
	reason := fs.String("reason", "", "why the tag, delegation or receipt is revoked")
	keyRef := fs.String("key", "", "owner key id, fingerprint or key file (default: the key that issued the tag or delegation)")
	out := fs.String("out", "", "also write the revocation list to this file, to distribute it")
	statusOut := fs.String("status-out", "", "also write the status list (RFC-to-be 10100), which a revocation updates too, to this file")
	refresh := fs.Bool("refresh", false, "revoke nothing new: re-sign the current lists with a new signing time, for verifiers that require a recent list")
	noSSF := fs.Bool("no-ssf", false, "do not send the Shared Signals event of this revocation (ssf.json in the state directory configures the receivers; docs/shared-signals.md)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if *refresh != (len(pos) == 0) || len(pos) > 1 {
		a.failf("name the tag with 'agent-tag revoke <tag id>' (ids: 'agent-tag list --tags'), or re-sign the list with 'agent-tag revoke --refresh'", "revoke needs one tag id, delegation id (agd_...) or receipt id (agr_...), or --refresh without one")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	ref, id := *keyRef, ""
	isDelegation := len(pos) == 1 && tag.DelegationIDPattern.MatchString(pos[0])
	isReceipt := len(pos) == 1 && tag.IsReceiptID(pos[0])
	if !*refresh {
		id = pos[0]
		if tag.DelegationIDPattern.MatchString(id) || tag.IsReceiptID(id) {
			if ref == "" {
				ref = id[4:36]
			}
		} else if !tag.IsID(id) {
			token, err := s.Resolve(id, a.Stdin)
			if err != nil {
				a.errorf("%v", err)
				return exitInvalid
			}
			t, err := tag.Parse(token)
			if err != nil {
				a.errorf("%v", err)
				return exitInvalid
			}
			id = t.ID
		}
		if ref == "" {
			ref, _ = tag.KeyIDFromTagID(id)
		}
	}
	priv, err := s.LoadPrivate(ref)
	if err != nil {
		a.errorf("cannot sign revocation list: %v", err)
		return exitInvalid
	}
	pub := priv.Public().(ed25519.PublicKey)
	kid := tag.KeyID(pub)
	if id != "" {
		idKID, _ := tag.KeyIDFromTagID(id)
		what := "tag"
		if isDelegation {
			idKID, what = id[4:36], "delegation"
		}
		if isReceipt {
			idKID, what = id[4:36], "receipt"
		}
		if idKID != kid && idKID != tag.Fingerprint(pub) {
			a.errorf("key %s did not issue %s %s", kid, what, id)
			return exitInvalid
		}
	}
	trust := tag.TrustSet{}
	if err := trust.Add(pub); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	list, err := s.LoadRevocationList(kid, trust)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	now := time.Now().Unix()
	if id != "" {
		if list.IsRevoked(id) {
			// A revocation that was interrupted before the status list was
			// signed is finished by repeating it.
			stSeq, err := a.updateStatus(s, priv, id, isDelegation, *statusOut)
			if err != nil {
				a.errorf("%s is revoked, but the status list is not updated: %v", id, err)
				return exitInvalid
			}
			if *asJSON {
				return a.printJSON(revokeResult{ID: id, List: kid, Seq: list.Seq, Total: len(list.Revoked) + len(list.Delegations) + len(list.Receipts), AlreadyRevoked: true, StatusListSeq: stSeq})
			}
			fmt.Fprintf(a.Stderr, "%s is already revoked%s\n", id, statusSuffix(stSeq))
			return exitOK
		}
		switch {
		case isDelegation:
			list.Delegations = append(list.Delegations, tag.Revocation{ID: id, At: now, Reason: *reason})
		case isReceipt:
			list.Receipts = append(list.Receipts, tag.Revocation{ID: id, At: now, Reason: *reason})
		default:
			list.Revoked = append(list.Revoked, tag.Revocation{ID: id, At: now, Reason: *reason})
		}
		list.Updated = now
	}
	list.Seq++
	list.IssuedAt = now
	token, err := tag.SignRevocationList(priv, *list)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if err := s.SaveRevocationList(kid, token); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if err := s.NoteRevocationSeq(kid, list.Seq); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(token+"\n"), 0o644); err != nil { //nolint:gosec // a tag is a signed statement, not a secret; the other accounts of the host read it
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	stSeq, err := a.updateStatus(s, priv, id, isDelegation, *statusOut)
	if err != nil {
		a.errorf("the revocation list is signed, but the status list is not updated: %v", err)
		return exitInvalid
	}
	total := len(list.Revoked) + len(list.Delegations) + len(list.Receipts)
	var sent []ssf.Delivery
	if id != "" && !isDelegation && !isReceipt && !*noSSF {
		// One SET to each receiver of the Shared Signals configuration, when it
		// has a transmitter: the revocation is done, so a receiver that cannot
		// be reached is reported and the SET kept, not a failed revoke.
		sent = a.ssfEmit(a.ssfEmitter(s), ssf.Occurrence{Kind: ssf.KindRevoke, TagID: id, Reason: *reason, At: time.Unix(now, 0), Links: tagLinks(s, id)})
	}
	switch {
	case *asJSON:
		return a.printJSON(revokeResult{ID: id, List: kid, Seq: list.Seq, Total: total, Refreshed: id == "", StatusListSeq: stSeq, SSF: sent})
	case id == "":
		st := a.outStyle()
		fmt.Fprintf(a.Stdout, "%s revocation list %s (seq %d, %d revoked)%s\n", st.green("re-signed"), kid, list.Seq, total, statusSuffix(stSeq))
	default:
		st := a.outStyle()
		fmt.Fprintf(a.Stdout, "%s %s (list %s, seq %d)%s\n", st.red("revoked"), id, kid, list.Seq, statusSuffix(stSeq))
		for _, d := range sent {
			if d.Outcome != ssf.OutcomeSkipped {
				fmt.Fprintf(a.Stdout, "  signal %s to %s: %s\n", d.Event, d.Receiver, d.Outcome)
			}
		}
	}
	return exitOK
}

// statusSuffix names the status list a revoke also signed.
func statusSuffix(seq int64) string {
	if seq == 0 {
		return ""
	}
	return fmt.Sprintf(" and status list seq %d", seq)
}

// updateStatus keeps the status list of the key priv in step with a
// revocation: for a revoked tag it flips the tag's entry, for --refresh it
// signs the list again. A key without a status list, or a tag without an
// entry in it, leaves the list alone and returns 0. out, when set, also gets
// the new list.
func (a *App) updateStatus(s *store.Store, priv ed25519.PrivateKey, id string, isDelegation bool, out string) (int64, error) {
	pub := priv.Public().(ed25519.PublicKey)
	kid := tag.KeyID(pub)
	now := time.Now()
	switch {
	case isDelegation:
		return 0, nil
	case id == "":
		have, err := s.StatusToken(kid)
		if err != nil || have == "" {
			return 0, err
		}
		if _, err := s.EditStatusList(priv, now, nil); err != nil {
			return 0, err
		}
	default:
		changed, err := s.SetStatus(priv, id, statuslist.Invalid, now)
		if err != nil || !changed {
			return 0, err
		}
	}
	token, err := s.StatusToken(kid)
	if err != nil {
		return 0, err
	}
	t, err := tag.ParseStatusList(token, tag.TrustSet{kid: pub})
	if err != nil {
		return 0, err
	}
	if out != "" {
		if err := os.WriteFile(out, []byte(token+"\n"), 0o644); err != nil { //nolint:gosec // a status list is a signed statement, not a secret; the other accounts of the host read it
			return 0, err
		}
	}
	return t.Seq(), nil
}

// revokeResult is revoke's --json output.
type revokeResult struct {
	ID             string `json:"id,omitempty"`
	List           string `json:"list"`
	Seq            int64  `json:"seq"`
	Total          int    `json:"revoked_total"`
	StatusListSeq  int64  `json:"status_list_seq,omitempty"`
	Refreshed      bool   `json:"refreshed,omitempty"`
	AlreadyRevoked bool   `json:"already_revoked,omitempty"`
	// SSF is what became of the Shared Signals event sent for each receiver.
	SSF []ssf.Delivery `json:"ssf,omitempty"`
}

func (a *App) trust(args []string) int {
	fs, home := a.flags("trust")
	org := fs.Bool("org", false, "trust the key to sign org trust bundles (lists of owner keys to trust), not tags")
	approver := fs.Bool("approver", false, "trust the key as an approver (a public key written by 'agent-tag keygen --approver'): its approvals count for the hook and the gateway")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.failf("pass the .pub file the owner gave you: 'agent-tag trust <owner.pub>'", "trust needs one public key file")
		return exitUsage
	}
	if *org && *approver {
		a.errorf("trust: --org and --approver exclude each other")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	var pub ed25519.PublicKey
	var err error
	if *approver {
		pub, err = s.AddTrustedApprover(pos[0])
	} else {
		pub, err = s.AddTrusted(pos[0], *org)
	}
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	what, where := "key", "trusted"
	switch {
	case *org:
		what, where = "org key", "org"
	case *approver:
		what, where = "approver key", "approvers"
	}
	pol, perr := policy.Load()
	if *asJSON {
		res := map[string]any{"key_id": tag.KeyID(pub), "fingerprint": tag.Fingerprint(pub), "org": *org, "approver": *approver, "machine_policy_in_force": pol != nil}
		a.printJSON(res)
	} else {
		st := a.outStyle()
		fmt.Fprintf(a.Stdout, "%s %s %s (fingerprint %s)\n", st.green("trusting"), what, st.bold(tag.KeyID(pub)), tag.Fingerprint(pub))
		if *org {
			fmt.Fprintln(a.Stdout, "Pull its trust bundle with 'agent-tag pull <bundle URL or file>'.")
		}
	}
	if perr != nil {
		a.errorf("note: %v", perr)
	} else if pol != nil {
		a.errorf("note: the machine policy in %s is in force; on this machine only the keys in its %s directory count, not this one", pol.Dir, where)
	}
	return exitOK
}
