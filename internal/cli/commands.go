package cli

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

func (a *App) keygen(args []string) int {
	fs, home := a.flags("keygen")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("keygen takes no arguments")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	pub, priv, err := tag.GenerateKey()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	kid, err := s.SaveKeyPair(pub, priv)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	fmt.Fprintf(a.Stdout, "key id:      %s\n", kid)
	fmt.Fprintf(a.Stdout, "fingerprint: %s\n", tag.Fingerprint(pub))
	fmt.Fprintf(a.Stdout, "private key: %s\n", filepath.Join(s.Root, "keys", kid+".key"))
	fmt.Fprintf(a.Stdout, "public key:  %s\n", filepath.Join(s.Root, "keys", kid+".pub"))
	fmt.Fprintf(a.Stdout, "\nKeep the private key secret. Share the public key so others can verify your tags\n")
	fmt.Fprintf(a.Stdout, "('agent-tag trust <file>'), and put the key id in your EDR allow-list.\n")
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
	var hosts, launch repeated
	var users, exes, exeFiles, signers, links multi
	fs.Var(&hosts, "host", "allow only this host name (repeatable, \"*.example.com\" allowed)")
	fs.Var(&users, "user", "allow only this account: uid:<n>, sid:<S-1-...>, user:<name> or upn:<name@domain> (repeatable)")
	thisUser := fs.Bool("this-user", false, "allow only the account running this command (its uid, or its SID on Windows)")
	fs.Var(&exes, "exe", "allow only this executable: sha256:<hex>, signer:<publisher> or team:<Apple team id> (repeatable)")
	fs.Var(&exeFiles, "exe-file", "allow only this executable or script file, by its SHA-256 (repeatable)")
	fs.Var(&signers, "signer", "allow only executables with a valid code signature of this publisher, same as --exe signer:<publisher> (repeatable)")
	fs.Var(&launch, "launch", "allow only these launch modes: run (agent-tag run), wrap, gateway, attach or attach:<kind> (repeatable)")
	fs.Var(&links, "link", "record an id of this agent in another system as name=value, e.g. entra_agent_id=<id> (repeatable)")
	pos, code, ok := parse(fs, args)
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
	linkMap, err := parseLinks(links)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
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
	token, err := tag.Sign(priv, tag.Payload{
		V: tag.Version, ID: id, KID: kid, Owner: *owner, Agent: *agent, Kind: *kind,
		Purpose: *purpose, IssuedAt: now.Unix(), ExpiresAt: now.Add(d).Unix(), Hosts: hosts,
		Users: users, Exe: exes, Launch: launch, Links: linkMap,
	})
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	t, err := tag.Parse(token)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if err := s.SaveTag(t); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(token+"\n"), 0o600); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	fmt.Fprintf(a.Stderr, "issued %s (expires %s)\n", t.ID, t.Expires().Format(time.RFC3339))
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
	Tag      *tagInfo `json:"tag,omitempty"`
	Exe      *exeInfo `json:"exe,omitempty"`
	Registry string   `json:"registry,omitempty"`
	Policy   string   `json:"policy,omitempty"`
	Checked  string   `json:"checked_at"`
}

type tagInfo struct {
	V       int               `json:"v"`
	ID      string            `json:"id"`
	KID     string            `json:"kid"`
	Owner   string            `json:"owner"`
	Agent   string            `json:"agent"`
	Kind    string            `json:"kind,omitempty"`
	Purpose string            `json:"purpose,omitempty"`
	Issued  string            `json:"issued"`
	Expires string            `json:"expires"`
	Hosts   []string          `json:"hosts,omitempty"`
	Users   []string          `json:"users,omitempty"`
	Exe     []string          `json:"exe,omitempty"`
	Launch  []string          `json:"launch,omitempty"`
	Links   map[string]string `json:"links,omitempty"`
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

func infoOf(t *tag.Tag) *tagInfo {
	return &tagInfo{
		V: t.V, ID: t.ID, KID: t.KID, Owner: t.Owner, Agent: t.Agent, Kind: t.Kind, Purpose: t.Purpose,
		Issued: t.Issued().Format(time.RFC3339), Expires: t.Expires().Format(time.RFC3339), Hosts: t.Hosts,
		Users: t.Users, Exe: t.Exe, Launch: t.Launch, Links: t.Links,
	}
}

func (a *App) verify(args []string) int {
	fs, home := a.flags("verify")
	var pub, revs repeated
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable; not allowed under a machine policy)")
	fs.Var(&revs, "revocations", "also read this revocation list file (repeatable)")
	host := fs.String("host", "", "check the tag's host restriction against this host name (default: this machine)")
	exe := fs.String("exe", "", "also check the tag's executable bindings against this program (a path or a command name)")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.errorf("verify needs one tag: an id, a file, '-' for stdin, or the token itself")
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
	now := time.Now()
	res := verifyResult{Checked: now.UTC().Format(time.RFC3339)}
	t, v, from, err := a.verifyRef(s, pos[0], pub, revs, h)
	res.Registry = from
	if v != nil {
		res.Policy = v.policyNote(t)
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
	if t != nil {
		res.Tag = infoOf(t)
	}
	if err != nil {
		res.Error = err.Error()
	}
	if *asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else if err != nil {
		fmt.Fprintf(a.Stderr, "invalid: %v\n", err)
	} else {
		a.printTag("valid", t)
		if res.Exe != nil {
			fmt.Fprintf(a.Stdout, "  checked:  %s is allowed\n", res.Exe.Path)
		}
		if res.Registry != "" {
			fmt.Fprintf(a.Stdout, "  from:     registry %s\n", res.Registry)
		}
		if res.Policy != "" {
			fmt.Fprintf(a.Stdout, "  trust:    %s\n", res.Policy)
		}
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

func (a *App) printTag(state string, t *tag.Tag) {
	fmt.Fprintln(a.Stdout, state)
	fmt.Fprintf(a.Stdout, "  id:       %s\n", t.ID)
	fmt.Fprintf(a.Stdout, "  owner:    %s\n", t.Owner)
	agent := t.Agent
	if t.Kind != "" {
		agent += " (" + t.Kind + ")"
	}
	fmt.Fprintf(a.Stdout, "  agent:    %s\n", agent)
	if t.Purpose != "" {
		fmt.Fprintf(a.Stdout, "  purpose:  %s\n", t.Purpose)
	}
	fmt.Fprintf(a.Stdout, "  issued:   %s\n", t.Issued().Format(time.RFC3339))
	fmt.Fprintf(a.Stdout, "  expires:  %s\n", t.Expires().Format(time.RFC3339))
	lists := []struct {
		name    string
		entries []string
	}{{"hosts", t.Hosts}, {"users", t.Users}, {"exe", t.Exe}, {"launch", t.Launch}}
	for _, l := range lists {
		if len(l.entries) > 0 {
			fmt.Fprintf(a.Stdout, "  %-9s %s\n", l.name+":", strings.Join(l.entries, "; "))
		}
	}
	if len(t.Links) > 0 {
		names := make([]string, 0, len(t.Links))
		for k := range t.Links {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			fmt.Fprintf(a.Stdout, "  link:     %s=%s\n", k, t.Links[k])
		}
	}
	fmt.Fprintf(a.Stdout, "  key id:   %s\n", t.KID)
	fmt.Fprintf(a.Stdout, "  format:   %d\n", t.V)
}

func (a *App) revoke(args []string) int {
	fs, home := a.flags("revoke")
	reason := fs.String("reason", "", "why the tag or delegation is revoked")
	keyRef := fs.String("key", "", "owner key id, fingerprint or key file (default: the key that issued the tag or delegation)")
	out := fs.String("out", "", "also write the revocation list to this file, to distribute it")
	refresh := fs.Bool("refresh", false, "revoke nothing new: re-sign the current list with a new signing time, for verifiers that require a recent list")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	if *refresh != (len(pos) == 0) || len(pos) > 1 {
		a.errorf("revoke needs one tag id or delegation id (agd_...), or --refresh without one")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	ref, id := *keyRef, ""
	isDelegation := len(pos) == 1 && tag.DelegationIDPattern.MatchString(pos[0])
	if !*refresh {
		id = pos[0]
		if tag.DelegationIDPattern.MatchString(id) {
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
			fmt.Fprintf(a.Stderr, "%s is already revoked\n", id)
			return exitOK
		}
		if isDelegation {
			list.Delegations = append(list.Delegations, tag.Revocation{ID: id, At: now, Reason: *reason})
		} else {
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
		if err := os.WriteFile(*out, []byte(token+"\n"), 0o644); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	if id == "" {
		fmt.Fprintf(a.Stdout, "re-signed revocation list %s (seq %d, %d revoked)\n", kid, list.Seq, len(list.Revoked)+len(list.Delegations))
	} else {
		fmt.Fprintf(a.Stdout, "revoked %s (list %s, seq %d)\n", id, kid, list.Seq)
	}
	return exitOK
}

func (a *App) trust(args []string) int {
	fs, home := a.flags("trust")
	org := fs.Bool("org", false, "trust the key to sign org trust bundles (lists of owner keys to trust), not tags")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.errorf("trust needs one public key file")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	pub, err := s.AddTrusted(pos[0], *org)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	what, where := "key", "trusted"
	if *org {
		what, where = "org key", "org"
	}
	fmt.Fprintf(a.Stdout, "trusting %s %s (fingerprint %s)\n", what, tag.KeyID(pub), tag.Fingerprint(pub))
	if *org {
		fmt.Fprintln(a.Stdout, "Pull its trust bundle with 'agent-tag pull <bundle URL or file>'.")
	}
	if pol, err := policy.Load(); err != nil {
		a.errorf("note: %v", err)
	} else if pol != nil {
		a.errorf("note: the machine policy in %s is in force; on this machine only the keys in its %s directory count, not this one", pol.Dir, where)
	}
	return exitOK
}
