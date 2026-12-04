package cli

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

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
	keyRef := fs.String("key", "", "owner key id or key file (default: the only key in the store)")
	out := fs.String("out", "", "also write the tag to this file")
	var hosts repeated
	fs.Var(&hosts, "host", "restrict the tag to this host name (repeatable, \"*.example.com\" allowed)")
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
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	priv, err := s.LoadPrivate(*keyRef)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	kid := tag.KeyID(priv.Public().(ed25519.PublicKey))
	id, err := tag.NewID(kid)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	now := time.Now()
	token, err := tag.Sign(priv, tag.Payload{
		V: tag.Version, ID: id, KID: kid, Owner: *owner, Agent: *agent, Kind: *kind,
		Purpose: *purpose, IssuedAt: now.Unix(), ExpiresAt: now.Add(d).Unix(), Hosts: hosts,
	})
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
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

// loadTrust resolves the trust set and revocations for a store. pub, when
// non-empty, replaces the store's trusted keys.
func (a *App) loadTrust(s *store.Store, pub, revocations []string) (tag.TrustSet, tag.Revocations, error) {
	trust, err := s.Trust(pub...)
	if err != nil {
		return nil, nil, err
	}
	revs, err := s.Revocations(trust, revocations...)
	if err != nil {
		return nil, nil, err
	}
	return trust, revs, nil
}

type verifyResult struct {
	Valid   bool     `json:"valid"`
	Error   string   `json:"error,omitempty"`
	Tag     *tagInfo `json:"tag,omitempty"`
	Checked string   `json:"checked_at"`
}

type tagInfo struct {
	ID      string   `json:"id"`
	KID     string   `json:"kid"`
	Owner   string   `json:"owner"`
	Agent   string   `json:"agent"`
	Kind    string   `json:"kind,omitempty"`
	Purpose string   `json:"purpose,omitempty"`
	Issued  string   `json:"issued"`
	Expires string   `json:"expires"`
	Hosts   []string `json:"hosts,omitempty"`
}

func infoOf(t *tag.Tag) *tagInfo {
	return &tagInfo{
		ID: t.ID, KID: t.KID, Owner: t.Owner, Agent: t.Agent, Kind: t.Kind, Purpose: t.Purpose,
		Issued: t.Issued().Format(time.RFC3339), Expires: t.Expires().Format(time.RFC3339), Hosts: t.Hosts,
	}
}

func (a *App) verify(args []string) int {
	fs, home := a.flags("verify")
	var pub, revs repeated
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable)")
	fs.Var(&revs, "revocations", "also read this revocation list file (repeatable)")
	host := fs.String("host", "", "check the tag's host restriction against this host name (default: this machine)")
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
	t, err := a.verifyRef(s, pos[0], pub, revs, h)
	res := verifyResult{Valid: err == nil, Checked: time.Now().UTC().Format(time.RFC3339)}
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
	}
	if err != nil {
		return exitInvalid
	}
	return exitOK
}

// verifyRef resolves ref and runs the full verification. The returned tag is
// non-nil whenever it could be parsed, even when verification failed.
func (a *App) verifyRef(s *store.Store, ref string, pub, revs []string, host string) (*tag.Tag, error) {
	token, err := s.Resolve(ref, a.Stdin)
	if err != nil {
		return nil, err
	}
	trust, revocations, err := a.loadTrust(s, pub, revs)
	if err != nil {
		return nil, err
	}
	return tag.Verify(token, trust, tag.VerifyOptions{Host: host, Revocations: revocations})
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
	if len(t.Hosts) > 0 {
		fmt.Fprintf(a.Stdout, "  hosts:    %s\n", strings.Join(t.Hosts, ", "))
	}
	fmt.Fprintf(a.Stdout, "  key id:   %s\n", t.KID)
}

func (a *App) revoke(args []string) int {
	fs, home := a.flags("revoke")
	reason := fs.String("reason", "", "why the tag is revoked")
	keyRef := fs.String("key", "", "owner key id or key file (default: the key that issued the tag)")
	out := fs.String("out", "", "also write the revocation list to this file, to distribute it")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.errorf("revoke needs one tag id")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	id := pos[0]
	if !tag.IDPattern.MatchString(id) {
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
	kid, _ := tag.KeyIDFromTagID(id)
	ref := *keyRef
	if ref == "" {
		ref = kid
	}
	priv, err := s.LoadPrivate(ref)
	if err != nil {
		a.errorf("cannot sign revocation: %v", err)
		return exitInvalid
	}
	pub := priv.Public().(ed25519.PublicKey)
	if tag.KeyID(pub) != kid {
		a.errorf("key %s did not issue tag %s", tag.KeyID(pub), id)
		return exitInvalid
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
	if list.IsRevoked(id) {
		fmt.Fprintf(a.Stderr, "%s is already revoked\n", id)
		return exitOK
	}
	now := time.Now().Unix()
	list.Revoked = append(list.Revoked, tag.Revocation{ID: id, At: now, Reason: *reason})
	list.Seq++
	list.Updated = now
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
	fmt.Fprintf(a.Stdout, "revoked %s (list %s, seq %d)\n", id, kid, list.Seq)
	return exitOK
}

func (a *App) trust(args []string) int {
	fs, home := a.flags("trust")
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
	kid, err := s.AddTrusted(pos[0])
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	fmt.Fprintf(a.Stdout, "trusting key %s\n", kid)
	return exitOK
}
