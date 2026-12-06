package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/identity"
	"github.com/petrhromadka/agent-tag/internal/jose"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// identityLeeway is the clock skew a token's lifetime is checked with.
const identityLeeway = time.Minute

// identityFlags are the flags with which run, wrap and attach take an identity
// token that another system issued for the agent (a SPIFFE JWT-SVID, a
// Microsoft Entra agent token, ...) and the key file to check it with.
type identityFlags struct {
	token, keys, aud, iss, profile *string
}

func addIdentityFlags(fs *flag.FlagSet) *identityFlags {
	return &identityFlags{
		token:   fs.String("identity-token", "", "check the tag's spiffe_id or entra_agent_id link against this identity token file (a JWT-SVID, an Entra agent token, ...): the launch log records link verified, mismatch or claimed. A tag with 'identity: required' refuses to start without a verified token"),
		keys:    fs.String("identity-keys", "", "the JWKS or SPIFFE bundle file that verifies --identity-token (a file: keys are never fetched)"),
		aud:     fs.String("identity-aud", "", "require this audience in the identity token"),
		iss:     fs.String("identity-iss", "", "require this issuer in the identity token"),
		profile: fs.String("identity-profile", jose.ProfileAuto, "what kind of token --identity-token is: "+strings.Join(jose.ProfileNames(), ", ")),
	}
}

// check reports a wrong combination of the flags.
func (f *identityFlags) check() error {
	if *f.token == "" {
		for name, v := range map[string]string{"--identity-keys": *f.keys, "--identity-aud": *f.aud, "--identity-iss": *f.iss} {
			if v != "" {
				return fmt.Errorf("%s needs --identity-token", name)
			}
		}
		return nil
	}
	if *f.keys == "" {
		return errors.New("--identity-token needs --identity-keys, the JWKS or SPIFFE bundle file that verifies it (keys are never fetched)")
	}
	return nil
}

// linkOutcome is what checking an identity token against a tag found.
type linkOutcome struct {
	// State is identity.StateVerified, StateMismatch or StateClaimed; it is
	// StateClaimed too when the token was not accepted (Problem is set) or the
	// tag has no link to compare it with.
	State string
	// ID is the identity the token proved, "" unless State is verified or
	// mismatch.
	ID      string
	Profile string
	Issuer  string
	// Problem is why the token was not accepted, nil when it was.
	Problem error
	Compare identity.Comparison
}

// run verifies the token against the tag. It returns nil when no token was
// given.
func (f *identityFlags) run(t *tag.Tag, now time.Time) *linkOutcome {
	if *f.token == "" {
		return nil
	}
	out := &linkOutcome{State: identity.StateClaimed}
	res, err := verifyTokenFiles(*f.token, *f.keys, jose.Options{
		Profile: *f.profile, Audience: *f.aud, Issuer: *f.iss, At: now, Leeway: identityLeeway,
	})
	if err != nil {
		out.Problem = err
		return out
	}
	out.Profile, out.Issuer = res.Profile, res.Issuer
	out.Compare = identity.Compare(t.Links, presentedOf(res))
	switch out.Compare.State {
	case identity.StateVerified, identity.StateMismatch:
		out.State = out.Compare.State
		out.ID = proved(out.Compare)
	}
	return out
}

// presentedOf turns a verified token into the terms of a tag's links.
func presentedOf(r *jose.Result) identity.Presented {
	return identity.Presented{
		SPIFFEID: r.Identity.SPIFFEID, AgentID: r.Identity.AgentID, ObjectID: r.Identity.ObjectID,
		Blueprint: r.Identity.Blueprint, Tenant: r.Identity.Tenant,
	}
}

// proved names the identity a comparison decided: the value of the first link
// that matched, or the value the token carried for the first that differed.
func proved(c identity.Comparison) string {
	for _, ch := range c.Checks {
		if ch.State == identity.StateMismatch {
			return ch.Got
		}
	}
	for _, ch := range c.Checks {
		if ch.State == identity.StateVerified && (ch.Name == identity.LinkSPIFFE || ch.Name == identity.LinkEntraAgent) {
			return ch.Want
		}
	}
	return ""
}

// facts says what the launch can claim for the tag's identity binding.
func (o *linkOutcome) facts() (state, why string) {
	switch {
	case o == nil:
		return binding.LinkNone, "no --identity-token was given"
	case o.Problem != nil:
		return binding.LinkNone, "the identity token was not accepted: " + o.Problem.Error()
	case o.State == identity.StateVerified:
		return identity.StateVerified, ""
	case o.State == identity.StateMismatch:
		return identity.StateMismatch, o.Compare.Note
	}
	if o.Compare.Note != "" {
		return identity.StateClaimed, o.Compare.Note
	}
	return identity.StateClaimed, "the token does not verify the tag's link"
}

// note is the line the launcher prints about the outcome.
func (o *linkOutcome) note() string {
	switch {
	case o.Problem != nil:
		return fmt.Sprintf("the identity token was not accepted (%s): %v; the tag's identity links stay claimed", jose.Reason(o.Problem), o.Problem)
	case o.State == identity.StateVerified:
		return fmt.Sprintf("identity token verified (%s): the tag's link to %s matches", o.Profile, o.ID)
	case o.State == identity.StateMismatch:
		return "identity link mismatch: " + o.Compare.Note
	}
	return "the identity token verified, but " + o.Compare.Note + "; the tag's links stay claimed"
}

// record writes the outcome into a launch log record.
func (o *linkOutcome) record(rec *launchlog.Record) {
	if o == nil {
		return
	}
	rec.Link, rec.LinkID, rec.LinkProfile = o.State, o.ID, o.Profile
	if o.Problem != nil {
		rec.LinkProblem = jose.Reason(o.Problem)
	}
}

// states maps each identity link of the tag to its state after the token was
// compared with it; nil (every link claimed) when no token was accepted. It is
// safe to call on a nil outcome.
func (o *linkOutcome) states() map[string]string {
	if o == nil || o.Problem != nil {
		return nil
	}
	m := map[string]string{}
	for _, ch := range o.Compare.Checks {
		m[ch.Name] = ch.State
	}
	return m
}

// linkStateOf is the state of the named link: claimed unless a token said
// otherwise.
func linkStateOf(states map[string]string, name string) string {
	if s := states[name]; s != "" {
		return s
	}
	return identity.StateClaimed
}

// setLinkStates marks the identity links of a tag's info with their states.
func (ti *tagInfo) setLinkStates(states map[string]string) {
	for i := range ti.Identity {
		ti.Identity[i].State = linkStateOf(states, ti.Identity[i].Name)
	}
}

// linkInfo is the --json form of a linkOutcome.
type linkInfo struct {
	// State is verified, mismatch or claimed (a token that was not accepted,
	// or that does not speak to the tag's links, leaves the links claimed).
	State   string `json:"state"`
	Profile string `json:"profile,omitempty"`
	// ID is the identity the token proved.
	ID string `json:"id,omitempty"`
	// Reason is the short code and Error the message of a token that was not
	// accepted.
	Reason string           `json:"reason,omitempty"`
	Error  string           `json:"error,omitempty"`
	Note   string           `json:"note,omitempty"`
	Checks []identity.Check `json:"checks,omitempty"`
}

func linkInfoOf(o *linkOutcome) *linkInfo {
	li := &linkInfo{State: o.State, Profile: o.Profile, ID: o.ID, Note: o.Compare.Note, Checks: o.Compare.Checks}
	if o.Problem != nil {
		li.Reason, li.Error = jose.Reason(o.Problem), o.Problem.Error()
	}
	return li
}

// keyFileCache reads a key file again only when it changed, so that a
// rotated SPIFFE bundle is picked up without a restart and a request does not
// read a file.
type keyFileCache struct {
	path string

	mu   sync.Mutex
	mod  time.Time
	size int64
	keys *jose.KeySet
}

func (c *keyFileCache) load() (*jose.KeySet, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if isURL(c.path) {
		_, err := readKeyFile(c.path) // says why a URL is no key file
		return nil, err
	}
	st, err := os.Stat(c.path)
	if err != nil {
		return nil, err
	}
	if c.keys != nil && st.ModTime().Equal(c.mod) && st.Size() == c.size {
		return c.keys, nil
	}
	ks, err := readKeyFile(c.path)
	if err != nil {
		return nil, err
	}
	c.keys, c.mod, c.size = ks, st.ModTime(), st.Size()
	return ks, nil
}

// verifyTokenFiles reads a token file and a key file and verifies the token.
func verifyTokenFiles(tokenFile, keyFile string, o jose.Options) (*jose.Result, error) {
	token, err := readIdentityTokenFile(tokenFile)
	if err != nil {
		return nil, err
	}
	ks, err := readKeyFile(keyFile)
	if err != nil {
		return nil, err
	}
	return jose.VerifyToken(token, ks, o)
}

// readIdentityTokenFile reads a token from a file; "-" reads standard input.
func readIdentityTokenFile(path string) (string, error) {
	return readLimited(path, jose.MaxTokenSize+1024, os.Stdin)
}

func readLimited(path string, limit int64, stdin io.Reader) (string, error) {
	r := stdin
	if path != "-" {
		if isURL(path) {
			return "", fmt.Errorf("%s is a URL; a token and its keys are read from files, never fetched", path)
		}
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > limit {
		return "", fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return strings.TrimSpace(string(data)), nil
}

// readKeyFile reads a JWKS or SPIFFE bundle file. It never fetches a URL: a key
// set that comes from the network is as trustworthy as the network.
func readKeyFile(path string) (*jose.KeySet, error) {
	if path == "-" {
		return nil, errors.New("the key set is read from a file, not from standard input")
	}
	if isURL(path) {
		return nil, fmt.Errorf("%s is a URL; the key set is read from a file and is never fetched (download it yourself, from a source you trust)", path)
	}
	data, err := readLimited(path, jose.MaxKeyFileSize, nil)
	if err != nil {
		return nil, err
	}
	ks, err := jose.ParseKeySet([]byte(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ks, nil
}

func isURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "file://")
}
