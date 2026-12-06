package cli

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/card"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/registry"
	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/ssf"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// validity computes the iat, exp and next_update of a document signed now
// from the --ttl and --next-update flags.
func validity(now time.Time, ttl, next string) (tag.Validity, error) {
	life, err := parseTTL(ttl)
	if err != nil {
		return tag.Validity{}, fmt.Errorf("--ttl: %w", err)
	}
	nu, err := parseTTL(next)
	if err != nil {
		return tag.Validity{}, fmt.Errorf("--next-update: %w", err)
	}
	if nu > life {
		return tag.Validity{}, errors.New("--next-update must not be later than --ttl")
	}
	return tag.Validity{IssuedAt: now.Unix(), ExpiresAt: now.Add(life).Unix(), NextUpdate: now.Add(nu).Unix()}, nil
}

func (a *App) publish(args []string) int {
	fs, home := a.flags("publish")
	to := fs.String("to", "", "directory to write the registry to, e.g. a directory a web server serves or a git checkout (required)")
	keyRef := fs.String("key", "", "owner key id, fingerprint or key file (default: the only key in the store)")
	ttl := fs.String("ttl", "7d", "how long the index is valid; pull refuses it afterwards, so publish again before then")
	next := fs.String("next-update", "24h", "when you will publish the next index (at most --ttl)")
	asJSON := a.jsonFlag(fs)
	authority := fs.String("authority", "", "also sign the key directory for this host (host or host:port it will be served from), writing the headers a server sends with it")
	cardFile := fs.String("sig-agent-card", "", "also place this Signature Agent Card (from 'agent-tag export sig-agent-card') beside the key directory, and write the directory's Content-Type header")
	var launchers multi
	fs.Var(&launchers, "launcher", "an agent-tag build you vouch for as the launcher of your tags: a file or sha256:<hex> (repeatable; not carried over from earlier publications)")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || *to == "" {
		a.failf("name the directory to write: 'agent-tag publish --to ./registry'", "publish needs --to <dir>")
		return exitUsage
	}
	now := time.Now()
	val, err := validity(now, *ttl, *next)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	var hashes []string
	for _, l := range launchers {
		h, err := launcherHash(l)
		if err != nil {
			a.errorf("--launcher %s: %v", l, err)
			return exitUsage
		}
		hashes = append(hashes, h)
	}
	var sigCard []byte
	if *cardFile != "" {
		if sigCard, err = a.readSigAgentCard(*cardFile, *authority); err != nil {
			a.errorf("--sig-agent-card %s: %v", *cardFile, err)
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
	pub := priv.Public().(ed25519.PublicKey)
	short, fp := tag.KeyID(pub), tag.Fingerprint(pub)
	ex, err := registry.ReadExisting(*to, pub)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	m, err := a.material(s, priv, ex, *to)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	m.LauncherHashes, m.Validity = hashes, val
	m.Authority = strings.ToLower(*authority)
	m.SigAgentCard = sigCard
	revoked := tag.Revocations{}
	if m.Revocations != "" {
		if l, err := tag.ParseRevocationList(m.Revocations, tag.TrustSet{short: pub}); err == nil {
			revoked = append(revoked, l)
		}
	}
	if m.Devices, err = a.deviceKeys(s, pub, revoked, now); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	var floor int64
	if ex != nil {
		floor = ex.Index.Seq
	}
	if m.Validity.Seq, err = nextSeq(s, registry.KindIndex, fp, floor); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	x, _, err := registry.Publish(*to, *m)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if err := s.SetPublishedSeq(registry.KindIndex, fp, x.Seq); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	ssfFiles, err := a.publishSSF(s, *to)
	if err != nil {
		a.errorf("the Shared Signals metadata is not written: %v", err)
		return exitInvalid
	}

	var allowSeq int64
	var allowed int
	if m.AllowList != "" {
		if l, err := tag.ParseAllowList(m.AllowList, tag.TrustSet{short: pub}); err == nil {
			allowSeq, allowed = l.Seq, len(l.Allowed)
		}
	}
	valid := 0
	for _, t := range m.Tags {
		if now.Unix() >= t.ExpiresAt || revoked.IsRevoked(t.ID) {
			continue
		}
		valid++
		if len(t.Users) == 0 && len(t.Exe) == 0 {
			a.errorf("note: %s has no user or executable binding: anyone who can read this registry can launch any program under it on machines that trust key %s", t.ID, short)
		}
	}
	var statusSeq int64
	statusURI := ""
	if m.StatusList != "" {
		if l, err := tag.ParseStatusList(m.StatusList, tag.TrustSet{short: pub}); err == nil {
			statusSeq, statusURI = l.Seq(), l.Sub
		}
	}
	if *asJSON {
		res := publishJSON{Key: short, To: *to, Seq: x.Seq, Expires: stampOf(x.ExpiresAt), NextUpdate: stampOf(x.NextUpdate), Tags: len(m.Tags), ValidTags: valid, Launchers: len(hashes),
			Directory: registry.DirectoryPath, DeviceKeys: len(m.Devices), DirectoryFor: m.Authority, StatusListSeq: statusSeq, StatusListURI: statusURI}
		if sigCard != nil {
			res.SigAgentCard = registry.SigAgentCardPath
		}
		res.SSF = ssfFiles
		if len(revoked) > 0 {
			res.RevocationSeq, res.Revoked = revoked[0].Seq, len(revoked[0].Revoked)
		}
		res.AllowListSeq, res.AllowedCount = allowSeq, allowed
		return a.printJSON(res)
	}
	st := a.outStyle()
	fmt.Fprintf(a.Stdout, "%s the registry of key %s to %s\n\n", st.green("published"), st.bold(short), *to)
	rev := "none"
	if len(revoked) > 0 {
		rev = fmt.Sprintf("list seq %d, %d revoked", revoked[0].Seq, len(revoked[0].Revoked))
	}
	fields := []field{
		{"index", fmt.Sprintf("seq %d, expires %s, next update %s", x.Seq, stampOf(x.ExpiresAt), stampOf(x.NextUpdate))},
		{"tags", fmt.Sprintf("%d (%d valid)", len(m.Tags), valid)},
		{"revocations", rev},
	}
	if statusSeq > 0 {
		fields = append(fields, field{"status list", fmt.Sprintf("seq %d, %s", statusSeq, statusURI)})
	}
	if allowSeq > 0 {
		fields = append(fields, field{"allow-list", fmt.Sprintf("seq %d, %s", allowSeq, entryCount(allowed))})
	}
	if len(hashes) > 0 {
		fields = append(fields, field{"launchers", strconv.Itoa(len(hashes))})
	}
	fields = append(fields, field{"directory", fmt.Sprintf("%s (owner key and %s)", registry.DirectoryPath, plural(len(m.Devices), "device key"))})
	if m.Authority != "" {
		fields = append(fields, field{"proof", fmt.Sprintf("%s, signed for %s", registry.DirectoryHeaders, m.Authority)})
	}
	if sigCard != nil {
		fields = append(fields, field{"agent card", fmt.Sprintf("%s (Signature Agent Card), directory headers in %s", registry.SigAgentCardPath, registry.DirectoryHeaders)})
	}
	if len(ssfFiles) > 0 {
		fields = append(fields, field{"shared signals", strings.Join(ssfFiles, ", ") + " (transmitter metadata and keys, SSF 1.0)"})
	}
	writeFields(a.Stdout, st, "  ", fields)
	return exitOK
}

// publishSSF writes the Shared Signals transmitter configuration metadata, and
// the key set its jwks_uri names, into the registry directory when ssf.json has
// a transmitter: the files a receiver reads at {issuer}/.well-known/ssf-
// configuration and /.well-known/ssf-jwks.json. It returns the paths written,
// relative to dir. A machine with no transmitter writes nothing.
func (a *App) publishSSF(s *store.Store, dir string) ([]string, error) {
	cfg, err := ssfConfig(s)
	if err != nil {
		return nil, err
	}
	if cfg == nil || cfg.Transmitter == nil {
		return nil, nil
	}
	t := cfg.Transmitter
	meta, err := json.MarshalIndent(t.Metadata(), "", "  ")
	if err != nil {
		return nil, err
	}
	metaPath := strings.TrimPrefix(ssf.WellKnownPath(t.Issuer), "/")
	if err := safefile.Write(filepath.Join(dir, filepath.FromSlash(metaPath)), append(meta, '\n'), 0o644); err != nil {
		return nil, err
	}
	written := []string{metaPath}
	if t.JWKSURI == "" {
		signer, err := ssfSigner(s, cfg)
		if err != nil {
			return nil, err
		}
		keys, err := ssf.JWKS(signer)
		if err != nil {
			return nil, err
		}
		if err := safefile.Write(filepath.Join(dir, filepath.FromSlash(ssf.JWKSName)), keys, 0o644); err != nil {
			return nil, err
		}
		written = append(written, ssf.JWKSName)
	}
	return written, nil
}

// readSigAgentCard reads and validates the card publish places beside the key directory. A card
// that names another host than the one the directory is signed for, or a key set other than the
// directory, still publishes, with a note: the owner may serve it from elsewhere.
func (a *App) readSigAgentCard(path, authority string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	problems, _ := card.CheckSigAgent(data, "")
	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "; "))
	}
	var doc struct {
		ClientID string `json:"client_id"`
		JWKSURI  string `json:"jwks_uri"`
	}
	_ = json.Unmarshal(data, &doc)
	if u, err := url.Parse(doc.ClientID); err == nil && authority != "" && !strings.EqualFold(u.Host, authority) {
		a.errorf("note: the card's client_id is on %s, but the key directory is signed for %s", u.Host, authority)
	}
	if u, err := url.Parse(doc.JWKSURI); err == nil && doc.JWKSURI != "" && u.Path != "/"+registry.DirectoryPath {
		a.errorf("note: the card's jwks_uri %s is not the key directory this publish writes (/%s)", doc.JWKSURI, registry.DirectoryPath)
	}
	return data, nil
}

// publishJSON is publish's --json output.
type publishJSON struct {
	Key           string `json:"key"`
	To            string `json:"to"`
	Seq           int64  `json:"seq"`
	Expires       string `json:"expires"`
	NextUpdate    string `json:"next_update"`
	Tags          int    `json:"tags"`
	ValidTags     int    `json:"valid_tags"`
	RevocationSeq int64  `json:"revocation_seq,omitempty"`
	Revoked       int    `json:"revoked"`
	StatusListSeq int64  `json:"status_list_seq,omitempty"`
	StatusListURI string `json:"status_list_uri,omitempty"`
	Launchers     int    `json:"launchers"`
	AllowListSeq  int64  `json:"allow_list_seq,omitempty"`
	AllowedCount  int    `json:"allowed,omitempty"`
	Directory     string `json:"directory"`
	DeviceKeys    int    `json:"device_keys"`
	DirectoryFor  string `json:"directory_proof_for,omitempty"`
	SigAgentCard  string `json:"sig_agent_card,omitempty"`
	// SSF lists the Shared Signals files written (transmitter configuration
	// metadata and key set), when ssf.json has a transmitter.
	SSF []string `json:"ssf,omitempty"`
}

// deviceKeys lists the device keys of the delegations this owner signed that
// are valid now and not revoked, for the key directory.
func (a *App) deviceKeys(s *store.Store, pub ed25519.PublicKey, revoked tag.Revocations, now time.Time) ([]registry.DirKey, error) {
	files, err := s.IssuedDelegations()
	if err != nil {
		return nil, err
	}
	trust := tag.TrustSet{}
	if err := trust.Add(pub); err != nil {
		return nil, err
	}
	var out []registry.DirKey
	for _, f := range files {
		d, err := tag.ParseDelegation(f.Token, trust)
		if err != nil {
			a.errorf("note: %s is left out of the key directory: %v", f.Path, err)
			continue
		}
		if d.CheckTime(now) != nil || revoked.IsRevoked(d.ID) {
			continue
		}
		out = append(out, registry.DirKey{Key: d.DeviceKey(), Role: registry.RoleDevice, Delegation: d.ID, NotBefore: d.IssuedAt, Expires: d.ExpiresAt})
	}
	return out, nil
}

// material gathers what publish writes for the owner key: every tag of the
// key in the store (expired and revoked ones too, so verifiers can explain
// them) and its current revocation list. What the registry in dir already
// holds (ex) is kept: its tags stay published, and a newer revocation list
// there is taken into the store, so publishing from another machine or a
// fresh store never drops a tag or un-revokes one.
func (a *App) material(s *store.Store, priv ed25519.PrivateKey, ex *registry.Existing, dir string) (*registry.Material, error) {
	pub := priv.Public().(ed25519.PublicKey)
	short, fp := tag.KeyID(pub), tag.Fingerprint(pub)
	all, err := s.Tags()
	if err != nil {
		return nil, err
	}
	m := &registry.Material{Key: priv}
	have := map[string]bool{}
	for _, t := range all {
		if t.KID != fp && t.KID != short {
			continue
		}
		if !t.VerifySignature(pub) {
			return nil, fmt.Errorf("the stored tag %s does not verify with key %s", t.ID, short)
		}
		m.Tags = append(m.Tags, t)
		have[t.ID] = true
	}
	// LoadRevocationList verifies the stored list and refuses a rolled-back
	// one, so only the current list is published.
	list, err := s.LoadRevocationList(short, tag.TrustSet{short: pub})
	if err != nil {
		return nil, err
	}
	if m.Revocations, err = s.RevocationToken(short); err != nil {
		return nil, err
	}
	// The status list is read the same way: verified, and not rolled back.
	status, err := s.LoadStatusList(short, tag.TrustSet{short: pub})
	if err != nil {
		return nil, err
	}
	var statusSeq int64
	if status != nil {
		statusSeq = status.Seq()
		m.StatusList = status.Token
	}
	// The allow-list is optional: a store without one publishes none.
	al, err := s.LoadAllowList(short, tag.TrustSet{short: pub})
	if err != nil {
		return nil, err
	}
	if al.Seq > 0 {
		if m.AllowList, err = s.AllowListToken(short); err != nil {
			return nil, err
		}
	}
	if ex == nil {
		return m, nil
	}
	if ex.StatusSeq > statusSeq {
		if err := s.SaveStatusList(short, ex.StatusList); err != nil {
			return nil, err
		}
		if err := s.NoteStatusSeq(short, ex.StatusSeq); err != nil {
			return nil, err
		}
		m.StatusList = ex.StatusList
		a.errorf("note: the registry in %s has status list seq %d, newer than this store's; it is now this store's list too", dir, ex.StatusSeq)
	}
	for _, t := range ex.Tags {
		if !have[t.ID] {
			m.Tags = append(m.Tags, t)
		}
	}
	for _, p := range ex.Skipped {
		a.errorf("note: %s in %s does not match the index or does not verify; it is left out", p, dir)
	}
	if ex.RevSeq > list.Seq {
		if err := s.SaveRevocationList(short, ex.Revocations); err != nil {
			return nil, err
		}
		if err := s.NoteRevocationSeq(short, ex.RevSeq); err != nil {
			return nil, err
		}
		m.Revocations = ex.Revocations
		a.errorf("note: the registry in %s has revocation list seq %d, newer than this store's; it is now this store's list too", dir, ex.RevSeq)
	}
	if ex.AllowSeq > al.Seq {
		if err := s.SaveAllowList(short, ex.AllowList, ex.AllowSeq); err != nil {
			return nil, err
		}
		m.AllowList = ex.AllowList
		a.errorf("note: the registry in %s has allow-list seq %d, newer than this store's; it is now this store's list too", dir, ex.AllowSeq)
	}
	return m, nil
}

// launcherHash turns a --launcher value into a SHA-256: sha256:<hex> as
// given, otherwise the hash of the file.
func launcherHash(v string) (string, error) {
	if h, ok := strings.CutPrefix(v, "sha256:"); ok {
		h = strings.ToLower(h)
		if len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
			return "", errors.New("not a SHA-256 (64 hex characters)")
		}
		return h, nil
	}
	return proc.FileSHA256(v)
}

// nextSeq returns the seq of the next document of a kind signed by the key
// fp: one more than both the highest seq this store published and the seq of
// the document already at the destination (floor), so a publication from a
// fresh store never goes backwards.
func nextSeq(s *store.Store, kind, fp string, floor int64) (int64, error) {
	seq, err := s.PublishedSeq(kind, fp)
	if err != nil {
		return 0, err
	}
	return max(seq, floor) + 1, nil
}

func stampOf(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.RFC3339) }

// bundleSeq returns the seq of the bundle already at path, signed by pub, or
// 0 when there is none.
func bundleSeq(path string, pub ed25519.PublicKey) (int64, error) {
	if path == "" {
		return 0, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	b, err := tag.ParseBundle(string(data), tag.TrustSet{tag.KeyID(pub): pub})
	if err != nil {
		return 0, fmt.Errorf("%s: %w (move it away to start over)", path, err)
	}
	return b.Seq, nil
}

func (a *App) bundle(args []string) int {
	fs, home := a.flags("bundle")
	keyRef := fs.String("key", "", "org key id, fingerprint or key file that signs the bundle (default: the only key in the store)")
	name := fs.String("name", "", "organisation name shown to verifiers")
	ttl := fs.String("ttl", "30d", "how long the bundle is valid; afterwards its owner keys are no longer trusted")
	next := fs.String("next-update", "7d", "when you will sign the next bundle (at most --ttl)")
	out := fs.String("out", "", "also write the bundle to this file (for example bundle.jws next to your registries)")
	asJSON := a.jsonFlag(fs)
	var owners, approvers, registries multi
	fs.Var(&owners, "owner", "public key file of an owner whose tags machines should trust (repeatable)")
	fs.Var(&approvers, "approver", "approver public key file (from 'keygen --approver') whose approvals machines should accept (repeatable)")
	fs.Var(&registries, "registry", "registry to pull: a URL, a path, or a path relative to where the bundle is served (repeatable)")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.failf("give the owner keys with --owner <public key file>, for example 'agent-tag bundle --owner alice.pub --owner bob.pub'", "bundle takes no arguments; give owner keys with --owner")
		return exitUsage
	}
	now := time.Now()
	val, err := validity(now, *ttl, *next)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	var keys []ed25519.PublicKey
	for _, f := range owners {
		data, err := os.ReadFile(f)
		if err == nil {
			var pub ed25519.PublicKey
			if pub, err = tag.ParsePublicKey(string(data)); err == nil {
				keys = append(keys, pub)
			}
		}
		if err != nil {
			a.errorf("--owner %s: %v", f, err)
			return exitUsage
		}
	}
	var approverKeys []ed25519.PublicKey
	for _, f := range approvers {
		data, err := os.ReadFile(f)
		if err == nil {
			var pub ed25519.PublicKey
			if pub, err = tag.ParseApproverPublicKey(string(data)); err == nil {
				approverKeys = append(approverKeys, pub)
			}
		}
		if err != nil {
			a.errorf("--approver %s: %v", f, err)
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
	pub := priv.Public().(ed25519.PublicKey)
	fp := tag.Fingerprint(pub)
	floor, err := bundleSeq(*out, pub)
	if err == nil {
		val.Seq, err = nextSeq(s, registry.KindBundle, fp, floor)
	}
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	token, err := tag.SignBundleWithApprovers(priv, tag.Bundle{Validity: val, Name: *name, Registries: registries}, keys, approverKeys)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(token+"\n"), 0o644); err != nil { //nolint:gosec // a tag is a signed statement, not a secret; the other accounts of the host read it
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	if err := s.SetPublishedSeq(registry.KindBundle, fp, val.Seq); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if *asJSON {
		return a.printJSON(map[string]any{"token": token, "key": tag.KeyID(pub), "seq": val.Seq, "owner_keys": len(keys), "approver_keys": len(approverKeys), "registries": len(registries), "expires": stampOf(val.ExpiresAt)})
	}
	approverNote := ""
	if len(approverKeys) > 0 {
		approverNote = fmt.Sprintf(", %d approver keys", len(approverKeys))
	}
	fmt.Fprintf(a.Stderr, "%s the trust bundle of org key %s: seq %d, %d owner keys%s, %d registries, expires %s\n",
		a.errStyle().green("signed"), tag.KeyID(pub), val.Seq, len(keys), approverNote, len(registries), stampOf(val.ExpiresAt))
	fmt.Fprintln(a.Stdout, token)
	return exitOK
}

// plural renders a count with its noun: "1 device key", "2 device keys".
func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
