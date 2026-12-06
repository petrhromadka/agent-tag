package evidence

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/petrhromadka/agent-tag/internal/chain"
)

// Check is one thing Verify checked.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// LogResult is the outcome for one log of the bundle.
type LogResult struct {
	Name   string        `json:"name"`
	Status string        `json:"status"`
	Chain  *chain.Result `json:"chain,omitempty"`
}

// Report is the outcome of Verify.
type Report struct {
	Manifest *Manifest   `json:"manifest,omitempty"`
	Signer   string      `json:"signer,omitempty"`
	Role     string      `json:"role,omitempty"`
	Pinned   bool        `json:"pinned"`
	Checks   []Check     `json:"checks"`
	Logs     []LogResult `json:"logs"`
	// Notes are things to know that are not failures.
	Notes []string `json:"notes,omitempty"`
}

// OK reports whether every check passed.
func (r *Report) OK() bool {
	for _, c := range r.Checks {
		if !c.OK {
			return false
		}
	}
	return len(r.Checks) > 0
}

func (r *Report) add(name string, ok bool, format string, args ...any) {
	r.Checks = append(r.Checks, Check{Name: name, OK: ok, Detail: fmt.Sprintf(format, args...)})
}

// VerifyOptions say what a bundle is checked against, besides itself.
type VerifyOptions struct {
	// Pins are key fingerprints; when given, the manifest must be signed by
	// one of them. Without a pin the signer is only what the bundle says it
	// is, and the report says so.
	Pins []string
	// Keys are public keys, besides the manifest's signer, whose checkpoint
	// signatures are accepted.
	Keys []ed25519.PublicKey
}

// Verify checks the bundle in dir, offline: the manifest's signature, that the
// files are exactly the ones the manifest lists with the digests it lists,
// and the chain and checkpoints of every log in it. Only an error reading the
// bundle at all is returned as an error; everything it finds wrong is a failed
// Check.
func Verify(dir string, o VerifyOptions) (*Report, error) {
	rep := &Report{Checks: []Check{}, Logs: []LogResult{}}
	m, err := Read(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%s has no %s: it is not an evidence bundle", dir, ManifestName)
		}
		return nil, err
	}
	rep.Manifest, rep.Signer, rep.Role = &m, m.Signer.Key, m.Signer.Role
	if err := m.VerifySignature(); err != nil {
		rep.add("manifest signature", false, "%v", err)
		return rep, nil
	}
	rep.add("manifest signature", true, "signed by the %s key %s", m.Signer.Role, m.Signer.Key)
	if len(o.Pins) > 0 {
		rep.Pinned = slices.Contains(o.Pins, m.Signer.Key)
		if rep.Pinned {
			rep.add("signer pinned", true, "the signer is the key you named")
		} else {
			rep.add("signer pinned", false, "the manifest is signed by %s, not by the key you named (%v)", m.Signer.Key, o.Pins)
		}
	} else {
		rep.Notes = append(rep.Notes, "the signer is the key the bundle itself carries; name the key you expect with --signer <fingerprint> to rule out a bundle re-signed by somebody else")
	}

	checkFiles(rep, dir, m)
	pub, _ := m.PublicKey()
	trusted := map[string]ed25519.PublicKey{m.Signer.Key: pub}
	for _, k := range o.Keys {
		trusted[fingerprint(k)] = k
	}
	for _, l := range m.Logs {
		rep.Logs = append(rep.Logs, checkLog(rep, dir, l, trusted))
	}
	return rep, nil
}

func checkFiles(rep *Report, dir string, m Manifest) {
	have, err := FilesOf(dir)
	if err != nil {
		rep.add("files", false, "%v", err)
		return
	}
	listed := map[string]File{}
	for _, f := range m.Files {
		if !safeRel(f.Path) {
			rep.add("files", false, "the manifest lists %q, which is not a path inside the bundle", f.Path)
			return
		}
		listed[f.Path] = f
	}
	bad := 0
	for _, f := range have {
		l, ok := listed[f.Path]
		switch {
		case !ok:
			rep.add("file "+f.Path, false, "the file is in the bundle but not in the manifest")
			bad++
		case l.SHA256 != f.SHA256 || l.Bytes != f.Bytes:
			rep.add("file "+f.Path, false, "the file does not match the manifest (changed after it was signed): sha256 %s, manifest %s", short(f.SHA256), short(l.SHA256))
			bad++
		}
		delete(listed, f.Path)
	}
	for p := range listed {
		rep.add("file "+p, false, "the manifest lists the file but the bundle does not have it")
		bad++
	}
	if bad == 0 {
		rep.add("files", true, "%d files match the manifest's SHA-256 digests", len(have))
	}
}

func checkLog(rep *Report, dir string, l Log, trusted map[string]ed25519.PublicKey) LogResult {
	out := LogResult{Name: l.Name, Status: "broken"}
	name := "log " + l.Name
	if !safeRel(l.File) || (l.Checkpoints != "" && !safeRel(l.Checkpoints)) {
		rep.add(name, false, "the manifest names a path outside the bundle")
		return out
	}
	o := chain.VerifyOptions{Name: l.Name, Trusted: trusted}
	if l.Checkpoints != "" {
		o.Checkpoints = []string{filepath.Join(dir, filepath.FromSlash(l.Checkpoints))}
	}
	if l.Anchor != nil {
		o.Anchor = &chain.State{Seq: l.Anchor.Seq, Head: l.Anchor.Head}
	}
	res, err := chain.Verify([]string{filepath.Join(dir, filepath.FromSlash(l.File))}, o)
	if err != nil {
		rep.add(name, false, "%v", err)
		return out
	}
	out.Chain = res
	out.Status = res.Status()
	if len(res.Breaks) > 0 {
		rep.add(name, false, "%d break(s); first: %s", len(res.Breaks), res.Breaks[0])
		return out
	}
	// The manifest's summary of the log must be the log's.
	switch {
	case res.Records != l.Records || res.Chained != l.Chained:
		rep.add(name, false, "the log has %d records (%d chained), the manifest says %d (%d)", res.Records, res.Chained, l.Records, l.Chained)
	case res.FirstSeq != l.FirstSeq || res.LastSeq != l.LastSeq || res.Head != l.Head:
		rep.add(name, false, "the log runs seq %d..%d ending in %s, the manifest says %d..%d ending in %s",
			res.FirstSeq, res.LastSeq, short(res.Head), l.FirstSeq, l.LastSeq, short(l.Head))
	default:
		detail := fmt.Sprintf("%d records, %s", res.Records, res.Status())
		if res.Chained > 0 {
			detail += fmt.Sprintf(", seq %d..%d, %d checkpoints", res.FirstSeq, res.LastSeq, res.Checkpoints)
			if res.Unattested > 0 {
				detail += fmt.Sprintf(", %d records after the last checkpoint are not attested", res.Unattested)
			}
		}
		rep.add(name, true, "%s", detail)
	}
	return out
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
