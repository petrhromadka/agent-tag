package managed

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
)

// maxFile caps the size of a managed file that verify reads.
const maxFile = 1 << 20

// SignedDigest is the digest of a settings file that a trusted owner key
// signed (an entry of kind managed in a verified allow-list).
type SignedDigest struct {
	// Name is DigestName(kind, os).
	Name string
	// Hash is "sha256:" and 64 hex characters.
	Hash string
	// Signer is the short id of the key that signed the list, Seq its seq.
	Signer string
	Seq    int64
}

// VerifyOptions select what Verify reads.
type VerifyOptions struct {
	Cat *catalog.Catalog
	// OS is "linux", "macos" or "windows": whose paths to read.
	OS string
	// Root is the directory the paths are below (the staged layout of
	// Stage); "" reads the real file system.
	Root string
	// Agents are the kinds to check. Empty: the agents that are installed,
	// that have a managed file below Root or that a signed digest names.
	Agents []string
	// Installed are the agents found on this machine (by kind), whose
	// managed file must exist.
	Installed map[string]bool
	// Digests are the signed digests of the trusted keys.
	Digests []SignedDigest
	// Getenv expands %VAR% of Windows paths when Root is empty; the default
	// is os.Getenv.
	Getenv func(string) string
}

// Item is the state of one agent's managed file.
type Item struct {
	Agent string `json:"agent"`
	Kind  string `json:"kind"`
	// Status is StatusOK, StatusMissing, StatusWeaker or StatusDrift.
	Status string `json:"status"`
	// Path is the file that was read ("" when none exists), or the file that
	// should exist.
	Path string `json:"path"`
	// Via is "file" or "mdm" (the preferences of an installed profile).
	Via string `json:"via,omitempty"`
	// Problems say what is wrong: what the file lacks, or why it was not read.
	Problems []string `json:"problems,omitempty"`
	// SHA256 is the digest of the file that was read.
	SHA256 string `json:"sha256,omitempty"`
	// Digest says what the file was compared with: "signed by key <id>,
	// seq N", "no signed digest" (content drift is not checked) or "differs
	// from the signed digest".
	Digest string `json:"digest"`
}

// OK reports whether the file is as strong as it must be, and is the file
// that was signed (when a digest is signed).
func (i Item) OK() bool { return i.Status == StatusOK }

// Report is the result of Verify.
type Report struct {
	OS    string `json:"os"`
	Root  string `json:"root,omitempty"`
	Items []Item `json:"items"`
}

// OK reports whether every item is ok. A report with no item is not ok: there
// was nothing to verify.
func (r *Report) OK() bool {
	for _, i := range r.Items {
		if !i.OK() {
			return false
		}
	}
	return len(r.Items) > 0
}

// Worst returns the most serious status of the report: missing, then weaker,
// then drift, else ok.
func (r *Report) Worst() string {
	rank := map[string]int{StatusOK: 0, StatusDrift: 1, StatusWeaker: 2, StatusMissing: 3}
	worst := StatusOK
	for _, i := range r.Items {
		if rank[i.Status] > rank[worst] {
			worst = i.Status
		}
	}
	return worst
}

// Resolve returns the file of a catalog path: below root (the staged
// layout) or, with no root, the real path with %VAR% expanded.
func Resolve(root, p string, getenv func(string) string) string {
	if root != "" {
		return filepath.Join(root, filepath.FromSlash(Stage(p)))
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	return winVar.ReplaceAllStringFunc(p, func(m string) string {
		if v := getenv(strings.Trim(m, "%")); v != "" {
			return v
		}
		return m
	})
}

var winVar = regexp.MustCompile(`%[A-Za-z]+%`)

// Verify reads the deployed managed files of the targeted agents and says
// for each whether it is there, whether it holds all it must (weaker when
// not) and whether it is the file that was signed (drift when not).
func Verify(o VerifyOptions) (*Report, error) {
	osName, err := OSName(o.OS)
	if err != nil {
		return nil, err
	}
	rep := &Report{OS: osName, Root: o.Root}
	explicit := map[string]bool{}
	for _, k := range o.Agents {
		a := o.Cat.Kind(k)
		if a == nil || len(a.Managed) == 0 {
			return nil, fmt.Errorf("%q has no managed settings (one of %s)", k, strings.Join(Agents(o.Cat), ", "))
		}
		explicit[k] = true
	}
	for _, a := range o.Cat.ManagedAgents() {
		settings, ok := a.ManagedSettingsFile(osName)
		if !ok {
			continue
		}
		it := verifyAgent(o, a, osName, settings)
		if len(explicit) > 0 {
			if !explicit[a.Kind] {
				continue
			}
		} else if it.Status == StatusMissing && !o.Installed[a.Kind] && !hasDigest(o.Digests, DigestName(a.Kind, osName)) {
			continue
		}
		rep.Items = append(rep.Items, it)
	}
	return rep, nil
}

func hasDigest(ds []SignedDigest, name string) bool {
	for _, d := range ds {
		if d.Name == name {
			return true
		}
	}
	return false
}

// verifyAgent reads one agent's managed content.
func verifyAgent(o VerifyOptions, a *catalog.Agent, osName string, settings catalog.ManagedFile) Item {
	it := Item{Agent: a.Name, Kind: a.Kind, Digest: "no signed digest: a changed file that keeps every required entry is not detected"}
	it.Path = Resolve(o.Root, settings.Path, o.Getenv)
	it.Via = "file"
	content, err := readFile(it.Path)
	var notRead []string
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		notRead = append(notRead, fmt.Sprintf("%s: %v", it.Path, err))
	}
	if err != nil {
		for _, m := range a.ManagedFor(osName) {
			if m.Role != catalog.ManagedDeployed {
				continue
			}
			p := Resolve(o.Root, m.Path, o.Getenv)
			raw, rerr := readFile(p)
			if rerr != nil {
				if !errors.Is(rerr, os.ErrNotExist) {
					notRead = append(notRead, fmt.Sprintf("%s: %v", p, rerr))
				}
				continue
			}
			decoded, perr := plistValue(raw, m.Key)
			if perr != nil {
				notRead = append(notRead, fmt.Sprintf("%s: %v", p, perr))
				continue
			}
			it.Path, it.Via, content, err = p, "mdm", decoded, nil
			break
		}
	}
	if err != nil {
		it.Status = StatusMissing
		it.Digest = "-"
		it.Problems = append([]string{"no managed settings file at " + it.Path}, notRead...)
		return it
	}
	it.SHA256 = Digest(content)
	it.Problems = Weaknesses(a.Kind, content)
	name := DigestName(a.Kind, osName)
	var signed []SignedDigest
	matched := false
	for _, d := range o.Digests {
		if d.Name == name {
			signed = append(signed, d)
			matched = matched || d.Hash == it.SHA256
		}
	}
	switch {
	case len(signed) == 0:
	case matched:
		for _, d := range signed {
			if d.Hash == it.SHA256 {
				it.Digest = fmt.Sprintf("signed by key %s, seq %d", d.Signer, d.Seq)
			}
		}
	default:
		it.Digest = fmt.Sprintf("differs from the signed digest (key %s, seq %d)", signed[0].Signer, signed[0].Seq)
	}
	switch {
	case len(it.Problems) > 0:
		it.Status = StatusWeaker
	case len(signed) > 0 && !matched:
		it.Status = StatusDrift
		it.Problems = []string{"the file is not the one that was signed, and still holds every required entry: someone changed it, or a newer one was generated and not deployed"}
	default:
		it.Status = StatusOK
	}
	return it
}

// readFile reads a file of at most maxFile bytes.
func readFile(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, fmt.Errorf("larger than %d bytes", maxFile)
	}
	return data, nil
}
