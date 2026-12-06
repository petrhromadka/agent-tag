// Package policy loads the machine policy: an administrator-owned directory
// that, when present, replaces each user's trust decisions. It holds the
// trusted owner keys for the machine, revocation lists distributed by the
// administrator, and policy.json with the rules below.
//
// The location is fixed per operating system and cannot be changed through
// the environment: a user who could point agent-tag at another directory
// could trust their own key.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Build-time hooks for the end-to-end tests only, set with
// -ldflags "-X github.com/petrhromadka/agent-tag/internal/policy.testDir=<dir>"
// (and testInsecure=1 to skip the ownership check on that directory).
// Release builds leave them empty.
var (
	testDir      string
	testInsecure string
)

// FileName is the policy file inside the policy directory.
const FileName = "policy.json"

// Policy is a loaded machine policy.
type Policy struct {
	// Dir is the policy directory.
	Dir string
	// MinVersion refuses tags of an older format version.
	MinVersion int
	// RequireRevocations, when set, makes verification fail unless a
	// verified revocation list of every trusted key, signed no longer than
	// MaxAge ago, is available.
	RequireRevocations *RevocationRequirement
	// LauncherHashes are SHA-256 hashes of agent-tag binaries accepted as
	// genuine launchers besides the running one.
	LauncherHashes []string
	// Registries are the registry and trust bundle sources that
	// 'agent-tag pull' fetches when it is given none.
	Registries []string
	// DefaultTags are the tags 'agent-tag attach' and 'agent-tag wrap' use
	// when they are given none, by agent kind and account.
	DefaultTags []DefaultTag
	// AttachFailClosed makes 'agent-tag attach' report a failure to the
	// agent as one (exit status 2) instead of letting the session go on
	// untagged.
	AttachFailClosed bool
	// Enforce is the least enforcement 'agent-tag watch' and 'agent-tag
	// enforce' apply on this machine: "" (what the command line says),
	// "report" or "stop". A command line cannot lower it.
	Enforce string
	// UntaggedStop puts the agents that run untagged in the scope of
	// enforcement (untagged: stop); they are otherwise never touched.
	UntaggedStop bool
	// ConfigGate is the least the pre-launch configuration gate of 'run',
	// 'wrap' and 'attach' does on this machine: "" (what the command line
	// says), "report" or "refuse". A command line cannot lower it.
	ConfigGate string
}

// DefaultTag is one default_tags entry.
type DefaultTag struct {
	// Kind is the agent kind (claude-code, codex, ...), or "*" for any.
	Kind string `json:"kind"`
	// Users are account entries as in a tag's users binding (uid:, sid:,
	// user:, upn:); empty means any account.
	Users []string `json:"users,omitempty"`
	// Tag is the tag id.
	Tag string `json:"tag"`
}

// DefaultTag returns the tag id of the first default_tags entry for the
// agent kind whose users match the account (matchUser reports whether one
// users entry matches it), or "".
func (p *Policy) DefaultTag(kind string, matchUser func(entry string) bool) string {
	for _, d := range p.DefaultTags {
		if d.Kind != "*" && d.Kind != kind {
			continue
		}
		if len(d.Users) == 0 {
			return d.Tag
		}
		for _, u := range d.Users {
			if matchUser(u) {
				return d.Tag
			}
		}
	}
	return ""
}

// RevocationRequirement is the require_revocations rule.
type RevocationRequirement struct {
	MaxAge time.Duration
}

// file is the JSON form of policy.json.
type file struct {
	V                  int `json:"v"`
	MinVersion         int `json:"min_version,omitempty"`
	RequireRevocations *struct {
		MaxAge string `json:"max_age"`
	} `json:"require_revocations,omitempty"`
	LauncherHashes   []string     `json:"launcher_hashes,omitempty"`
	Registries       []string     `json:"registries,omitempty"`
	DefaultTags      []DefaultTag `json:"default_tags,omitempty"`
	AttachFailClosed bool         `json:"attach_fail_closed,omitempty"`
	Enforce          string       `json:"enforce,omitempty"`
	Untagged         string       `json:"untagged,omitempty"`
	ConfigGate       string       `json:"config_gate,omitempty"`
}

// Dir returns the policy directory of this machine:
//
//	Linux    /etc/agent-tag
//	macOS    /Library/Application Support/agent-tag
//	Windows  <ProgramData known folder>\agent-tag
func Dir() (string, error) {
	if testDir != "" {
		return testDir, nil
	}
	return defaultDir()
}

// Load returns the machine policy, or nil when this machine has none (no
// policy.json in the policy directory). Every file it uses must be owned by
// an administrator and not writable by anyone else; otherwise Load fails, so
// a tampered policy is never silently ignored.
func Load() (*Policy, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, FileName)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := secure(dir); err != nil {
		return nil, fmt.Errorf("machine policy: %w", err)
	}
	if err := secure(path); err != nil {
		return nil, fmt.Errorf("machine policy: %w", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("machine policy: %w", err)
	}
	var f file
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("machine policy %s: %w", path, err)
	}
	if f.V != 1 {
		return nil, fmt.Errorf("machine policy %s: unsupported version %d", path, f.V)
	}
	p := &Policy{Dir: dir, MinVersion: f.MinVersion}
	if f.MinVersion < 0 || f.MinVersion > tag.Version {
		return nil, fmt.Errorf("machine policy %s: min_version must be between 1 and %d", path, tag.Version)
	}
	if r := f.RequireRevocations; r != nil {
		age, err := parseAge(r.MaxAge)
		if err != nil {
			return nil, fmt.Errorf("machine policy %s: require_revocations.max_age: %w", path, err)
		}
		p.RequireRevocations = &RevocationRequirement{MaxAge: age}
	}
	for _, h := range f.LauncherHashes {
		h = strings.ToLower(strings.TrimSpace(h))
		if len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
			return nil, fmt.Errorf("machine policy %s: launcher_hashes entry %q is not a SHA-256", path, h)
		}
		p.LauncherHashes = append(p.LauncherHashes, h)
	}
	if len(f.Registries) > maxRegistries {
		return nil, fmt.Errorf("machine policy %s: more than %d registries", path, maxRegistries)
	}
	for _, r := range f.Registries {
		if !absoluteSource(r) {
			return nil, fmt.Errorf("machine policy %s: registries entry %q must be an http(s) URL or an absolute path", path, r)
		}
		p.Registries = append(p.Registries, r)
	}
	if len(f.DefaultTags) > maxDefaultTags {
		return nil, fmt.Errorf("machine policy %s: more than %d default_tags", path, maxDefaultTags)
	}
	for i, d := range f.DefaultTags {
		if err := checkDefaultTag(d); err != nil {
			return nil, fmt.Errorf("machine policy %s: default_tags entry %d: %w", path, i+1, err)
		}
	}
	p.DefaultTags, p.AttachFailClosed = f.DefaultTags, f.AttachFailClosed
	switch f.Enforce {
	case "", "report", "stop":
		p.Enforce = f.Enforce
	default:
		return nil, fmt.Errorf("machine policy %s: enforce must be \"report\" or \"stop\", not %q", path, f.Enforce)
	}
	switch f.Untagged {
	case "", "ignore":
	case "stop":
		p.UntaggedStop = true
	default:
		return nil, fmt.Errorf("machine policy %s: untagged must be \"ignore\" or \"stop\", not %q", path, f.Untagged)
	}
	switch f.ConfigGate {
	case "", "report", "refuse":
		p.ConfigGate = f.ConfigGate
	default:
		return nil, fmt.Errorf("machine policy %s: config_gate must be \"report\" or \"refuse\", not %q", path, f.ConfigGate)
	}
	return p, nil
}

const (
	maxRegistries  = 256
	maxDefaultTags = 256
)

var kindRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

func checkDefaultTag(d DefaultTag) error {
	if d.Kind != "*" && !kindRe.MatchString(d.Kind) {
		return fmt.Errorf("kind %q is not an agent kind (lowercase letters, digits and '-') or \"*\"", d.Kind)
	}
	if !tag.IsID(d.Tag) {
		return fmt.Errorf("tag %q is not a tag id", d.Tag)
	}
	for _, u := range d.Users {
		kind, v, _ := strings.Cut(u, ":")
		if v == "" || (kind != "uid" && kind != "sid" && kind != "user" && kind != "upn") {
			return fmt.Errorf("users entry %q needs one of the prefixes uid:, sid:, user: or upn: before the value", u)
		}
	}
	return nil
}

// absoluteSource reports whether a registries entry is an http or https URL
// or an absolute path, without control characters.
func absoluteSource(s string) bool {
	if s == "" || len(s) > 2048 || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return false
	}
	l := strings.ToLower(s)
	return strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://") || filepath.IsAbs(s)
}

// Trust loads the machine's trusted owner keys, the public keys in trusted/.
func (p *Policy) Trust() (tag.TrustSet, error) { return p.keys("trusted") }

// ApproverTrust loads the approver keys whose approvals this machine accepts,
// the approver public keys in approvers/.
func (p *Policy) ApproverTrust() (tag.TrustSet, error) {
	set := tag.TrustSet{}
	files, err := p.files("approvers", ".pub")
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		pub, err := tag.ParseApproverPublicKey(string(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if err := set.Add(pub); err != nil {
			return nil, err
		}
	}
	return set, nil
}

// OrgTrust loads the org keys whose trust bundles this machine accepts, the
// public keys in org/.
func (p *Policy) OrgTrust() (tag.TrustSet, error) { return p.keys("org") }

// CacheDir is the machine's cache of pulled registries, written by
// 'agent-tag pull --machine'.
func (p *Policy) CacheDir() string { return filepath.Join(p.Dir, "registries") }

// Check fails unless path is administrator-owned and writable by nobody
// else, as every file the policy uses must be.
func (p *Policy) Check(path string) error {
	if err := secure(path); err != nil {
		return fmt.Errorf("machine policy: %w", err)
	}
	return nil
}

// CheckFile fails unless path is administrator-owned and writable by nobody
// else: the check every file of the machine policy directory must pass, for
// a file that is read without a loaded Policy (the hook policy).
func CheckFile(path string) error {
	if err := secure(path); err != nil {
		return fmt.Errorf("machine policy: %w", err)
	}
	return nil
}

func (p *Policy) keys(sub string) (tag.TrustSet, error) {
	set := tag.TrustSet{}
	files, err := p.files(sub, ".pub")
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		pub, err := tag.ParsePublicKey(string(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if err := set.Add(pub); err != nil {
			return nil, err
		}
	}
	return set, nil
}

// RevocationFiles returns the revocation lists in revocations/.
func (p *Policy) RevocationFiles() ([]string, error) {
	return p.files("revocations", ".rl")
}

// StatusListFiles returns the status lists in statuslists/.
func (p *Policy) StatusListFiles() ([]string, error) {
	return p.files("statuslists", ".sl")
}

// files lists the files with suffix in a subdirectory, checking that the
// subdirectory and every file are administrator-owned. A missing
// subdirectory is empty.
func (p *Policy) files(sub, suffix string) ([]string, error) {
	dir := filepath.Join(p.Dir, sub)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := secure(dir); err != nil {
		return nil, fmt.Errorf("machine policy: %w", err)
	}
	var out []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), suffix) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if err := secure(path); err != nil {
			return nil, fmt.Errorf("machine policy: %w", err)
		}
		out = append(out, path)
	}
	return out, nil
}

func secure(path string) error {
	if testInsecure == "1" && testDir != "" {
		return nil
	}
	return checkSecure(path)
}

// parseAge accepts Go durations plus a "d" (days) suffix such as "7d".
func parseAge(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

func defaultDir() (string, error) {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/agent-tag", nil
	case "windows":
		base, err := programData()
		if err != nil {
			return "", err
		}
		return filepath.Join(base, "agent-tag"), nil
	default:
		return "/etc/agent-tag", nil
	}
}
