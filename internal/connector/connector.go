// Package connector moves data between 'agent-tag reconcile' and the
// products around it: sources pull process telemetry from an EDR or SIEM API
// (or a local result log) for a time window, targets push the verdicts back
// where the detection rules read them. The vendor connectors live in the
// subpackages; this package holds what they share: the configuration file,
// secrets and their redaction, an HTTP client with rate-limit back-off and
// token refresh, checkpoints with an event spool, and the runner that pulls
// every source and pushes every target. See docs/connectors.md.
package connector

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Window is the half-open time range [From, To) of telemetry records a pull
// asks for, by the time the product recorded them (Defender Timestamp,
// Elastic @timestamp, Falcon @timestamp, Wazuh timestamp, osquery unixTime).
type Window struct {
	From, To time.Time
}

func (w Window) String() string {
	return telemetry.FormatTime(w.From) + " .. " + telemetry.FormatTime(w.To)
}

// Sink receives what a source pulls.
type Sink interface {
	// Event delivers one normalized process event.
	Event(e telemetry.ProcessEvent) error
	// Through records that every record of the window before t has been
	// delivered, so the checkpoint may move to t even if a later part of
	// the window fails. A source that pulls in chronological slices calls it
	// after each slice; the runner calls it with the window's end when Pull
	// returns nil.
	Through(t time.Time)
}

// Fingerprinter is implemented by sources whose effective query is not all
// in their configuration: a query file, or a query built into agent-tag (the
// shipped export query, the agent catalog). A changed fingerprint starts
// the source's checkpoint over, like a changed configuration, because the
// spool holds records the old query selected.
type Fingerprinter interface {
	Fingerprint() string
}

// Source pulls process telemetry.
type Source interface {
	// Pull delivers the process events recorded in the window. It returns an
	// error when it could not read the whole window; what it delivered up
	// to its last Through is kept.
	Pull(ctx context.Context, w Window, sink Sink) error
}

// InventorySource pulls the inventory of AI agents an EDR knows (Microsoft
// Defender's AgentsInfo): a snapshot of what is installed now, not a window
// of events, so it has no checkpoint and no spool; every run asks again.
type InventorySource interface {
	// PullInventory delivers every current profile it could read. It returns
	// an error when it could not read all of them; what it delivered up to
	// then is a partial inventory, so the caller must not push verdicts that
	// rest on it.
	PullInventory(ctx context.Context, emit func(telemetry.InventoryAgent) error) error
}

// Target receives the verdicts of a reconcile run.
type Target interface {
	Push(ctx context.Context, v *Verdicts) error
}

// Verdicts is what a run pushes.
type Verdicts struct {
	// Report is the reconcile report: Processes are the rows of the lookup.
	Report *reconcile.Report
	// CSV is the lookup table, exactly as 'reconcile --format csv' writes it.
	CSV []byte
	// RunID identifies the run, for targets that replace their content in
	// steps (write the new rows, then remove rows of other runs).
	RunID string
	// Time is when the run started.
	Time time.Time
}

// NewVerdicts prepares a report for pushing.
func NewVerdicts(rep *reconcile.Report, at time.Time) (*Verdicts, error) {
	var b bytes.Buffer
	if err := rep.WriteCSV(&b); err != nil {
		return nil, err
	}
	// The time orders the runs for a reader; the random part makes the id
	// unique even for two runs in the same second (a timer run and a manual
	// one), so neither keeps rows of the other.
	var nonce [6]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	runID := at.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(nonce[:])
	return &Verdicts{Report: rep, CSV: b.Bytes(), RunID: runID, Time: at}, nil
}

// Env is what a connector factory gets besides its configuration.
type Env struct {
	// Name is the connector's name in the configuration file.
	Name string
	// Dir is the directory of the configuration file; relative paths in it
	// are relative to Dir.
	Dir       string
	UserAgent string
	Redactor  *Redactor
	// Logf reports progress and retries; its output is redacted.
	Logf func(format string, args ...any)
	// Now is the clock.
	Now func() time.Time
	// Sleep waits between retries; tests replace it.
	Sleep func(ctx context.Context, d time.Duration) error
	// Transport replaces the HTTP transport (tests); nil is the default.
	Transport http.RoundTripper
}

// Secret resolves a secret reference of the configuration and registers its
// value with the redactor. field names the configuration member for errors.
func (e *Env) Secret(ref SecretRef, field string) (Secret, error) {
	s, err := ResolveSecret(ref, e.Dir)
	if err != nil {
		return Secret{}, fmt.Errorf("%s: %s: %w", e.Name, field, err)
	}
	e.Redactor.Add(s.Reveal())
	return s, nil
}

// Path resolves a path of the configuration.
func (e *Env) Path(p string) string { return resolvePath(e.Dir, p) }

// Client returns an HTTP client for the connector.
func (e *Env) Client(t TLS) (*Client, error) {
	c, err := NewClient(t, e.Dir, e.Transport)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", e.Name, err)
	}
	c.UserAgent, c.Redactor = e.UserAgent, e.Redactor
	if e.Sleep != nil {
		c.Sleep = e.Sleep
	}
	name := e.Name
	if e.Logf != nil {
		c.Logf = func(format string, args ...any) { e.Logf(name+": "+format, args...) }
	}
	return c, nil
}

// Clock returns the current time from Now.
func (e *Env) Clock() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Log reports progress through Logf.
func (e *Env) Log(format string, args ...any) {
	if e.Logf != nil {
		e.Logf(e.Name+": "+format, args...)
	}
}

// SourceFactory builds a source from its configuration (the JSON object of
// the source, "type" included).
type SourceFactory func(raw json.RawMessage, env *Env) (Source, error)

// InventoryFactory builds an inventory source from its configuration.
type InventoryFactory func(raw json.RawMessage, env *Env) (InventorySource, error)

// TargetFactory builds a target from its configuration.
type TargetFactory func(raw json.RawMessage, env *Env) (Target, error)

// Registry maps connector types to factories.
type Registry struct {
	Sources map[string]SourceFactory
	// Inventories are the sources of an inventory; they are named in
	// "sources" of the configuration file like the others.
	Inventories map[string]InventoryFactory
	Targets     map[string]TargetFactory
}

// Decode reads a connector's configuration into v, refusing unknown
// members, so a misspelt option is an error rather than a silent default.
// The "type" member is skipped.
func Decode(raw json.RawMessage, v any) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	delete(m, "type")
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// ConfigVersion is the version of the connector configuration format.
const ConfigVersion = 1

// File is a connector configuration file: named sources and targets, each a
// JSON object with a "type" and the options of that type.
type File struct {
	V       int                        `json:"v"`
	Comment string                     `json:"_comment,omitempty"`
	Sources map[string]json.RawMessage `json:"sources"`
	Targets map[string]json.RawMessage `json:"targets"`

	path string
}

// Load reads a configuration file.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	var f File
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if f.V != ConfigVersion {
		return nil, fmt.Errorf("%s: unsupported version %d (want \"v\": %d)", path, f.V, ConfigVersion)
	}
	// A source's name names its state files, and macOS and Windows file
	// names ignore case.
	names := make([]string, 0, len(f.Sources))
	for name := range f.Sources {
		names = append(names, name)
	}
	sort.Strings(names)
	folded := map[string]string{}
	for _, name := range names {
		if other, dup := folded[strings.ToLower(name)]; dup {
			return nil, fmt.Errorf("%s: sources %q and %q differ only in case; rename one (their state files would be the same on macOS and Windows)", path, other, name)
		}
		folded[strings.ToLower(name)] = name
	}
	f.path = path
	return &f, nil
}

// Dir is the directory of the file.
func (f *File) Dir() string {
	if abs, err := filepath.Abs(f.path); err == nil {
		return filepath.Dir(abs)
	}
	return filepath.Dir(f.path)
}

// NamedSource is a configured source: of process events (Source) or of an
// inventory (Inventory); exactly one is set.
type NamedSource struct {
	Name, Type string
	// Hash identifies the configuration, so a changed query or endpoint
	// starts a new checkpoint.
	Hash      string
	Source    Source
	Inventory InventorySource
}

// NamedTarget is a configured target.
type NamedTarget struct {
	Name, Type string
	Target     Target
}

func typeOf(raw json.RawMessage) (string, error) {
	var t struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		return "", err
	}
	if t.Type == "" {
		return "", errors.New(`no "type"`)
	}
	return t.Type, nil
}

func hashOf(raw json.RawMessage) string {
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		b.Reset()
		b.Write(raw)
	}
	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:8])
}

// Source builds the source of the given name.
func (f *File) Source(name string, reg Registry, env Env) (NamedSource, error) {
	raw, ok := f.Sources[name]
	if !ok {
		return NamedSource{}, fmt.Errorf("no source %q in %s (sources: %s)", name, f.path, keys(f.Sources))
	}
	typ, err := typeOf(raw)
	if err != nil {
		return NamedSource{}, fmt.Errorf("source %q: %w", name, err)
	}
	env.Name, env.Dir = name, f.Dir()
	if mk := reg.Inventories[typ]; mk != nil {
		inv, err := mk(raw, &env)
		if err != nil {
			return NamedSource{}, prefixed("source "+name, err)
		}
		return NamedSource{Name: name, Type: typ, Hash: hashOf(raw), Inventory: inv}, nil
	}
	mk := reg.Sources[typ]
	if mk == nil {
		types := map[string]bool{}
		for t := range reg.Sources {
			types[t] = true
		}
		for t := range reg.Inventories {
			types[t] = true
		}
		return NamedSource{}, fmt.Errorf("source %q: unknown type %q (types: %s)", name, typ, keys(types))
	}
	s, err := mk(raw, &env)
	if err != nil {
		return NamedSource{}, prefixed("source "+name, err)
	}
	hash := hashOf(raw)
	if fp, ok := s.(Fingerprinter); ok {
		sum := sha256.Sum256([]byte(hash + "\n" + fp.Fingerprint()))
		hash = hex.EncodeToString(sum[:8])
	}
	return NamedSource{Name: name, Type: typ, Hash: hash, Source: s}, nil
}

// Target builds the target of the given name.
func (f *File) Target(name string, reg Registry, env Env) (NamedTarget, error) {
	raw, ok := f.Targets[name]
	if !ok {
		return NamedTarget{}, fmt.Errorf("no target %q in %s (targets: %s)", name, f.path, keys(f.Targets))
	}
	typ, err := typeOf(raw)
	if err != nil {
		return NamedTarget{}, fmt.Errorf("target %q: %w", name, err)
	}
	mk := reg.Targets[typ]
	if mk == nil {
		return NamedTarget{}, fmt.Errorf("target %q: unknown type %q (types: %s)", name, typ, keys(reg.Targets))
	}
	env.Name, env.Dir = name, f.Dir()
	t, err := mk(raw, &env)
	if err != nil {
		return NamedTarget{}, prefixed("target "+name, err)
	}
	return NamedTarget{Name: name, Type: typ, Target: t}, nil
}

// Describe returns the text of a connector's error for a line that already
// names the connector ("source <name>: ..."): the name prefixes that the
// layers of the connector added are dropped, so the name appears once.
func Describe(name string, err error) string {
	s := err.Error()
	p := name + ": "
	for strings.HasPrefix(s, p) {
		s = s[len(p):]
	}
	return strings.ReplaceAll(s, ": "+p, ": ")
}

// prefixed adds what to an error unless the error already starts with the
// connector's name (Env.Secret and Env.Client name it).
func prefixed(what string, err error) error {
	name := what[strings.IndexByte(what, ' ')+1:]
	if strings.HasPrefix(err.Error(), name+":") {
		return fmt.Errorf("%s %w", what[:strings.IndexByte(what, ' ')], err)
	}
	return fmt.Errorf("%s: %w", what, err)
}

func keys[V any](m map[string]V) string {
	if len(m) == 0 {
		return "none"
	}
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return strings.Join(ks, ", ")
}
