package evidence

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

func fingerprint(k ed25519.PublicKey) string { return tag.Fingerprint(k) }

// Source is a log to export: its name ("launches", "actions" or "gateway")
// and the path of the current file; rotated files next to it are included.
type Source struct {
	Name string
	Path string
}

// ExportOptions say what a bundle holds.
type ExportOptions struct {
	Out    string
	Logs   []Source
	Since  time.Time // zero: from the first record
	Until  time.Time // zero: to the last record
	Signer chain.Signer
	// Trusted are the keys the source logs' checkpoints must be signed by (a
	// source whose checkpoints are signed by another key is refused); nil
	// accepts any key whose signature holds.
	Trusted map[string]ed25519.PublicKey
	// AllowBroken exports a log whose chain does not verify, and says so in
	// the manifest, instead of refusing.
	AllowBroken bool
	Host, Tool  string
	Now         time.Time
	// Extra adds files to the bundle (reconcile output, tags, keys) given the
	// directory and the segments written for each log; it returns the ids of
	// the tags it added and those it could not find, and notes for the
	// manifest.
	Extra func(dir string, segments map[string]string) (tags, missing, notes []string, err error)
}

// ErrBroken reports a source log whose chain does not verify.
var ErrBroken = errors.New("the log is broken")

// Export writes a bundle of the window into Out, which must not exist or be
// empty, and returns its manifest.
func Export(o ExportOptions) (*Manifest, error) {
	if err := prepare(o.Out); err != nil {
		return nil, err
	}
	m := &Manifest{V: Version, Kind: Kind, Created: o.Now.UTC().Format(time.RFC3339), Host: o.Host, Tool: o.Tool, Logs: []Log{}, Tags: []string{}}
	if !o.Since.IsZero() {
		m.Since = o.Since.UTC().Format(time.RFC3339Nano)
	}
	if !o.Until.IsZero() {
		m.Until = o.Until.UTC().Format(time.RFC3339Nano)
	}
	segments := map[string]string{}
	for _, src := range o.Logs {
		files := chain.Discover(src.Path)
		if len(files) == 0 {
			m.Notes = append(m.Notes, fmt.Sprintf("no %s log at %s", src.Name, src.Path))
			continue
		}
		l, seg, err := exportLog(o, src, files)
		if err != nil {
			return nil, fmt.Errorf("%s log: %w", src.Name, err)
		}
		if l == nil {
			m.Notes = append(m.Notes, fmt.Sprintf("the %s log has no record in the window", src.Name))
			continue
		}
		if l.Status == "broken" {
			m.Notes = append(m.Notes, fmt.Sprintf("the %s log does not verify (exported with --allow-broken): run 'agent-tag audit verify' on it", src.Name))
		}
		m.Logs = append(m.Logs, *l)
		segments[src.Name] = seg
	}
	if o.Extra != nil {
		tags, missing, notes, err := o.Extra(o.Out, segments)
		if err != nil {
			return nil, err
		}
		m.Tags, m.TagsMissing = append(m.Tags, tags...), missing
		m.Notes = append(m.Notes, notes...)
	}
	sort.Strings(m.Tags)
	files, err := FilesOf(o.Out)
	if err != nil {
		return nil, err
	}
	m.Files = files
	if err := m.Sign(o.Signer); err != nil {
		return nil, err
	}
	return m, m.Write(o.Out)
}

// prepare creates the output directory, which must not hold anything yet.
func prepare(dir string) error {
	if dir == "" {
		return errors.New("no output directory")
	}
	entries, err := os.ReadDir(dir)
	switch {
	case err == nil && len(entries) > 0:
		return fmt.Errorf("%s is not empty: a bundle goes into a new directory", dir)
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return err
	}
	return os.MkdirAll(dir, 0o700)
}

type line struct {
	text []byte
	f    chain.Fields
	at   time.Time
	ok   bool // the line has a time
}

func exportLog(o ExportOptions, src Source, files []string) (*Log, string, error) {
	cpFile := chain.CheckpointPath(src.Path)
	vo := chain.VerifyOptions{Name: src.Name, Trusted: o.Trusted}
	if _, err := os.Stat(cpFile); err == nil {
		vo.Checkpoints = []string{cpFile}
	}
	whole, err := chain.Verify(files, vo)
	if err != nil {
		return nil, "", err
	}
	status := whole.Status()
	if status == "broken" && !o.AllowBroken {
		return nil, "", fmt.Errorf("%w: %s (run 'agent-tag audit verify %s'; --allow-broken exports it anyway, marked as broken)", ErrBroken, whole.Breaks[0], src.Path)
	}
	all, err := readLines(files)
	if err != nil {
		return nil, "", err
	}
	lo, hi := window(all, o.Since, o.Until)
	if lo < 0 {
		return nil, "", nil
	}
	// A checkpoint that follows the last record of the window belongs to it.
	for hi+1 < len(all) && all[hi+1].f.Event == chain.EventCheckpoint && chain.IsCheckpoint(all[hi+1].text) {
		hi++
	}
	seg := all[lo : hi+1]

	rel := "logs/" + src.Name + ".jsonl"
	var buf bytes.Buffer
	for _, ln := range seg {
		buf.Write(ln.text)
		buf.WriteByte('\n')
	}
	if err := writeBundleFile(o.Out, rel, buf.Bytes()); err != nil {
		return nil, "", err
	}
	l := &Log{Name: src.Name, File: rel, Status: status}
	var anchor *chain.State
	for _, ln := range seg {
		if ln.f.Chained() {
			anchor = &chain.State{Seq: ln.f.Seq - 1, Head: ln.f.Prev}
			l.Anchor = &Anchor{Seq: anchor.Seq, Head: anchor.Head}
			break
		}
	}
	// Checkpoints of the checkpoints file that cover records of the segment.
	if len(vo.Checkpoints) > 0 && anchor != nil {
		cprel := "checkpoints/" + src.Name + ".jsonl"
		data, err := selectCheckpoints(cpFile, anchor.Seq+1, seg[len(seg)-1].f.Seq)
		if err != nil {
			return nil, "", err
		}
		if len(data) > 0 {
			if err := writeBundleFile(o.Out, cprel, data); err != nil {
				return nil, "", err
			}
			l.Checkpoints = cprel
		}
	}
	vo2 := chain.VerifyOptions{Name: src.Name, Trusted: o.Trusted, Anchor: anchor}
	if l.Checkpoints != "" {
		vo2.Checkpoints = []string{filepath.Join(o.Out, filepath.FromSlash(l.Checkpoints))}
	}
	res, err := chain.Verify([]string{filepath.Join(o.Out, filepath.FromSlash(rel))}, vo2)
	if err != nil {
		return nil, "", err
	}
	l.Records, l.Chained, l.FirstSeq, l.LastSeq, l.Head = res.Records, res.Chained, res.FirstSeq, res.LastSeq, res.Head
	if len(res.Breaks) > 0 && status != "broken" {
		return nil, "", fmt.Errorf("the segment does not verify after it was cut out: %s", res.Breaks[0])
	}
	for _, ln := range seg {
		if ln.ok {
			if l.First == "" {
				l.First = ln.at.UTC().Format(time.RFC3339Nano)
			}
			l.Last = ln.at.UTC().Format(time.RFC3339Nano)
		}
	}
	return l, filepath.Join(o.Out, filepath.FromSlash(rel)), nil
}

// readLines reads every line of the files in order.
func readLines(files []string) ([]line, error) {
	var out []line
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		for _, raw := range bytes.Split(data, []byte("\n")) {
			raw = bytes.TrimRight(raw, "\r")
			if len(bytes.TrimSpace(raw)) == 0 {
				continue
			}
			ln := line{text: raw}
			ln.f, _ = chain.ParseFields(raw)
			if t, err := time.Parse(time.RFC3339Nano, ln.f.Time); err == nil {
				ln.at, ln.ok = t, true
			}
			out = append(out, ln)
		}
	}
	return out, nil
}

// window returns the index range of the lines whose time is in [since,
// until]; -1 when there is none. The range is contiguous, so the chain of
// the segment is.
func window(all []line, since, until time.Time) (lo, hi int) {
	lo, hi = -1, -1
	for i, ln := range all {
		if !ln.ok {
			continue
		}
		if !since.IsZero() && ln.at.Before(since) {
			continue
		}
		if !until.IsZero() && ln.at.After(until) {
			continue
		}
		if lo < 0 {
			lo = i
		}
		hi = i
	}
	if lo < 0 && since.IsZero() && until.IsZero() && len(all) > 0 {
		return 0, len(all) - 1
	}
	return lo, hi
}

// selectCheckpoints returns the lines of the checkpoints file that cover a
// record between first and last.
func selectCheckpoints(path string, first, last uint64) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	seen := map[uint64]bool{}
	for _, raw := range bytes.Split(data, []byte("\n")) {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 {
			continue
		}
		c, err := chain.ParseCheckpoint(raw)
		if err != nil || c.Covers < first || c.Covers > last || seen[c.Covers] {
			continue
		}
		seen[c.Covers] = true
		out.Write(raw)
		out.WriteByte('\n')
	}
	return out.Bytes(), nil
}

// WriteFile writes a file of the bundle at the slash path rel, creating the
// directories it needs.
func WriteFile(dir, rel string, data []byte) error { return writeBundleFile(dir, rel, data) }

func writeBundleFile(dir, rel string, data []byte) error {
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}
