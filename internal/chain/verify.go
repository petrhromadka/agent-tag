package chain

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"time"
)

// Kinds of Finding. A break is evidence that the log is not what its writer
// wrote (or that a rotated file is missing); a note is something to know.
const (
	KindBrokenLink    = "broken-link"         // a record's prev does not match the line before it: the line before was changed
	KindMissing       = "missing"             // seq jumps: records were deleted (or a rotated file is missing)
	KindReordered     = "reordered"           // records are not in the order they were written
	KindDuplicate     = "duplicate"           // a record appears twice
	KindUnchained     = "unchained-record"    // a record without seq and prev after chained ones
	KindUnparseable   = "unparseable"         // a line inside the chain that is not a record
	KindTruncated     = "truncated"           // the log ends before a record a checkpoint covers
	KindCheckpoint    = "checkpoint-mismatch" // a checkpoint signed another hash than the record has
	KindInvalidCP     = "checkpoint-invalid"  // a checkpoint that is malformed or whose signature does not verify
	KindWrongSigner   = "wrong-signer"        // a checkpoint signed by a key that is not trusted
	KindAnchor        = "anchor-mismatch"     // the chain does not continue from where the manifest says it starts
	KindUnattested    = "unattested-tail"     // records after the last checkpoint
	KindStartsLate    = "starts-late"         // the first record is not number 1: earlier files are not among those given
	KindUnchainedLog  = "unchained"           // records written before the chain existed
	KindNoCheckpoints = "no-checkpoints"      // a chain with no checkpoint at all
	KindNoCheckFile   = "no-checkpoint-file"  // no separate checkpoints file was found
	KindSignerUnknown = "signer-unchecked"    // checkpoint signatures are valid but no trusted key was given to compare
	KindSignerChanged = "signer-changed"      // checkpoints of one log signed by more than one key
)

// Finding is one thing Verify found, and where.
type Finding struct {
	Kind   string `json:"kind"`
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Seq    uint64 `json:"seq,omitempty"`
	Detail string `json:"detail"`
}

// String renders a finding on one line.
func (f Finding) String() string {
	loc := ""
	if f.File != "" {
		loc = f.File
		if f.Line > 0 {
			loc += ":" + strconv.Itoa(f.Line)
		}
		loc += ": "
	}
	seq := ""
	if f.Seq > 0 {
		seq = "seq " + strconv.FormatUint(f.Seq, 10) + ": "
	}
	return loc + seq + f.Kind + ": " + f.Detail
}

// FileResult is what Verify found in one file.
type FileResult struct {
	Path       string `json:"path"`
	Records    int    `json:"records"`
	Unchained  int    `json:"unchained,omitempty"`
	Checkpoint int    `json:"checkpoints,omitempty"`
	FirstSeq   uint64 `json:"first_seq,omitempty"`
	LastSeq    uint64 `json:"last_seq,omitempty"`
}

// Result is the outcome of Verify.
type Result struct {
	Files []FileResult `json:"files"`
	// Records counts every line (checkpoints included); Chained those with a
	// seq; Unchained those without (written before the chain).
	Records   int `json:"records"`
	Chained   int `json:"chained"`
	Unchained int `json:"unchained"`
	// FirstSeq, LastSeq and Head describe the chain's end.
	FirstSeq uint64 `json:"first_seq,omitempty"`
	LastSeq  uint64 `json:"last_seq,omitempty"`
	Head     string `json:"head,omitempty"`
	// Anchor is the hash the first chained record named as its predecessor.
	Anchor string `json:"anchor,omitempty"`
	// Checkpoints counts the distinct valid checkpoints; AttestedSeq is the
	// highest record number one covers; Unattested counts the records after it.
	Checkpoints int    `json:"checkpoints"`
	AttestedSeq uint64 `json:"attested_seq,omitempty"`
	// AttestedAt is the signing time of the checkpoint that covers AttestedSeq (RFC 3339).
	AttestedAt string `json:"attested_at,omitempty"`
	Unattested int    `json:"unattested"`
	// Signers are the fingerprints of the keys that signed checkpoints.
	Signers []string  `json:"signers,omitempty"`
	Breaks  []Finding `json:"breaks"`
	Notes   []Finding `json:"notes"`
}

// Status says in one word what the log is: "intact", "broken", or "unchained"
// (no record carries a chain: written before the chain, which is not an error).
func (r *Result) Status() string {
	switch {
	case len(r.Breaks) > 0:
		return "broken"
	case r.Chained == 0:
		return "unchained"
	}
	return "intact"
}

// VerifyOptions say what a log is checked against.
type VerifyOptions struct {
	// Checkpoints are the files of separate checkpoint copies.
	Checkpoints []string
	// Name, when set, is the log's name checkpoints must carry.
	Name string
	// Trusted maps a key fingerprint to the key. A checkpoint signed by any
	// other key is a wrong signer. nil checks the signatures only.
	Trusted map[string]ed25519.PublicKey
	// Pins are key fingerprints that are trusted without the key at hand:
	// the checkpoint carries its public key, and a key that has the
	// fingerprint is the key.
	Pins []string
	// Anchor, when set, is the state the first record must continue from (a
	// segment of a log, as an evidence bundle holds).
	Anchor *State
}

// Discover returns the files of the log at path in the order they were
// written: the rotated files path.N (the highest N is the oldest), then path.
// Files that do not exist are left out.
func Discover(path string) []string {
	var out []string
	for n := 99; n >= 1; n-- {
		p := path + "." + strconv.Itoa(n)
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	if _, err := os.Stat(path); err == nil {
		out = append(out, path)
	}
	return out
}

type entry struct {
	file    int
	line    int
	f       Fields
	parsed  bool
	sum     [sha256.Size]byte
	cp      *Checkpoint
	cpErr   error
	hasHash bool
}

func (e *entry) hash() string { return hex.EncodeToString(e.sum[:]) }

// Verify checks the chain of the log in files (oldest first) and its
// checkpoints. It reads every file once and never modifies one. The error is
// for files that cannot be read; everything else is in the Result.
func Verify(files []string, o VerifyOptions) (*Result, error) {
	res := &Result{Files: make([]FileResult, len(files)), Breaks: []Finding{}, Notes: []Finding{}}
	var entries []entry
	for i, p := range files {
		res.Files[i].Path = p
		if err := readEntries(p, i, &entries); err != nil {
			return nil, err
		}
	}
	for i := range entries {
		e := &entries[i]
		fr := &res.Files[e.file]
		fr.Records++
		res.Records++
		if e.f.Chained() {
			res.Chained++
			if fr.FirstSeq == 0 {
				fr.FirstSeq = e.f.Seq
			}
			fr.LastSeq = e.f.Seq
		} else {
			fr.Unchained++
			res.Unchained++
		}
	}
	v := &verifier{o: o, res: res, files: files, entries: entries, hashAt: map[uint64]string{}}
	v.walk()
	if err := v.checkpoints(); err != nil {
		return nil, err
	}
	return res, nil
}

// readEntries reads the lines of one file.
func readEntries(path string, idx int, out *[]entry) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64<<10)
	for n := 1; ; n++ {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			if t := bytes.TrimSpace(line); len(t) > 0 {
				e := entry{file: idx, line: n, sum: sha256.Sum256(trimEOL(line)), hasHash: true}
				e.f, e.parsed = ParseFields(line)
				if e.parsed && e.f.Event == EventCheckpoint && IsCheckpoint(t) {
					c, cerr := ParseCheckpoint(t)
					e.cp, e.cpErr = &c, cerr
					if cerr != nil {
						e.cp = nil
					}
				}
				*out = append(*out, e)
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

type verifier struct {
	o       VerifyOptions
	res     *Result
	files   []string
	entries []entry
	// hashAt maps the number of a record to the hash of its line.
	hashAt map[uint64]string
}

func (v *verifier) at(e *entry) (file string, line int) { return v.files[e.file], e.line }

func (v *verifier) brk(kind string, e *entry, seq uint64, format string, args ...any) {
	f, l := v.at(e)
	v.res.Breaks = append(v.res.Breaks, Finding{Kind: kind, File: f, Line: l, Seq: seq, Detail: fmt.Sprintf(format, args...)})
}

func (v *verifier) note(kind string, e *entry, seq uint64, format string, args ...any) {
	fd := Finding{Kind: kind, Seq: seq, Detail: fmt.Sprintf(format, args...)}
	if e != nil {
		fd.File, fd.Line = v.at(e)
	}
	v.res.Notes = append(v.res.Notes, fd)
}

// walk checks the links.
func (v *verifier) walk() {
	var (
		have     bool
		lastSeq  uint64
		prevHash string // hash of the line before, whatever it is
		prefix   int
	)
	n := len(v.entries)
	for i := 0; i < n; i++ {
		e := &v.entries[i]
		if !e.f.Chained() {
			if have {
				if !e.parsed {
					v.brk(KindUnparseable, e, 0, "this line is not a record, and it is inside the chain (after seq %d)", lastSeq)
				} else {
					v.brk(KindUnchained, e, 0, "a record without seq and prev after seq %d: it was added by something that is not this chain's writer (or by an older agent-tag)", lastSeq)
				}
			} else {
				prefix++
			}
			prevHash = e.hash()
			continue
		}
		if !have {
			have = true
			v.res.FirstSeq = e.f.Seq
			v.res.Anchor = e.f.Prev
			switch {
			case v.o.Anchor != nil:
				if e.f.Seq != v.o.Anchor.Seq+1 || e.f.Prev != v.o.Anchor.Head {
					v.brk(KindAnchor, e, e.f.Seq, "the chain starts at seq %d, prev %s; the manifest says it continues seq %d (%s)",
						e.f.Seq, short(e.f.Prev), v.o.Anchor.Seq, short(v.o.Anchor.Head))
				}
			case e.f.Seq == 1:
				if e.f.Prev != prevHashOr(prevHash, prefix) {
					v.brk(KindBrokenLink, e, 0, "the first record names %s as the line before it, but the line is %s: records written before the chain were changed",
						short(e.f.Prev), short(prevHash))
				}
			default:
				v.note(KindStartsLate, e, e.f.Seq, "the chain starts at seq %d: the files before it (rotated away or not given) are not checked", e.f.Seq)
			}
			lastSeq = e.f.Seq
			v.hashAt[e.f.Seq] = e.hash()
			prevHash = e.hash()
			continue
		}
		exp := lastSeq + 1
		switch {
		case e.f.Seq == exp:
			if e.f.Prev != prevHash {
				prevE := &v.entries[i-1]
				v.brk(KindBrokenLink, prevE, lastSeq, "record seq %d was changed after seq %d was written (its hash is not what seq %d names as prev), or seq %d was", lastSeq, e.f.Seq, e.f.Seq, e.f.Seq)
			}
		case e.f.Seq > exp:
			if i+1 < n && v.entries[i+1].f.Seq == exp {
				v.brk(KindReordered, e, exp, "seq %d comes before seq %d", e.f.Seq, exp)
				nx := &v.entries[i+1]
				v.hashAt[e.f.Seq], v.hashAt[nx.f.Seq] = e.hash(), nx.hash()
				lastSeq, prevHash = e.f.Seq, e.hash()
				i++
				continue
			}
			v.brk(KindMissing, e, exp, "%s missing: seq goes from %d to %d (a record was deleted, or a rotated file is missing)", records(e.f.Seq-exp), lastSeq, e.f.Seq)
		case e.f.Seq == lastSeq:
			v.brk(KindDuplicate, e, e.f.Seq, "seq %d appears twice", e.f.Seq)
		default:
			v.brk(KindReordered, e, e.f.Seq, "seq %d comes after seq %d", e.f.Seq, lastSeq)
		}
		if _, dup := v.hashAt[e.f.Seq]; !dup {
			v.hashAt[e.f.Seq] = e.hash()
		}
		lastSeq, prevHash = e.f.Seq, e.hash()
	}
	v.res.LastSeq, v.res.Head = lastSeq, prevHash
	if !have && n > 0 {
		v.note(KindUnchainedLog, nil, 0, "no record has seq and prev: the log was written before the chain existed (%d records); it can be read but nothing in it is protected", n)
	} else if prefix > 0 {
		v.note(KindUnchainedLog, nil, 0, "%d records before the chain began carry no seq and prev; the first chained record names the last of them, so that one cannot be changed unnoticed from here on", prefix)
	}
}

func prevHashOr(h string, prefix int) string {
	if prefix == 0 {
		return ""
	}
	return h
}

func records(n uint64) string {
	if n == 1 {
		return "1 record"
	}
	return strconv.FormatUint(n, 10) + " records"
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	if h == "" {
		return "none"
	}
	return h
}

// cpRef is a checkpoint and where it was found.
type cpRef struct {
	c    Checkpoint
	e    *entry // in a log file; nil for a checkpoints file
	file string
	line int
}

// checkpoints checks the checkpoint records of the log and of the checkpoint
// files against the records and the keys.
func (v *verifier) checkpoints() error {
	var refs []cpRef
	for i := range v.entries {
		e := &v.entries[i]
		if e.parsed && e.f.Event == EventCheckpoint && e.f.Chained() {
			f, l := v.at(e)
			if e.cp == nil {
				if e.cpErr != nil {
					v.brk(KindInvalidCP, e, e.f.Seq, "%v", e.cpErr)
				}
				continue
			}
			refs = append(refs, cpRef{c: *e.cp, e: e, file: f, line: l})
		}
	}
	for _, p := range v.o.Checkpoints {
		if err := v.readCheckpointFile(p, &refs); err != nil {
			return err
		}
	}
	if len(v.o.Checkpoints) == 0 && v.res.Chained > 0 {
		v.note(KindNoCheckFile, nil, 0, "no checkpoints file was found: a log cut off after its last in-log checkpoint cannot be told from a log that ends there")
	}
	seen := map[string]bool{}
	var signers []string
	byCovers := map[uint64]string{}
	var maxCovers uint64
	var maxTime string
	signerSet := map[string]bool{}
	for _, r := range refs {
		c := r.c
		loc := func(kind string, format string, args ...any) {
			v.res.Breaks = append(v.res.Breaks, Finding{Kind: kind, File: r.file, Line: r.line, Seq: c.Covers, Detail: fmt.Sprintf(format, args...)})
		}
		if v.o.Name != "" && c.Log != v.o.Name {
			loc(KindInvalidCP, "the checkpoint is of the log %q, not %q", c.Log, v.o.Name)
			continue
		}
		pub, err := c.PublicKey()
		if err == nil {
			err = c.VerifySignature()
		}
		if err != nil {
			loc(KindInvalidCP, "checkpoint covering seq %d: %v", c.Covers, err)
			continue
		}
		if v.trustGiven() {
			if !v.trusts(c.Key, pub) {
				loc(KindWrongSigner, "checkpoint covering seq %d is signed by %s key %s, which is not a key you trust", c.Covers, c.Role, c.Key)
				continue
			}
		}
		if !signerSet[c.Key] {
			signerSet[c.Key] = true
			signers = append(signers, c.Key)
		}
		if prev, dup := byCovers[c.Covers]; dup {
			if prev != c.Head {
				loc(KindCheckpoint, "two checkpoints of seq %d sign different hashes", c.Covers)
			}
			continue
		}
		byCovers[c.Covers] = c.Head
		key := strconv.FormatUint(c.Covers, 10) + c.Head
		if seen[key] {
			continue
		}
		seen[key] = true
		if h, ok := v.hashAt[c.Covers]; ok {
			if h != c.Head {
				loc(KindCheckpoint, "record seq %d is not what the checkpoint of %s signed (it was changed after the checkpoint, or the chain after it was rewritten)", c.Covers, c.Time)
				continue
			}
		} else if v.res.LastSeq > 0 && c.Covers > v.res.LastSeq {
			v.res.Breaks = append(v.res.Breaks, Finding{Kind: KindTruncated, File: lastFile(v.files), Seq: v.res.LastSeq + 1,
				Detail: fmt.Sprintf("the log ends at seq %d, but a checkpoint signed at %s covers seq %d: %s cut off", v.res.LastSeq, c.Time, c.Covers, records(c.Covers-v.res.LastSeq))})
			continue
		} else if v.res.FirstSeq > 0 && c.Covers < v.res.FirstSeq {
			continue // from before the first file given
		} else {
			continue // a record the chain walk already reported missing
		}
		v.res.Checkpoints++
		if c.Covers >= maxCovers {
			maxCovers, maxTime = c.Covers, c.Time
		}
	}
	if v.res.Chained == 0 {
		return nil
	}
	sort.Strings(signers)
	v.res.Signers = signers
	v.res.AttestedSeq = maxCovers
	v.res.AttestedAt = maxTime
	for i := range v.entries {
		e := &v.entries[i]
		if e.f.Chained() && e.f.Seq > maxCovers && (!e.parsed || e.f.Event != EventCheckpoint) {
			v.res.Unattested++
		}
	}
	switch {
	case v.res.Checkpoints == 0 && len(v.res.Breaks) == 0:
		v.note(KindNoCheckpoints, nil, 0, "no checkpoint was found: the chain shows edits, deletions and reordering in the middle, but nothing shows that its end was not cut off (a machine with a device key or one owner key writes checkpoints)")
	case v.res.Unattested > 0:
		v.note(KindUnattested, nil, v.res.AttestedSeq, "%s after the last checkpoint (seq %d) are not attested: records cut off after it cannot be told from a log that ends there", records(uint64(v.res.Unattested)), v.res.AttestedSeq)
	}
	if len(signers) > 1 {
		v.note(KindSignerChanged, nil, 0, "checkpoints of this log were signed by %d keys (%v)", len(signers), signers)
	}
	if !v.trustGiven() && len(signers) > 0 {
		v.note(KindSignerUnknown, nil, 0, "the checkpoints are signed by %v; no trusted key was given, so who holds that key is not checked", signers)
	}
	return nil
}

func (v *verifier) trustGiven() bool { return v.o.Trusted != nil || len(v.o.Pins) > 0 }

func (v *verifier) trusts(fp string, pub ed25519.PublicKey) bool {
	if k, ok := v.o.Trusted[fp]; ok && bytes.Equal(k, pub) {
		return true
	}
	return slices.Contains(v.o.Pins, fp)
}

func lastFile(files []string) string {
	if len(files) == 0 {
		return ""
	}
	return files[len(files)-1]
}

func (v *verifier) readCheckpointFile(path string, refs *[]cpRef) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			v.note(KindNoCheckFile, nil, 0, "%s does not exist", path)
			return nil
		}
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		c, err := ParseCheckpoint(line)
		if err != nil {
			v.res.Breaks = append(v.res.Breaks, Finding{Kind: KindInvalidCP, File: path, Line: n, Detail: err.Error()})
			continue
		}
		*refs = append(*refs, cpRef{c: c, file: path, line: n})
	}
	return sc.Err()
}

// ParseTime is the time of a checkpoint.
func (c Checkpoint) ParseTime() time.Time {
	t, _ := time.Parse(time.RFC3339Nano, c.Time)
	return t
}
