package chain_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/chain"
)

// fuzzSigner is a device key from a fixed seed.
func fuzzSigner() chain.Signer {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0x20 + i)
	}
	return chain.Signer{Role: chain.RoleDevice, Priv: ed25519.NewKeyFromSeed(seed)}
}

type fuzzRec struct {
	V    int    `json:"v"`
	Time string `json:"time"`
	N    int    `json:"n"`
	Seq  uint64 `json:"seq,omitempty"`
	Prev string `json:"prev,omitempty"`
}

// seedChain writes n records, a checkpoint after every 'every' of them, and
// returns the log and the separate checkpoints file.
func seedChain(f *testing.F, n, every int) (log, cps []byte) {
	f.Helper()
	sg := fuzzSigner()
	path := filepath.Join(f.TempDir(), "launches.jsonl")
	o := chain.Options{Name: "launches", Host: "build-1", Every: every, Interval: time.Hour, Signer: func() (chain.Signer, error) { return sg, nil },
		Now: func() time.Time { return time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC) }}
	for i := 1; i <= n; i++ {
		err := chain.Append(path, o, func(l chain.Link) ([]byte, error) {
			return json.Marshal(fuzzRec{V: 1, Time: "2026-12-06T10:00:00Z", N: i, Seq: l.Seq, Prev: l.Prev})
		})
		if err != nil {
			f.Fatal(err)
		}
	}
	log, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	cps, err = os.ReadFile(chain.CheckpointPath(path))
	if err != nil {
		f.Fatal(err)
	}
	return log, cps
}

// FuzzLine: for any line, ParseFields, IsCheckpoint, StateOf and Hash never
// panic and agree with each other (a checkpoint is a parsed record whose
// event says so, the state of a line carries the line's hash), and
// ParseCheckpoint of what it accepts is a checkpoint in the form that was
// signed: when its signature verifies, changing the head it covers or the
// number of the record it covers makes it stop verifying.
func FuzzLine(f *testing.F) {
	log, cps := seedChain(f, 5, 2)
	for _, l := range bytes.Split(append(append([]byte(nil), log...), cps...), []byte("\n")) {
		f.Add(l)
	}
	f.Add([]byte(`{"v":1,"event":"checkpoint","sig":"AAAA","seq":2,"prev":"` + strings.Repeat("0", 64) + `"}`))
	f.Add([]byte(`{"seq":18446744073709551615,"prev":"x"}`))
	f.Add([]byte(`{"seq":-1}`))
	f.Add([]byte(` `))
	f.Add([]byte(`[1]`))
	f.Fuzz(func(t *testing.T, line []byte) {
		fields, ok := chain.ParseFields(line)
		if !ok && (fields != chain.Fields{}) {
			t.Fatalf("fields %+v of a line that is no record", fields)
		}
		st := chain.StateOf(line)
		// LastLine hands StateOf a line without line ends; only for such a line
		// is the head the line's hash (a line with more than one line end is
		// trimmed by both StateOf and Hash).
		if !chain.ValidHash(st.Head) || (!bytes.HasSuffix(line, []byte("\n")) && !bytes.HasSuffix(line, []byte("\r")) && st.Head != chain.Hash(line)) {
			t.Fatalf("state %+v of %q", st, line)
		}
		if st.Seq != 0 && (!ok || st.Seq != fields.Seq) {
			t.Fatalf("state %+v of %q, fields %+v", st, line, fields)
		}
		if n := st.Next(); n.Seq != st.Seq+1 || n.Prev != st.Head {
			t.Fatalf("next link %+v of %+v", n, st)
		}
		// IsCheckpoint is a cheap filter for readers: a line that carries a
		// checkpoint's event and a signature, even one ParseFields cannot read.
		if chain.IsCheckpoint(line) && ok && fields.Event != chain.EventCheckpoint {
			t.Fatalf("%q is a checkpoint and a record of another event", line)
		}
		c, err := chain.ParseCheckpoint(line)
		if err != nil {
			return
		}
		if !chain.ValidHash(c.Head) || c.Seq == 0 || c.Sig == "" || c.Log == "" {
			t.Fatalf("accepted a checkpoint that is not well formed: %+v", c)
		}
		if c.VerifySignature() != nil {
			return
		}
		if _, err := c.PublicKey(); err != nil {
			t.Fatalf("a checkpoint verifies and has no key: %v", err)
		}
		other := c
		other.Head = strings.Repeat("f", 64)
		if c.Head == other.Head {
			other.Head = strings.Repeat("e", 64)
		}
		if other.VerifySignature() == nil {
			t.Fatalf("a checkpoint verifies with another head: %+v", other)
		}
		other = c
		other.Covers++
		if other.VerifySignature() == nil {
			t.Fatalf("a checkpoint verifies covering another record: %+v", other)
		}
	})
}

// snapshot lists every file under dir with the hash of its content.
func snapshot(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			out = append(out, rel+"/")
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		out = append(out, rel+" "+hex.EncodeToString(sum[:]))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

// FuzzVerify: for any log, rotated log and checkpoints file, Verify never
// panics, reads without writing (the directory is the same before and after),
// and reports a log "intact" only when the links hold: every chained line
// that follows a chained line has the next seq and the hash of the line
// before it, nothing without a seq follows the chain's start, the checkpoints
// it counted are signed by the one trusted key, and none attests a record the
// log does not have. The seeds are a chain with checkpoints, the same chain
// cut, edited, reordered and joined to a second file.
func FuzzVerify(f *testing.F) {
	log, cps := seedChain(f, 6, 2)
	lines := bytes.Split(bytes.TrimRight(log, "\n"), []byte("\n"))
	join := func(ls ...[]byte) []byte { return append(bytes.Join(ls, []byte("\n")), '\n') }
	f.Add(log, cps, []byte(nil))
	f.Add(join(lines[:len(lines)-2]...), cps, []byte(nil))                                    // the tail is cut off
	f.Add(join(lines[:3]...), cps, join(lines[3:]...))                                        // the log is split in two files, the wrong way round
	f.Add(join(lines[3:]...), cps, join(lines[:3]...))                                        // the same, in order
	f.Add(join(lines[1], lines[0], lines[2], lines[3], lines[4], lines[5]), cps, []byte(nil)) // reordered
	f.Add(bytes.Replace(log, []byte(`"n":2`), []byte(`"n":9`), 1), cps, []byte(nil))          // edited
	f.Add(join(append([][]byte{lines[0], lines[0]}, lines[1:]...)...), cps, []byte(nil))      // a duplicate
	f.Add(append(append([]byte(nil), log...), []byte("{\"v\":1,\"n\":99}\nnot a record\n")...), cps, []byte(nil))
	f.Add(log, []byte(nil), []byte(nil))
	f.Add([]byte(nil), cps, []byte(nil))
	f.Add([]byte("\r\n\r\n"), []byte("{}"), []byte("[]"))

	sg := fuzzSigner()
	trusted := map[string]ed25519.PublicKey{sg.Fingerprint(): sg.Public()}
	f.Fuzz(func(t *testing.T, logData, cpData, rotated []byte) {
		if len(logData)+len(cpData)+len(rotated) > 1<<20 {
			t.Skip("an input of a megabyte is not what a mutation of the seeds is for")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "launches.jsonl")
		write := func(p string, data []byte) {
			if len(data) == 0 {
				return
			}
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(path, logData)
		write(path+".1", rotated)
		write(chain.CheckpointPath(path), cpData)
		files := chain.Discover(path)
		before := snapshot(t, dir)

		var cpFiles []string
		if len(cpData) > 0 {
			cpFiles = []string{chain.CheckpointPath(path)}
		}
		for _, o := range []chain.VerifyOptions{
			{Checkpoints: cpFiles, Name: "launches", Trusted: trusted},
			{Checkpoints: cpFiles},
			{Checkpoints: cpFiles, Name: "launches", Pins: []string{sg.Fingerprint()}},
		} {
			res, err := chain.Verify(files, o)
			if err != nil {
				t.Fatalf("Verify of readable files: %v", err)
			}
			if after := snapshot(t, dir); strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Fatalf("Verify wrote to the directory:\nbefore %v\nafter  %v", before, after)
			}
			if res.Status() != "intact" {
				continue
			}
			checkIntact(t, files, res, sg, o.Trusted != nil || len(o.Pins) > 0)
		}
	})
}

// checkIntact re-reads the files and checks, without the verifier's code,
// what an "intact" log must be.
func checkIntact(t *testing.T, files []string, res *chain.Result, sg chain.Signer, trustGiven bool) {
	t.Helper()
	var prevLine []byte
	var prev chain.Fields
	have := false
	chained := 0
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range bytes.SplitAfter(data, []byte("\n")) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			f, _ := chain.ParseFields(line)
			if !f.Chained() {
				if have {
					t.Fatalf("intact, and a line without seq follows seq %d: %q", prev.Seq, line)
				}
				prevLine = line
				continue
			}
			chained++
			if have && (f.Seq != prev.Seq+1 || f.Prev != chain.Hash(prevLine)) {
				t.Fatalf("intact, and seq %d (prev %s) does not follow seq %d (hash %s)", f.Seq, f.Prev, prev.Seq, chain.Hash(prevLine))
			}
			if !have && f.Seq == 1 && prevLine != nil && f.Prev != chain.Hash(prevLine) {
				t.Fatalf("intact, and the first record does not name the line before it")
			}
			have, prev, prevLine = true, f, line
		}
	}
	if chained != res.Chained {
		t.Fatalf("intact, and %d chained lines were counted, %d found", res.Chained, chained)
	}
	if have && (res.LastSeq != prev.Seq || res.Head != chain.Hash(prevLine)) {
		t.Fatalf("intact, and the end of the chain is seq %d %s, not seq %d %s", res.LastSeq, res.Head, prev.Seq, chain.Hash(prevLine))
	}
	if trustGiven {
		for _, s := range res.Signers {
			if s != sg.Fingerprint() {
				t.Fatalf("intact, and a checkpoint of the key %s was counted, which is not trusted", s)
			}
		}
	}
	if res.AttestedSeq > res.LastSeq {
		t.Fatalf("intact, and a checkpoint attests seq %d of a log that ends at %d", res.AttestedSeq, res.LastSeq)
	}
}
