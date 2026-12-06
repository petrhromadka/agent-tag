package launchlog_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/proc"
)

// FuzzAppend: for any record text, Append writes one line per record to the
// log and nothing else outside its directory, however hostile the strings are
// (a newline in a member cannot split or forge a line); every line is a JSON
// object that is the record with the next seq and the hash of the line before
// it, and the chain verifies intact. The seeds are launch, refusal and
// enforcement records with the members that carry the most text.
func FuzzAppend(f *testing.F) {
	f.Add("start", "2026-12-06T10:00:00Z", "agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef", "Platform team", "claude", "/opt/claude/bin/claude", "", "https://gw.example.com", 1001)
	f.Add("refused", "2026-12-06T10:00:01Z", "", "own\ner", "a\r\nb", "/x y", "config: forged\n{\"v\":1,\"event\":\"start\"}", "", 0)
	f.Add("enforced", "x", "agt2_a_b", "\xff\xfe", "\x00", "", "revoked", "", -1)
	f.Add("", "", "", "", "", "", "", "", 0)
	f.Fuzz(func(t *testing.T, event, at, tagID, owner, agent, exe, reason, gateway string, pid int) {
		root := t.TempDir()
		t.Setenv("HOME", root)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
		t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
		t.Setenv(chain.EnvEvery, "-1") // no checkpoint: there is no key to sign with
		chain.SetStoreRoot(filepath.Join(root, "store"))
		t.Cleanup(func() { chain.SetStoreRoot("") })

		dir := filepath.Join(root, "logs")
		path := filepath.Join(dir, "launches.jsonl")
		rec := launchlog.Record{
			Event: event, Time: at, TagID: tagID, Owner: owner, Agent: agent, ExePath: exe, Reason: reason, Gateway: gateway,
			LauncherPID: pid, User: &proc.User{ID: owner, Name: agent}, Command: agent, Receipts: []string{reason},
		}
		const n = 3
		for range n {
			if err := launchlog.Append(path, rec); err != nil {
				t.Fatalf("Append: %v", err)
			}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
		if len(lines) != n {
			t.Fatalf("%d records were appended and the log has %d lines: %q", n, len(lines), data)
		}
		var prev []byte
		for i, line := range lines {
			var got launchlog.Record
			if err := json.Unmarshal(line, &got); err != nil {
				t.Fatalf("line %d is not a record: %v: %q", i+1, err, line)
			}
			if got.V != launchlog.Version || got.Seq != uint64(i+1) {
				t.Fatalf("line %d: version %d, seq %d", i+1, got.V, got.Seq)
			}
			if i > 0 && got.Prev != chain.Hash(prev) {
				t.Fatalf("line %d does not name the hash of the line before it", i+1)
			}
			want := rec
			want.V, want.Seq, want.Prev = got.V, got.Seq, got.Prev
			a, _ := json.Marshal(want)
			b, _ := json.Marshal(got)
			if !bytes.Equal(a, b) {
				t.Fatalf("line %d is not the record:\n%s\n%s", i+1, a, b)
			}
			prev = line
		}
		res, err := chain.Verify(chain.Discover(path), chain.VerifyOptions{})
		if err != nil || res.Status() != "intact" {
			t.Fatalf("the chain of a log Append wrote: %v %+v", err, res)
		}
		// Nothing but the log, its lock and the directory of the log was written beside it.
		var made []string
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				rel, _ := filepath.Rel(root, p)
				made = append(made, rel)
			}
			return nil
		})
		sort.Strings(made)
		for _, p := range made {
			if filepath.Dir(p) != "logs" {
				t.Fatalf("Append wrote %s outside the log's directory (%v)", p, made)
			}
		}
	})
}
