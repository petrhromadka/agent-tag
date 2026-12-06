package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The digest of the arguments is the SHA-256 of the canonical form, and the
// canonical form does not depend on the order of members or the layout. These
// vectors are in docs/audit.md, so that another implementation can check
// itself against them.
func TestCanonicalVectors(t *testing.T) {
	// Digests computed with sha256sum over the canonical bytes.
	for _, c := range []struct{ in, canon, digest string }{
		{`{"command":"npm test"}`, `{"command":"npm test"}`, "9178ac939ad908d8fd89e97596cdc0e5e28dee903ccb18dc79d0fb98698cbd14"},
		{`{ "b": 1, "a": [true, null, "x"] }`, `{"a":[true,null,"x"],"b":1}`, "54a65415ad370228851a1da4b31b6fd42dc58b19a50d35cae759325f7388ce64"},
	} {
		got, err := Canonical([]byte(c.in))
		if err != nil || string(got) != c.canon || Digest(got) != c.digest {
			t.Errorf("Canonical(%s) = %s, %v, digest %s; want %s, digest %s", c.in, got, err, Digest(got), c.canon, c.digest)
		}
	}
	same := [][]string{
		{`{"b":1,"a":[true,null,"x"]}`, "{\n  \"a\" : [ true, null, \"x\" ],\n  \"b\" : 1\n}", `{"a":[true,null,"x"],"b":1}`},
		{`{"s":"é\/"}`, `{"s":"é/"}`, `{"s":"é/"}`},
		{`{"n":1.50,"m":1e3}`, `{"m":1e3,"n":1.50}`, `{"m":1e3,"n":1.50}`},
		{`{"k":"\u0001\n\"\\"}`, `{ "k" : "\u0001\n\"\\" }`, `{"k":"\u0001\n\"\\"}`},
		{`{"😀":1,"￿":2}`, `{"￿":2,"😀":1}`, `{"😀":1,"￿":2}`}, // UTF-16 order: U+1F600 (a surrogate pair) sorts before U+FFFF
	}
	for _, c := range same {
		want := c[2]
		for _, in := range c[:2] {
			got, err := Canonical([]byte(in))
			if err != nil || string(got) != want {
				t.Errorf("Canonical(%q) = %q, %v; want %q", in, got, err, want)
			}
		}
	}
	for _, bad := range []string{``, `{`, `{"a":1} x`, `{"a":1}{"b":2}`} {
		if _, err := Canonical([]byte(bad)); err == nil {
			t.Errorf("Canonical(%q) succeeded", bad)
		}
	}
	// SHA-256 of "abc", the FIPS 180 test vector: the digest is plain SHA-256 in lower case hex.
	if got := Digest([]byte("abc")); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("Digest(abc) = %s", got)
	}
}

func TestClean(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
		cut  bool
	}{
		{"plain", 16, "plain", false},
		{"a\x00b\x1bc\nd\re\tf\x7fg", 16, "abcdefg", false},
		{"x\u202ey\u200bz\u2028w\ufeff", 16, "xyzw", false},
		{"bad\xffutf8\xc3", 16, "badutf8", false},
		{"héllo wörld", 7, "héllo ", true}, // cut on a character boundary, never inside "ö"
		{"日本語日本語", 7, "日本", true},
	} {
		got, cut := Clean(c.in, c.max)
		if got != c.want || cut != c.cut {
			t.Errorf("Clean(%q, %d) = %q, %v; want %q, %v", c.in, c.max, got, cut, c.want, c.cut)
		}
	}
}

func TestDecodeIsStrict(t *testing.T) {
	good := `{"v":1,"time":"2026-12-06T10:00:00.123456789Z","phase":"pre","tool":"Bash","decision":"allow","launch_id":"` + strings.Repeat("0a", 16) + `","tag_id":"agt2_ab12_cd34"}`
	if _, _, err := Decode([]byte(good)); err != nil {
		t.Fatalf("a valid record: %v", err)
	}
	for name, bad := range map[string]string{
		"not json":   `nope`,
		"version":    `{"v":2,"time":"2026-12-06T10:00:00Z","phase":"pre","tool":"x","decision":"allow"}`,
		"time":       `{"v":1,"time":"yesterday","phase":"pre","tool":"x","decision":"allow"}`,
		"phase":      `{"v":1,"time":"2026-12-06T10:00:00Z","phase":"during","tool":"x","decision":"allow"}`,
		"decision":   `{"v":1,"time":"2026-12-06T10:00:00Z","phase":"pre","tool":"x","decision":"maybe"}`,
		"no tool":    `{"v":1,"time":"2026-12-06T10:00:00Z","phase":"pre","decision":"allow"}`,
		"launch id":  `{"v":1,"time":"2026-12-06T10:00:00Z","phase":"pre","tool":"x","decision":"allow","launch_id":"ABC"}`,
		"tag id":     `{"v":1,"time":"2026-12-06T10:00:00Z","phase":"pre","tool":"x","decision":"allow","tag_id":"x\ny"}`,
		"digest":     `{"v":1,"time":"2026-12-06T10:00:00Z","phase":"pre","tool":"x","decision":"allow","args_sha256":"zz"}`,
		"status":     `{"v":1,"time":"2026-12-06T10:00:00Z","phase":"post","tool":"x","decision":"allow","status":"great"}`,
		"wrong type": `{"v":1,"time":"2026-12-06T10:00:00Z","phase":"pre","tool":7,"decision":"allow"}`,
	} {
		if _, _, err := Decode([]byte(bad)); err == nil {
			t.Errorf("%s: %s was accepted", name, bad)
		}
	}
}

// The log is rotated at 10 MiB to <path>.1 and appended by one write per
// record, with mode 0600 in a 0700 directory.
func TestAppendRotates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	path := filepath.Join(dir, FileName)
	rec := Record{Time: "2026-12-06T10:00:00Z", Phase: Pre, Tool: "Bash", Decision: Allow}
	if err := Append(path, rec); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 && !isWindows() {
		t.Errorf("log %v, %v", fi, err)
	}
	if err := os.WriteFile(path, make([]byte, maxSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Append(path, rec); err != nil {
		t.Fatal(err)
	}
	rotated, err := os.Stat(path + ".1")
	if err != nil || rotated.Size() != maxSize {
		t.Fatalf("the full log was not rotated: %v, %v", rotated, err)
	}
	data, _ := os.ReadFile(path)
	if _, _, err := Decode([]byte(strings.TrimSpace(string(data)))); err != nil {
		t.Errorf("the new log is %q: %v", data, err)
	}
}

func isWindows() bool { return os.PathSeparator == '\\' }
