package telemetry

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"strings"
	"testing"
)

func gz(t *testing.T, parts ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	for _, p := range parts { // one member each, as an appended log has
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write([]byte(p)); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestDecompress(t *testing.T) {
	const doc = "{\"a\":1}\n{\"b\":2}\n"
	for _, c := range []struct {
		name  string
		in    []byte
		limit int64
		want  string
		err   error
	}{
		{"plain", []byte(doc), 0, doc, nil},
		{"plain is not limited", []byte(doc), 3, doc, nil},
		{"gzip", gz(t, doc), 0, doc, nil},
		{"several members", gz(t, "{\"a\":1}\n", "{\"b\":2}\n"), 0, doc, nil},
		{"empty", nil, 0, "", nil},
		{"one byte", []byte("{"), 0, "{", nil},
		{"exactly the limit", gz(t, doc), int64(len(doc)), doc, nil},
		{"over the limit", gz(t, doc), int64(len(doc)) - 1, "", ErrTooLarge},
		{"a gzip bomb", gz(t, strings.Repeat("x", 1<<20)), 1 << 10, "", ErrTooLarge},
	} {
		r, err := Decompress(bytes.NewReader(c.in), c.limit)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got, err := io.ReadAll(r)
		if !errors.Is(err, c.err) {
			t.Errorf("%s: error %v, want %v", c.name, err, c.err)
		}
		if c.err == nil && string(got) != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// A cut-off gzip stream is an error, not a short file.
	cut := gz(t, strings.Repeat("line\n", 1000))
	r, err := Decompress(bytes.NewReader(cut[:len(cut)/2]), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(r); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a cut-off gzip stream: %v", err)
	}
	// A gzip header that is not one fails at once.
	if _, err := Decompress(strings.NewReader("\x1f\x8bnope"), 0); err == nil {
		t.Error("a bad gzip header was accepted")
	}
}
