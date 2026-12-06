// Package chain makes a JSON-lines log tamper-evident (docs/audit.md, spec
// section 7.7).
//
// Every record of the launch log, the action log and the gateway log carries
// two members: seq, the record's number in the chain (the first is 1), and
// prev, the SHA-256 of the previous record's line (the bytes of the line,
// without the newline). Editing, deleting or reordering a record then breaks
// the link of the record after it, and the break names the index.
//
// A chain alone cannot show that its tail was cut off: whoever deletes the
// last records leaves a chain that is intact. So every N records, or after T
// minutes, the writer appends a checkpoint to the log and to a separate
// checkpoints file next to it. A checkpoint is a record too, and it is signed
// with the device key (or the owner key in personal mode): it names the last
// record it covers and that record's hash. A log that ends before a signed
// checkpoint, or that has a record other than the one a checkpoint signed, is
// reported by Verify. Checkpoints are what makes the chain more than a
// checksum: rewriting the whole chain needs the signing key.
//
// The chain continues across rotated files: the first record of a new file
// has the next seq and the hash of the last record of the old one.
package chain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
)

// Version is the version of the chain and checkpoint format.
const Version = 1

// EventCheckpoint is the event member of a checkpoint record.
const EventCheckpoint = "checkpoint"

// ErrTailTooLong reports a last line of a log too long to read back, which no
// writer of agent-tag produces: the chain cannot be continued after it.
var ErrTailTooLong = errors.New("the last line of the log is too long to continue the chain from")

// maxTail bounds how much of the end of a log is read to find its last line.
const maxTail = 4 << 20

var hashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidHash reports whether s is a hash as Hash writes it: 64 lowercase hex
// digits.
func ValidHash(s string) bool { return hashRe.MatchString(s) }

// Hash returns the hash of a record's line: SHA-256, lower case hex, of the
// line without its newline (and without a carriage return that a copy through
// Windows text tools may have added).
func Hash(line []byte) string {
	line = trimEOL(line)
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}

func trimEOL(line []byte) []byte {
	line = bytes.TrimSuffix(line, []byte("\n"))
	return bytes.TrimSuffix(line, []byte("\r"))
}

// Link is what a writer puts on the next record: its number and the hash of
// the line before it. Prev is empty for the first record of a log that had no
// line before.
type Link struct {
	Seq  uint64
	Prev string
}

// State is the end of a chain: the number of its last record and the hash of
// that record's line. The zero State is an empty log.
type State struct {
	Seq  uint64
	Head string
}

// Next returns the link of the record that follows.
func (s State) Next() Link { return Link{Seq: s.Seq + 1, Prev: s.Head} }

// Fields are the members of a record that the chain reads, whatever the
// record is.
type Fields struct {
	V     int    `json:"v"`
	Event string `json:"event"`
	Time  string `json:"time"`
	Seq   uint64 `json:"seq"`
	Prev  string `json:"prev"`
}

// ParseFields reads the chain members of a line. ok is false when the line
// is not a JSON object.
func ParseFields(line []byte) (f Fields, ok bool) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return f, false
	}
	if json.Unmarshal(line, &f) != nil {
		return Fields{}, false
	}
	return f, true
}

// Chained reports whether the line carries chain members.
func (f Fields) Chained() bool { return f.Seq > 0 }

// IsCheckpoint reports whether the line is a checkpoint record. Readers of a
// log (reconcile, the dashboard) skip such lines: they describe the log, not
// anything that happened.
func IsCheckpoint(line []byte) bool {
	if !bytes.Contains(line, []byte(`"event":"`+EventCheckpoint+`"`)) {
		return false
	}
	var f struct {
		Event string `json:"event"`
		Sig   string `json:"sig"`
	}
	return json.Unmarshal(line, &f) == nil && f.Event == EventCheckpoint && f.Sig != ""
}

// StateOf returns the state a chain is in after the line: its own seq and
// hash when it is chained; when it is not (a log from before the chain, or a
// line somebody else appended), the state that makes the next record number 1
// and link to this line.
func StateOf(line []byte) State {
	line = trimEOL(line)
	st := State{Head: Hash(line)}
	if f, ok := ParseFields(line); ok && f.Chained() {
		st.Seq = f.Seq
	}
	return st
}

// LastLine returns the last non-empty line of the file, without its newline,
// and the size of the file. A file that does not exist or has no line gives a
// nil line.
func LastLine(path string) (line []byte, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	size = fi.Size()
	chunk := int64(4096)
	for {
		n := min(chunk, size)
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, size-n); err != nil && !errors.Is(err, io.EOF) {
			return nil, size, err
		}
		trimmed := bytes.TrimRight(buf, "\r\n")
		if len(trimmed) == 0 {
			if n == size {
				return nil, size, nil
			}
		} else if i := bytes.LastIndexByte(trimmed, '\n'); i >= 0 {
			return bytes.Clone(trimmed[i+1:]), size, nil
		} else if n == size {
			return bytes.Clone(trimmed), size, nil
		}
		if n == size || chunk >= maxTail {
			return nil, size, ErrTailTooLong
		}
		chunk *= 4
	}
}

// StateOfFile returns the state of the chain at the end of the file.
func StateOfFile(path string) (State, error) {
	line, _, err := LastLine(path)
	if err != nil || line == nil {
		return State{}, err
	}
	return StateOf(line), nil
}
