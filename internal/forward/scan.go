package forward

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// maxLine bounds a line of a log: no writer of agent-tag makes a longer one,
// and the chain cannot be continued after it (chain.ErrTailTooLong).
const maxLine = 8 << 20

// Log is one chained log the forwarder follows.
type Log struct {
	// Name is "launch", "action" or "gateway".
	Name string
	Path string
	// Decode turns one line (no newline, not a checkpoint) into events; ok is
	// false for a line that is no record of this log, which is skipped.
	Decode func(line []byte) (events []siemfmt.Event, ok bool)
}

// suffixOf returns the suffix a rotated file has: "" for the log itself.
func suffixOf(path, logPath string) string { return strings.TrimPrefix(path, logPath) }

// lineEndingAt returns the line that ends at offset in the file: the text
// between the last line break before the offset and the offset, without a
// trailing line break. ok is false when the file is shorter than offset or the
// line is longer than maxTail.
func lineEndingAt(path string, offset int64) (line []byte, ok bool) {
	if offset <= 0 {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() < offset {
		return nil, false
	}
	const maxTail = 4 << 20
	for chunk := int64(4096); ; chunk *= 4 {
		n := min(chunk, offset)
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, offset-n); err != nil && !errors.Is(err, io.EOF) {
			return nil, false
		}
		trimmed := bytes.TrimRight(buf, "\r\n")
		if i := bytes.LastIndexByte(trimmed, '\n'); i >= 0 {
			return bytes.Clone(trimmed[i+1:]), true
		}
		if n == offset {
			return bytes.Clone(trimmed), true
		}
		if chunk >= maxTail {
			return nil, false
		}
	}
}

// locate finds the file that holds the line the position stands after, among
// the files of the log (oldest first), and returns its index. A rotation renames
// the file, so every file is tried, the one the position names first.
func locate(files []string, logPath string, pos Position) (int, bool) {
	order := make([]int, 0, len(files))
	for i, f := range files {
		if suffixOf(f, logPath) == pos.File {
			order = append(order, i)
		}
	}
	for i, f := range files {
		if suffixOf(f, logPath) != pos.File {
			order = append(order, i)
		}
	}
	for _, i := range order {
		if line, ok := lineEndingAt(files[i], pos.Offset); ok && chain.Hash(line) == pos.Head {
			return i, true
		}
	}
	return 0, false
}

// resume finds where to read on from the position: after its line in the file
// that holds it, or, when that file is gone (the log rotated and the old file
// was removed after the cursor reached its end), at the start of a file whose
// first record is the one that follows the cursor's line. off is the offset to
// read from.
func resume(files []string, logPath string, pos Position) (idx int, off int64, ok bool) {
	if i, ok := locate(files, logPath, pos); ok {
		return i, pos.Offset, true
	}
	for i, f := range files {
		if fl, ok := firstFields(f); ok && fl.Chained() && fl.Seq == pos.Seq+1 && fl.Prev == pos.Head {
			return i, 0, true
		}
	}
	return 0, 0, false
}

// firstFields returns the chain members of the first record of the file.
func firstFields(path string) (chain.Fields, bool) {
	f, err := os.Open(path)
	if err != nil {
		return chain.Fields{}, false
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		line, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			return chain.ParseFields(line)
		}
		if err != nil {
			return chain.Fields{}, false
		}
	}
}

// firstSeq returns the seq of the first chained record of the file, and ok.
func firstSeq(path string) (uint64, bool) {
	fl, ok := firstFields(path)
	return fl.Seq, ok && fl.Chained()
}

// endPosition returns the position after the last line of the log, for a
// forwarder that starts from now.
func endPosition(files []string, logPath string) (Position, error) {
	for i := len(files) - 1; i >= 0; i-- {
		line, size, err := chain.LastLine(files[i])
		if err != nil {
			return Position{}, err
		}
		if line == nil {
			continue
		}
		// the offset right after the last line's text, before its line break
		off := size
		if f, err := os.Open(files[i]); err == nil {
			tail := make([]byte, min(size, 8))
			_, _ = f.ReadAt(tail, size-int64(len(tail)))
			f.Close()
			off -= int64(len(tail) - len(bytes.TrimRight(tail, "\r\n")))
		}
		st := chain.StateOf(line)
		return Position{File: suffixOf(files[i], logPath), Offset: off, Seq: st.Seq, Head: st.Head}, nil
	}
	return Position{}, nil
}

// verifier checks that each line links to the one before it, as 'audit
// verify' does.
type verifier struct {
	anchored bool
	last     chain.State
}

// check returns the reason the line does not link, or "".
func (v *verifier) check(line []byte) string {
	hash := chain.Hash(line)
	f, parsed := chain.ParseFields(line)
	switch {
	case !parsed || !f.Chained():
		if v.anchored && v.last.Seq > 0 {
			what := "a record without seq and prev"
			if !parsed {
				what = "a line that is no record"
			}
			return fmt.Sprintf("%s after seq %d: it was added by something that is not this chain's writer", what, v.last.Seq)
		}
		v.last = chain.State{Head: hash}
	case !v.anchored:
		v.last = chain.State{Seq: f.Seq, Head: hash}
	default:
		if want := v.last.Seq + 1; f.Seq != want {
			switch {
			case f.Seq > want:
				return fmt.Sprintf("seq goes from %d to %d: %s missing (deleted, or a rotated file is gone)", v.last.Seq, f.Seq, records(f.Seq-want))
			case f.Seq == v.last.Seq:
				return fmt.Sprintf("seq %d appears twice", f.Seq)
			}
			return fmt.Sprintf("seq %d comes after seq %d", f.Seq, v.last.Seq)
		}
		if f.Prev != v.last.Head {
			return fmt.Sprintf("record seq %d does not name the line before it as its prev: seq %d was changed after it was forwarded, or seq %d was", f.Seq, v.last.Seq, f.Seq)
		}
		v.last = chain.State{Seq: f.Seq, Head: hash}
	}
	v.anchored = true
	return ""
}

// lineRec is one line the scan consumed and what it made.
type lineRec struct {
	events []siemfmt.Event
	// after is the position after this line.
	after Position
}

// scan is what read returns: the lines after the cursor, up to a batch.
type scan struct {
	// start is the position the scan began at.
	start Position
	recs  []lineRec
	// eof says the end of the log was reached (no more complete lines).
	eof     bool
	skipped int
	// brk is the chain break the scan stopped at; the lines before it are in
	// recs.
	brk *Break
	// moved says the scan set the cursor itself (a start from now).
	moved bool
	// accepted is the break a person accepted that the scan went on past.
	accepted *Break
}

// read reads the lines of the log after the position of ls, at most max lines
// with events, checking the chain. With acceptBreak a break is noted and the
// reading goes on from the record that does not link.
func read(log Log, ls *LogState, limit int, acceptBreak bool, fromNow bool) (*scan, error) {
	files := chain.Discover(log.Path)
	sc := &scan{start: ls.Position}
	if len(files) == 0 {
		sc.eof = true
		return sc, nil
	}
	pos := ls.Position
	idx := 0
	var startOff int64
	v := &verifier{}
	if pos.Fresh() && fromNow {
		end, err := endPosition(files, log.Path)
		if err != nil {
			return nil, err
		}
		pos = end
		sc.start, sc.moved = end, true
		ls.Position = end
		if end.Fresh() {
			sc.eof = true
			return sc, nil
		}
	}
	// after an accepted break the records up to discard are not taken again
	var discard uint64
	discarding := false
	if !pos.Fresh() {
		i, off, ok := resume(files, log.Path, pos)
		if !ok {
			b := &Break{Log: log.Name, Seq: pos.Seq, Detail: whyLost(files, log.Path, pos)}
			if !acceptBreak {
				sc.brk, sc.eof = b, true
				return sc, nil
			}
			b.Accepted = true
			sc.accepted = b
			// continue with the first record after the one the cursor stood at
			discard, discarding = pos.Seq, true
			sc.start = Position{}
		} else {
			idx, startOff = i, off
			v.anchored, v.last = true, chain.State{Seq: pos.Seq, Head: pos.Head}
		}
	}
	first := true
	withEvents := 0
	for ; idx < len(files); idx++ {
		path := files[idx]
		live := idx == len(files)-1
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		var off int64
		if first {
			off = startOff
		}
		first = false
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			f.Close()
			return nil, err
		}
		r := bufio.NewReaderSize(f, 256<<10)
		for {
			raw, err := r.ReadBytes('\n')
			if len(raw) > maxLine {
				f.Close()
				sc.brk = &Break{Log: log.Name, File: path, Detail: fmt.Sprintf("a line of more than %d MiB: not a record any writer of agent-tag makes", maxLine>>20)}
				sc.eof = true
				return sc, nil
			}
			complete := len(raw) > 0 && raw[len(raw)-1] == '\n'
			if len(raw) > 0 && !complete && live {
				// the writer is in the middle of a line: take it next time
				break
			}
			if len(raw) == 0 {
				if err != nil && !errors.Is(err, io.EOF) {
					f.Close()
					return nil, err
				}
				break
			}
			off += int64(len(raw))
			line := bytes.TrimRight(raw, "\r\n")
			if len(bytes.TrimSpace(line)) == 0 {
				if err != nil {
					break
				}
				continue
			}
			if discarding {
				if fl, ok := chain.ParseFields(line); ok && fl.Chained() && fl.Seq <= discard {
					if err != nil {
						break
					}
					continue
				}
				discarding = false
			}
			if why := v.check(line); why != "" {
				fl, _ := chain.ParseFields(line)
				b := &Break{Log: log.Name, Seq: fl.Seq, File: path, Detail: why}
				if !acceptBreak {
					f.Close()
					sc.brk, sc.eof = b, true
					return sc, nil
				}
				b.Accepted = true
				sc.accepted = b
				v.anchored = false
				v.check(line)
			}
			st := v.last
			rec := lineRec{after: Position{File: suffixOf(path, log.Path), Offset: off, Seq: st.Seq, Head: st.Head}}
			if !chain.IsCheckpoint(line) {
				if ev, ok := log.Decode(bytes.Clone(line)); ok {
					rec.events = ev
				} else {
					sc.skipped++
				}
			}
			sc.recs = append(sc.recs, rec)
			if len(rec.events) > 0 {
				withEvents++
			}
			if withEvents >= limit {
				f.Close()
				return sc, nil
			}
			if err != nil {
				break
			}
		}
		f.Close()
	}
	sc.eof = true
	return sc, nil
}

// whyLost says why the line the cursor stands after is not in the log.
func whyLost(files []string, logPath string, pos Position) string {
	var longest int64
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil && fi.Size() > longest {
			longest = fi.Size()
		}
	}
	if oldest, ok := firstSeq(files[0]); ok && oldest > pos.Seq+1 {
		return fmt.Sprintf("the oldest record left in %s is seq %d, but the forwarder stood after seq %d: %d records were rotated away before they were forwarded", logPath, oldest, pos.Seq, oldest-pos.Seq-1)
	}
	if longest < pos.Offset {
		return fmt.Sprintf("%s is shorter than the cursor (%d bytes, the cursor stands after byte %d, seq %d): records were removed after they were forwarded", logPath, longest, pos.Offset, pos.Seq)
	}
	return fmt.Sprintf("the line seq %d that the cursor stands after is not in %s any more (byte %d): the log was replaced or edited after it was forwarded", pos.Seq, logPath, pos.Offset)
}

// records says "1 record is" or "3 records are".
func records(n uint64) string {
	if n == 1 {
		return "1 record is"
	}
	return fmt.Sprintf("%d records are", n)
}
