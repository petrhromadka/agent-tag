package telemetry

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
)

// ErrTooLarge is returned by a reader made by Decompress when the data is
// larger than the limit once decompressed.
var ErrTooLarge = errors.New("larger than the limit once decompressed")

// Decompress returns r as it reads: plain, or decompressed when it starts with
// the gzip magic number, so that a file named report.json.gz and one named
// report.json are read by the same code and give the same result. The magic
// number is what decides, not the file name: a log rotated by logrotate or
// copied by a tool keeps its content, whatever it was renamed to. Several
// gzip members in a row (a log that was appended to) are read as one stream.
//
// limit is the most the decompressed data may be, in bytes (0 for no limit):
// reading past it fails with ErrTooLarge instead of filling the memory, so a
// small file that expands to gigabytes (a "gzip bomb") is refused where the
// reader keeps what it reads in memory. Data that is not compressed is not
// limited here; the caller limits it as it always did.
func Decompress(r io.Reader, limit int64) (io.Reader, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	magic, err := br.Peek(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(magic) < 2 || magic[0] != 0x1f || magic[1] != 0x8b {
		return br, nil
	}
	gz, err := gzip.NewReader(br)
	if err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	if limit <= 0 {
		return gz, nil
	}
	return &limitedReader{r: gz, left: limit}, nil
}

// limitedReader fails, rather than ends, at its limit.
type limitedReader struct {
	r    io.Reader
	left int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		// One more byte tells a stream that ends exactly at the limit from one
		// that goes on.
		var one [1]byte
		n, err := l.r.Read(one[:])
		if n > 0 {
			return 0, ErrTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}
