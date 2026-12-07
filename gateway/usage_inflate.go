package gateway

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strings"
	"sync"
)

// maxUsageDecoded is the most a compressed response may decompress to before
// the gateway stops reading its usage (counted as unknown): a small body that
// expands to gigabytes costs the gateway time and no memory, and it ends here.
// The compressed bytes themselves are always passed on untouched.
const maxUsageDecoded = 64 << 20

// inflateKind says whether the Content-Encoding of a response is one the
// gateway can read the usage of: "gzip" (and its alias "x-gzip") and
// "deflate", alone. "" is returned for no encoding, "identity" and any
// encoding the gateway does not decode (br, zstd, a list of several).
func inflateKind(contentEncoding string) string {
	switch strings.ToLower(strings.TrimSpace(contentEncoding)) {
	case "gzip", "x-gzip":
		return "gzip"
	case "deflate":
		return "deflate"
	}
	return ""
}

// inflater decodes a gzip or deflate stream that arrives in chunks, and hands
// the decoded bytes to out. The compress packages pull from a reader, and a
// response is pushed one chunk at a time as the proxy copies it, so the
// decoder runs in a goroutine that takes one chunk at a time and gives the
// caller back control only when it has decoded all of it and wants the next:
// out is called before push returns, never concurrently with the caller, so
// a stream's usage is read before the bytes go on to the client.
type inflater struct {
	chunks chan []byte
	idle   chan struct{} // the decoder has used up the chunk and wants more
	done   chan struct{} // the decoder has ended: the stream is over or it failed
	out    func([]byte) bool
	once   sync.Once

	// Set by the decoder goroutine before done is closed; read after it.
	err     error
	decoded int64
}

// newInflater starts the decoder of kind ("gzip" or "deflate"). out receives
// the decoded bytes and returns false to stop decoding.
func newInflater(kind string, out func([]byte) bool) *inflater {
	i := &inflater{chunks: make(chan []byte), idle: make(chan struct{}, 1), done: make(chan struct{}), out: out}
	go i.run(kind)
	return i
}

// chunkReader is the decoder's input: the chunks pushed to the inflater.
type chunkReader struct {
	i    *inflater
	cur  []byte
	used bool // a chunk has been taken: from now on, running dry means idle
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.cur) == 0 {
		if c.used {
			select {
			case c.i.idle <- struct{}{}:
			default:
			}
		}
		b, ok := <-c.i.chunks
		if !ok {
			return 0, io.EOF
		}
		c.cur, c.used = b, true
	}
	n := copy(p, c.cur)
	c.cur = c.cur[n:]
	return n, nil
}

func (i *inflater) run(kind string) {
	defer close(i.done)
	in := bufio.NewReader(&chunkReader{i: i})
	var zr io.Reader
	var err error
	switch kind {
	case "gzip":
		zr, err = gzip.NewReader(in)
	default:
		// HTTP's "deflate" is the zlib format (RFC 9110, section 8.4.1.2),
		// but some servers send the raw deflate stream: a zlib header
		// tells them apart.
		var head []byte
		if head, err = in.Peek(2); err == nil {
			if head[0]&0x0f == 8 && (uint(head[0])<<8|uint(head[1]))%31 == 0 {
				zr, err = zlib.NewReader(in)
			} else {
				zr = flate.NewReader(in)
			}
		}
	}
	if err != nil {
		i.err = err
		return
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := zr.Read(buf)
		if n > 0 {
			i.decoded += int64(n)
			if i.decoded > maxUsageDecoded || !i.out(buf[:n]) {
				i.err = io.ErrShortBuffer
				return
			}
		}
		if err != nil {
			if err != io.EOF {
				i.err = err
			}
			return
		}
	}
}

// push gives the decoder the next chunk of the compressed stream and returns
// when it has decoded all of it (or has ended).
func (i *inflater) push(p []byte) {
	select {
	case <-i.done:
		return
	default:
	}
	// The decoder may keep a slice of p until it has used it up, which is
	// before push returns; the proxy reuses p after.
	select {
	case i.chunks <- p:
	case <-i.done:
		return
	}
	select {
	case <-i.idle:
	case <-i.done:
	}
}

// stop ends the decoder and waits for it: after it returns nothing calls out.
func (i *inflater) stop() {
	i.once.Do(func() { close(i.chunks) })
	<-i.done
}
