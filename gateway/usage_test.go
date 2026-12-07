package gateway

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fixtures in testdata follow the response shapes in the vendors'
// documentation (OpenAI chat completions and responses, Anthropic messages,
// Gemini generateContent); none was recorded from live traffic.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// tapped passes body through a usageTap the way the proxy does, reading it
// in pieces of the given size, and returns the usage it found and the bytes
// that came out the other end.
func tapped(t *testing.T, contentType string, body []byte, chunk int, status int) (Usage, bool, []byte) {
	t.Helper()
	resp := &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {contentType}}, Body: io.NopCloser(bytes.NewReader(body))}
	tap := newUsageTap(resp, nil)
	if tap == nil {
		return Usage{}, false, body
	}
	var out bytes.Buffer
	buf := make([]byte, chunk)
	for {
		n, err := resp.Body.Read(buf)
		out.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	u, ok := tap.Result()
	return u, ok, out.Bytes()
}

func TestUsageOfRecordedResponses(t *testing.T) {
	for _, c := range []struct {
		file, ct string
		want     Usage
	}{
		{"openai_chat_usage.json", "application/json", Usage{In: 19, Out: 7}},
		{"openai_chat_stream.sse", "text/event-stream; charset=utf-8", Usage{In: 21, Out: 5}},
		{"anthropic_message_usage.json", "application/json", Usage{In: 150, Out: 80}}, // input plus cache writes and reads
		{"anthropic_stream.sse", "text/event-stream", Usage{In: 180, Out: 42}},
		{"openai_responses_stream.sse", "text/event-stream", Usage{In: 33, Out: 14}},
		{"gemini_generate.json", "application/json; charset=UTF-8", Usage{In: 11, Out: 18}}, // thinking tokens are output
		{"gemini_stream_array.json", "application/json", Usage{In: 11, Out: 6}},
	} {
		body := fixture(t, c.file)
		for _, chunk := range []int{1, 7, 4096} { // the tap must not depend on how the body is cut
			u, ok, out := tapped(t, c.ct, body, chunk, 200)
			if !ok || u != c.want {
				t.Errorf("%s (chunks of %d): %+v ok=%v, want %+v", c.file, chunk, u, ok, c.want)
			}
			if !bytes.Equal(out, body) {
				t.Errorf("%s: the tap changed the body", c.file)
			}
		}
		if u, ok := ParseUsage(body); strings.HasSuffix(c.file, ".json") && (!ok || u != c.want) {
			t.Errorf("ParseUsage(%s) = %+v, %v", c.file, u, ok)
		}
	}
}

func TestUsageUnknownCases(t *testing.T) {
	stream := fixture(t, "anthropic_stream.sse")
	cut := stream[:bytes.Index(stream, []byte("event: message_delta"))]
	if u, ok, _ := tapped(t, "text/event-stream", cut, 64, 200); !ok || u.In != 180 || u.Out != 1 {
		t.Errorf("a stream cut before its last event keeps what was seen: %+v %v", u, ok)
	}
	noUsage := []byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n")
	if _, ok, _ := tapped(t, "text/event-stream", noUsage, 16, 200); ok {
		t.Error("a stream with no usage event is unknown")
	}
	if _, ok, _ := tapped(t, "application/json", []byte(`{"choices":[]}`), 8, 200); ok {
		t.Error("JSON without usage is unknown")
	}
	if _, ok, _ := tapped(t, "application/json", []byte(`{"usage":`), 8, 200); ok {
		t.Error("truncated JSON is unknown")
	}
	if _, ok, _ := tapped(t, "text/html", []byte(`<p>`), 8, 200); ok {
		t.Error("an HTML body is unknown")
	}
	if _, ok, out := tapped(t, "application/json", []byte(`{"usage":{"input_tokens":1,"output_tokens":1}}`), 8, 429); ok || len(out) == 0 {
		t.Error("an error response is not read")
	}
	gz := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}}, Body: io.NopCloser(strings.NewReader("\x1f\x8b"))}
	tap := newUsageTap(gz, nil)
	_, _ = io.ReadAll(gz.Body)
	if _, ok := tap.Result(); ok {
		t.Error("a compressed body is unknown")
	}
}

func TestUsageBoundsMemory(t *testing.T) {
	// A JSON response over the cap is passed on whole and counted unknown.
	big := append([]byte(`{"pad":"`), bytes.Repeat([]byte("x"), maxUsageBody+10)...)
	big = append(big, []byte(`","usage":{"input_tokens":1,"output_tokens":2}}`)...)
	_, ok, out := tapped(t, "application/json", big, 1<<16, 200)
	if ok || !bytes.Equal(out, big) {
		t.Errorf("ok=%v, body intact=%v", ok, bytes.Equal(out, big))
	}
	// A stream line over the cap is skipped, and the next event still counts.
	long := "data: {\"pad\":\"" + strings.Repeat("y", maxUsageLine+10) + "\",\"usage\":{\"input_tokens\":9,\"output_tokens\":9}}\n\n"
	tail := "data: {\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":4}}\n\n"
	u, ok, _ := tapped(t, "text/event-stream", []byte(long+tail), 1<<15, 200)
	if !ok || u != (Usage{In: 3, Out: 4}) {
		t.Errorf("%+v %v", u, ok)
	}
}

func TestUsageLastLineWithoutNewline(t *testing.T) {
	u, ok, _ := tapped(t, "text/event-stream", []byte("data: {\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":3}}"), 5, 200)
	if !ok || u != (Usage{In: 2, Out: 3}) || u.Total() != 5 {
		t.Errorf("%+v %v", u, ok)
	}
}

// The tokens of a response are charged as soon as they are known, before the
// bytes that carry them reach the client.
func TestUsageIsChargedBeforeTheClientHasIt(t *testing.T) {
	for _, c := range []struct {
		name, file, ct string
		length         bool   // the response has a Content-Length
		last           string // the text that completes the usage; "" for the end of the body
		want           []int64
	}{
		{"stream", "anthropic_stream.sse", "text/event-stream", false, `"output_tokens":42}`, []int64{181, 41}},
		{"json with a length", "anthropic_message_usage.json", "application/json", true, "", []int64{230}},
		{"json without one", "anthropic_message_usage.json", "application/json", false, "", []int64{230}},
	} {
		body := fixture(t, c.file)
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {c.ct}}, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: -1}
		if c.length {
			resp.ContentLength = int64(len(body))
		}
		var charged []int64
		tap := newUsageTap(resp, func(n int64) { charged = append(charged, n) })
		sum := func() (n int64) {
			for _, v := range charged {
				n += v
			}
			return n
		}
		var total int64
		for _, v := range c.want {
			total += v
		}
		// The first byte at which the client has all of the usage.
		complete := len(body)
		if c.last != "" {
			complete = bytes.Index(body, []byte(c.last)) + len(c.last)
		}
		var got []byte
		buf := make([]byte, 16)
		for {
			n, err := resp.Body.Read(buf)
			got = append(got, buf[:n]...)
			if (c.length || c.last != "") && len(got) >= complete && sum() != total {
				t.Errorf("%s: the client has %d of %d bytes, all the usage, and %d of %d tokens are charged", c.name, len(got), len(body), sum(), total)
				break
			}
			if err != nil {
				break
			}
		}
		if _, ok := tap.Result(); !ok || len(charged) != len(c.want) || sum() != total {
			t.Errorf("%s: charged %v, want %v", c.name, charged, c.want)
		}
		for i := range charged {
			if i < len(c.want) && charged[i] != c.want[i] {
				t.Errorf("%s: charged %v, want %v", c.name, charged, c.want)
			}
		}
	}
}

// encode compresses body as the Content-Encoding enc says.
func encode(t *testing.T, enc string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.WriteCloser
	switch enc {
	case "gzip", "x-gzip":
		w = gzip.NewWriter(&buf)
	case "deflate": // the zlib format, as RFC 9110 defines it
		w = zlib.NewWriter(&buf)
	case "raw-deflate": // what some servers send under that name
		var err error
		if w, err = flate.NewWriter(&buf, flate.DefaultCompression); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("encoding %q", enc)
	}
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// tappedEncoded is tapped for a response with a Content-Encoding.
func tappedEncoded(t *testing.T, contentType, encoding string, body []byte, chunk int) (Usage, bool, []byte) {
	t.Helper()
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {contentType}, "Content-Encoding": {encoding}}, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}
	tap := newUsageTap(resp, nil)
	var out bytes.Buffer
	buf := make([]byte, chunk)
	for {
		n, err := resp.Body.Read(buf)
		out.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	u, ok := tap.Result()
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	return u, ok, out.Bytes()
}

// A gzip or deflate response gives the usage the plain one gives, whatever
// the size of the pieces it is read in, and goes on to the client as it is.
func TestUsageOfCompressedResponses(t *testing.T) {
	for _, c := range []struct {
		file, ct string
		want     Usage
	}{
		{"openai_chat_usage.json", "application/json", Usage{In: 19, Out: 7}},
		{"openai_chat_stream.sse", "text/event-stream; charset=utf-8", Usage{In: 21, Out: 5}},
		{"anthropic_message_usage.json", "application/json", Usage{In: 150, Out: 80}},
		{"anthropic_stream.sse", "text/event-stream", Usage{In: 180, Out: 42}},
		{"openai_responses_stream.sse", "text/event-stream", Usage{In: 33, Out: 14}},
		{"gemini_generate.json", "application/json; charset=UTF-8", Usage{In: 11, Out: 18}},
		{"gemini_stream_array.json", "application/json", Usage{In: 11, Out: 6}},
	} {
		plain := fixture(t, c.file)
		for _, enc := range []string{"gzip", "x-gzip", "deflate", "raw-deflate"} {
			wire := encode(t, enc, plain)
			header := strings.TrimPrefix(enc, "raw-")
			for _, chunk := range []int{1, 5, 4096} {
				u, ok, out := tappedEncoded(t, c.ct, header, wire, chunk)
				if !ok || u != c.want {
					t.Errorf("%s as %s (chunks of %d): %+v ok=%v, want %+v", c.file, enc, chunk, u, ok, c.want)
				}
				if !bytes.Equal(out, wire) {
					t.Errorf("%s as %s: the tap changed the body", c.file, enc)
				}
			}
		}
	}
}

func TestUsageOfCompressedResponsesUnknownCases(t *testing.T) {
	body := fixture(t, "anthropic_message_usage.json")
	for _, enc := range []string{"br", "zstd", "gzip, br", "compress"} {
		if _, ok, out := tappedEncoded(t, "application/json", enc, body, 64); ok || !bytes.Equal(out, body) {
			t.Errorf("an encoding of %q is passed on and its usage is unknown (ok=%v)", enc, ok)
		}
	}
	wire := encode(t, "gzip", body)
	if _, ok, out := tappedEncoded(t, "application/json", "gzip", wire[:len(wire)/2], 16); ok || !bytes.Equal(out, wire[:len(wire)/2]) {
		t.Errorf("a gzip body cut off before its end is unknown (ok=%v)", ok)
	}
	if _, ok, _ := tappedEncoded(t, "application/json", "gzip", []byte("not gzip at all, but said to be"), 8); ok {
		t.Error("a body that is not gzip is unknown")
	}
	// A body that decompresses to more than the gateway reads is unknown, and
	// the decoder stops instead of filling the memory.
	big := append([]byte(`{"pad":"`), bytes.Repeat([]byte("x"), maxUsageBody+10)...)
	big = append(big, []byte(`","usage":{"input_tokens":1,"output_tokens":2}}`)...)
	bomb := encode(t, "gzip", big)
	if _, ok, out := tappedEncoded(t, "application/json", "gzip", bomb, 1<<12); ok || !bytes.Equal(out, bomb) {
		t.Errorf("a compressed JSON body over the cap is passed on and counted unknown (ok=%v)", ok)
	}
}

// The tokens of a compressed stream are charged when the chunk that carries
// them has been read, before the client has it, as they are for a plain one.
func TestCompressedUsageIsChargedBeforeTheClientHasIt(t *testing.T) {
	var events [][]byte
	for _, e := range []string{
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"output_tokens\":1}}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hi\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":42}}\n\n",
	} {
		events = append(events, []byte(e))
	}
	// One flushed gzip chunk per event, as a server that compresses a stream writes it.
	var wire bytes.Buffer
	zw := gzip.NewWriter(&wire)
	var sizes []int
	for _, e := range events {
		if _, err := zw.Write(e); err != nil {
			t.Fatal(err)
		}
		if err := zw.Flush(); err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, wire.Len())
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}, "Content-Encoding": {"gzip"}}, Body: pr, ContentLength: -1}
	var charged int64
	tap := newUsageTap(resp, func(n int64) { charged += n })
	go func() {
		prev := 0
		for _, end := range sizes {
			_, _ = pw.Write(wire.Bytes()[prev:end])
			prev = end
		}
		_, _ = pw.Write(wire.Bytes()[prev:])
		_ = pw.Close()
	}()
	var seen []int64
	buf := make([]byte, 1<<16)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			seen = append(seen, charged)
		}
		if err != nil {
			break
		}
	}
	if u, ok := tap.Result(); !ok || u != (Usage{In: 100, Out: 42}) || charged != 142 {
		t.Errorf("usage %+v ok=%v charged=%d", u, ok, charged)
	}
	if len(seen) < 3 || seen[0] != 101 || seen[len(seen)-1] != 142 {
		t.Errorf("tokens charged as each chunk was read: %v, want 101 from the first and 142 at the last", seen)
	}
}
