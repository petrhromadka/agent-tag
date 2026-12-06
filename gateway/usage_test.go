package gateway

import (
	"bytes"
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
