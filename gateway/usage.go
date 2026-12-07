package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// Values of LogRecord.Usage.
const (
	UsageRead    = "read"
	UsageUnknown = "unknown"
)

const (
	// maxUsageBody is the most of a JSON response the gateway keeps to read
	// its usage object. A response of more is passed on untouched and its
	// usage counted as unknown.
	maxUsageBody = 8 << 20
	// maxUsageLine is the longest line of an event stream that is looked at.
	maxUsageLine = 1 << 20
)

// Usage is the token usage a response reports.
type Usage struct {
	// In counts the input tokens, cache reads and writes included; Out the
	// output tokens, reasoning included.
	In, Out int64
}

// Total returns In plus Out.
func (u Usage) Total() int64 { return u.In + u.Out }

// usageObj is the "usage" member of an OpenAI, Anthropic or compatible
// response. OpenAI chat completions say prompt_tokens and completion_tokens;
// the OpenAI Responses API and Anthropic say input_tokens and output_tokens
// (Anthropic reports cache reads and writes beside input_tokens).
type usageObj struct {
	PromptTokens     *int64 `json:"prompt_tokens"`
	CompletionTokens *int64 `json:"completion_tokens"`
	InputTokens      *int64 `json:"input_tokens"`
	OutputTokens     *int64 `json:"output_tokens"`
	CacheCreation    int64  `json:"cache_creation_input_tokens"`
	CacheRead        int64  `json:"cache_read_input_tokens"`
}

// geminiUsage is the usageMetadata member of a Gemini response; thinking
// tokens are billed as output.
type geminiUsage struct {
	Prompt     int64 `json:"promptTokenCount"`
	ToolPrompt int64 `json:"toolUsePromptTokenCount"`
	Candidates int64 `json:"candidatesTokenCount"`
	Thoughts   int64 `json:"thoughtsTokenCount"`
	Total      int64 `json:"totalTokenCount"`
}

// usageDoc is the part of a response body or stream event that holds usage:
// at the top (OpenAI, Anthropic message_delta, Gemini), in "message"
// (Anthropic message_start) or in "response" (OpenAI responses.completed).
type usageDoc struct {
	Usage         *usageObj    `json:"usage"`
	UsageMetadata *geminiUsage `json:"usageMetadata"`
	Message       *struct {
		Usage *usageObj `json:"usage"`
	} `json:"message"`
	Response *struct {
		Usage *usageObj `json:"usage"`
	} `json:"response"`
}

// merge folds what the document reports into u and reports whether it
// reported anything. Later events win: the usage of a stream is cumulative.
func (d *usageDoc) merge(u *Usage) bool {
	found := false
	apply := func(o *usageObj) {
		if o == nil {
			return
		}
		var in, out *int64
		switch {
		case o.PromptTokens != nil:
			in = o.PromptTokens
		case o.InputTokens != nil:
			v := *o.InputTokens + o.CacheCreation + o.CacheRead
			in = &v
		}
		switch {
		case o.CompletionTokens != nil:
			out = o.CompletionTokens
		case o.OutputTokens != nil:
			out = o.OutputTokens
		}
		if in != nil {
			u.In, found = *in, true
		}
		if out != nil {
			u.Out, found = *out, true
		}
	}
	apply(d.Usage)
	if d.Message != nil {
		apply(d.Message.Usage)
	}
	if d.Response != nil {
		apply(d.Response.Usage)
	}
	if g := d.UsageMetadata; g != nil && (g.Total > 0 || g.Prompt > 0 || g.Candidates > 0) {
		u.In = g.Prompt + g.ToolPrompt
		u.Out = g.Candidates + g.Thoughts
		if out := g.Total - u.In; g.Total > 0 && out > u.Out {
			u.Out = out
		}
		found = true
	}
	return found
}

// ParseUsage reads the usage of a complete non-streamed response body: a
// JSON object (OpenAI, Anthropic, Gemini), or an array of them (Gemini
// streamGenerateContent without alt=sse), whose last usage counts.
func ParseUsage(body []byte) (Usage, bool) {
	body = bytes.TrimSpace(body)
	var u Usage
	found := false
	if len(body) > 0 && body[0] == '[' {
		var docs []usageDoc
		if json.Unmarshal(body, &docs) != nil {
			return Usage{}, false
		}
		for i := range docs {
			if docs[i].merge(&u) {
				found = true
			}
		}
		return u, found
	}
	var d usageDoc
	if json.Unmarshal(body, &d) != nil {
		return Usage{}, false
	}
	found = d.merge(&u)
	return u, found
}

// usageTap passes a response body through and reads its usage on the way:
// from the whole body of a JSON response, from the events of a stream. It
// keeps no more than maxUsageBody bytes of a JSON response and one line of a
// stream, so a long stream costs no memory.
type usageTap struct {
	rc     io.ReadCloser
	stream bool
	unread bool  // the response cannot be read (compressed with an encoding the gateway does not decode, not JSON or a stream)
	length int64 // Content-Length of a JSON response; 0 when not known (and for a compressed one)
	// inf decodes a gzip or deflate response as it passes; the compressed
	// bytes go on to the client as they are.
	inf *inflater

	// charge, when set, is called with the tokens that are new since the last
	// call, as soon as they are known: when the usage event of a stream has
	// been read, or the whole JSON body of a response whose length is known.
	// That is before the bytes go on to the client, so a client that sends
	// its next request the moment it has the response is counted against the
	// budget this response used.
	charge  func(int64)
	charged int64
	parsed  bool // a JSON body was read whole and parsed
	buf     []byte
	over    bool

	line     []byte
	lineOver bool

	u     Usage
	found bool
}

// newUsageTap wraps the body of a response whose usage is to be read. It
// returns nil when the body is passed on as it is: the response is not
// successful (an error carries no usage that is billed). charge may be nil.
func newUsageTap(resp *http.Response, charge func(int64)) *usageTap {
	if resp.StatusCode < 200 || resp.StatusCode > 299 || resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	t := &usageTap{rc: resp.Body, charge: charge, length: max(resp.ContentLength, 0)}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	enc := resp.Header.Get("Content-Encoding")
	switch {
	case enc != "" && !strings.EqualFold(enc, "identity") && inflateKind(enc) == "":
		t.unread = true // br, zstd, several encodings: not decoded
	case strings.Contains(ct, "text/event-stream"):
		t.stream = true
	case strings.Contains(ct, "json"):
	default:
		t.unread = true
	}
	if kind := inflateKind(enc); kind != "" && !t.unread {
		t.length = 0 // the length of the compressed body says nothing about the decoded one
		t.inf = newInflater(kind, t.feedDecoded)
	}
	resp.Body = t
	return t
}

func (t *usageTap) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 && !t.unread {
		if t.inf != nil {
			t.inf.push(p[:n])
		} else {
			t.feed(p[:n])
		}
	}
	if err == io.EOF && t.inf != nil {
		t.endInflate()
	}
	return n, err
}

func (t *usageTap) Close() error {
	if t.inf != nil {
		t.inf.stop()
	}
	return t.rc.Close()
}

// feedDecoded is what the decoder of a compressed response gives its decoded
// bytes to. It returns false to stop decoding: a JSON body past what is kept
// can no longer be read.
func (t *usageTap) feedDecoded(p []byte) bool {
	t.feed(p)
	return t.stream || !t.over
}

// endInflate is called when the response body has been read to its end: the
// decoder is stopped, and a JSON body that was decoded whole is read now, so
// that its tokens are charged before the client has the last bytes.
func (t *usageTap) endInflate() {
	t.inf.stop()
	if !t.stream && !t.over && !t.parsed {
		t.parsed = true
		t.u, t.found = ParseUsage(t.buf)
		t.settle()
	}
}

func (t *usageTap) feed(p []byte) {
	if !t.stream {
		if t.over {
			return
		}
		if len(t.buf)+len(p) > maxUsageBody {
			t.over, t.buf = true, nil
			return
		}
		t.buf = append(t.buf, p...)
		if t.length > 0 && int64(len(t.buf)) >= t.length && !t.parsed {
			t.parsed = true
			t.u, t.found = ParseUsage(t.buf)
			t.settle()
		}
		return
	}
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			t.addLine(p)
			return
		}
		t.addLine(p[:i])
		t.endLine()
		p = p[i+1:]
	}
}

func (t *usageTap) addLine(p []byte) {
	if t.lineOver {
		return
	}
	if len(t.line)+len(p) > maxUsageLine {
		t.lineOver, t.line = true, nil
		return
	}
	t.line = append(t.line, p...)
}

// endLine looks at a finished line of an event stream: a "data:" line whose
// JSON mentions usage.
func (t *usageTap) endLine() {
	line, over := bytes.TrimSuffix(t.line, []byte("\r")), t.lineOver
	t.line, t.lineOver = t.line[:0], false
	if over {
		return
	}
	data, ok := bytes.CutPrefix(line, []byte("data:"))
	if !ok {
		return
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !bytes.Contains(data, []byte("sage")) { // usage, usageMetadata
		return
	}
	var d usageDoc
	if json.Unmarshal(data, &d) == nil && d.merge(&t.u) {
		t.found = true
		t.settle()
	}
}

// settle charges the tokens known so far that have not been charged.
func (t *usageTap) settle() {
	if t == nil || !t.found || t.charge == nil {
		return
	}
	if n := t.u.Total(); n > t.charged {
		t.charge(n - t.charged)
		t.charged = n
	}
}

// Result returns what the response reported, once its body has been read to
// the end (or as far as it was read): ok is false when it reported no usage
// that could be read.
func (t *usageTap) Result() (Usage, bool) {
	if t == nil || t.unread {
		return Usage{}, false
	}
	if t.inf != nil {
		t.inf.stop() // a body that was not read to its end: nothing decodes after this
	}
	if t.stream {
		if len(t.line) > 0 && !t.lineOver { // a last line without a newline
			t.endLine()
		}
		t.settle()
		return t.u, t.found
	}
	if t.over {
		return Usage{}, false
	}
	if !t.parsed {
		t.parsed = true
		t.u, t.found = ParseUsage(t.buf)
		t.settle()
	}
	return t.u, t.found
}
