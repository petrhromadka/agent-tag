package gateway

import (
	"strings"
	"testing"
)

// The detail of a verification can quote what the client sent. The log holds
// a bounded, escaped copy (CodeQL go/clear-text-logging, docs/limits.md).

func TestEncodeLogDetail(t *testing.T) {
	long := strings.Repeat("a", maxLogDetail+50)
	for _, tt := range []struct{ in, want string }{
		{"the request carries no agent-tag launch proof", "the request carries no agent-tag launch proof"},
		{"signature fields: unexpected character 'é' at 12", "signature fields: unexpected character 'é' at 12"},
		{"a\r\nb", "a%0D%0Ab"},
		{"a\x00b\x7fc", "a%00b%7Fc"},
		{"a\xffb", "a%FFb"},
		{long, long[:maxLogDetail]},
		{strings.Repeat("é", maxLogDetail), strings.Repeat("é", maxLogDetail/2)}, // a cut never splits a character
		{strings.Repeat("\n", maxLogDetail), strings.Repeat("%0A", maxLogDetail/3)},
	} {
		got := encodeLogDetail(tt.in)
		if got != tt.want {
			t.Errorf("encodeLogDetail(%.40q) = %.60q, want %.60q", tt.in, got, tt.want)
		}
		if len(got) > maxLogDetail {
			t.Errorf("encodeLogDetail(%.40q): %d bytes, more than %d", tt.in, len(got), maxLogDetail)
		}
	}
}

func TestSetResultEncodesDetail(t *testing.T) {
	var rec LogRecord
	rec.setResult(Result{
		Verdict: VerdictClaimInvalid, Reason: ReasonMalformed,
		Detail: "signature fields: bad value\n{\"decision\":\"allowed\"} " + strings.Repeat("x", 2*maxLogDetail),
	})
	if strings.ContainsAny(rec.Detail, "\r\n") {
		t.Errorf("the logged detail has a line break: %.80q", rec.Detail)
	}
	if len(rec.Detail) > maxLogDetail {
		t.Errorf("the logged detail is %d bytes, more than %d", len(rec.Detail), maxLogDetail)
	}
	if rec.Verdict != VerdictClaimInvalid || rec.Reason != ReasonMalformed {
		t.Errorf("verdict %q, reason %q: setResult changed them", rec.Verdict, rec.Reason)
	}
}
