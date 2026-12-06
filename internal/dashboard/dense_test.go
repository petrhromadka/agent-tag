package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The Overview polls every few seconds and needs the totals of the gateway log, not its newest thousand
// requests: /api/gateway?summary=1 answers the totals alone, and the full payload stays what the Gateway page reads.
func TestGatewaySummaryHasTheTotalsAndNoRequests(t *testing.T) {
	now := time.Now().UTC()
	var log strings.Builder
	for i := range 1500 {
		decision, verdict := "forwarded", "verified"
		if i%5 == 0 {
			decision, verdict = "rejected", "claim-invalid"
		}
		fmt.Fprintf(&log, `{"v":1,"time":%q,"decision":%q,"status":200,"verdict":%q,"launch_id":"l%d","path":"/anthropic/v1/messages","request_bytes":10,"response_bytes":20}`+"\n",
			now.Add(-time.Duration(1500-i)*time.Second).Format(time.RFC3339), decision, verdict, i%3)
	}
	path := filepath.Join(t.TempDir(), "gateway.jsonl")
	write(t, path, log.String())
	s := newServer(t, Source{GatewayLog: path})

	full := get(t, s, "/api/gateway", bearer)
	sum := get(t, s, "/api/gateway?summary=1", bearer)
	if full.Code != http.StatusOK || sum.Code != http.StatusOK {
		t.Fatalf("GET /api/gateway = %d, ?summary=1 = %d", full.Code, sum.Code)
	}
	if sum.Body.Len()*20 > full.Body.Len() {
		t.Errorf("the summary is %d bytes next to %d of the full payload: it should leave the requests out", sum.Body.Len(), full.Body.Len())
	}

	var raw map[string]json.RawMessage
	decode(t, sum, &raw)
	for _, k := range []string{"records", "launches", "summary"} {
		if _, ok := raw[k]; ok {
			t.Errorf("the summary carries %q: it is the totals only", k)
		}
	}
	var got GatewayTotals
	decode(t, get(t, s, "/api/gateway?summary=1", bearer), &got)
	if got.Requests != 1500 || got.Decisions["rejected"] != 300 || got.Decisions["forwarded"] != 1200 || got.Verdicts["claim-invalid"] != 300 {
		t.Errorf("summary = %+v, want 1500 requests, 300 rejected, 1200 forwarded", got)
	}
	if got.LaunchCount != 3 || got.RequestBytes != 15000 || got.ResponseBytes != 30000 || got.First == "" || got.Last == "" {
		t.Errorf("summary = %+v, want 3 launches, 15000 bytes sent, 30000 received, and the first and last time", got)
	}

	var whole GatewayPayload
	decode(t, full, &whole)
	if len(whole.Records) != gatewayRecords || whole.Requests != got.Requests || whole.LaunchCount != 3 {
		t.Errorf("full payload: %d records, %d requests, %d launches; want %d records and the same totals", len(whole.Records), whole.Requests, whole.LaunchCount, gatewayRecords)
	}

	// Each answer has its own validator: a client that holds one must not be told "not modified" for the other.
	a, b := get(t, s, "/api/gateway", bearer).Header().Get("ETag"), get(t, s, "/api/gateway?summary=1", bearer).Header().Get("ETag")
	if a == "" || b == "" || a == b {
		t.Errorf("ETags %q and %q should both be set and differ", a, b)
	}
	if again := get(t, s, "/api/gateway?summary=1", bearer).Header().Get("ETag"); again != b {
		t.Errorf("the summary's ETag changed from %q to %q with no change of the file", b, again)
	}
}

// Without a gateway log the summary says so the way the full payload does: the Overview shows its teaching card.
func TestGatewaySummaryWithoutALogIsNotFound(t *testing.T) {
	if w := get(t, newServer(t, Source{}), "/api/gateway?summary=1", bearer); w.Code != http.StatusNotFound {
		t.Errorf("GET /api/gateway?summary=1 without a log = %d, want 404", w.Code)
	}
}
