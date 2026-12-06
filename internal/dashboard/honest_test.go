package dashboard

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An empty fleet directory has no newest report: the JSON leaves the times
// out instead of printing Go's zero time, which the page would read as a date
// 739,955 days ago.
func TestAnEmptyFleetHasNoZeroTimeAnywhere(t *testing.T) {
	s := fleetServer(t, t.TempDir())
	for _, p := range []string{"/api/fleet", "/api/fleet/hosts", "/api/fleet/changes"} {
		w := get(t, s, p, bearer)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", p, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "0001-01-01") {
			t.Errorf("GET %s has Go's zero time: %s", p, w.Body)
		}
	}
	var over struct {
		First *string `json:"first"`
		Last  *string `json:"last"`
	}
	fleetGet(t, s, "/api/fleet", &over)
	if over.First != nil || over.Last != nil {
		t.Errorf("an empty fleet has first %v and last %v, want neither", over.First, over.Last)
	}
}

// A gateway log written by a clock that runs ahead of this machine's says so:
// the count and how far ahead its newest request is.
func TestAGatewayLogWithTimesInTheFutureIsMarkedAhead(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	line := func(at time.Time) string {
		return `{"v":1,"time":"` + at.Format(time.RFC3339) + `","decision":"forwarded","status":200}` + "\n"
	}
	path := filepath.Join(t.TempDir(), "gateway.jsonl")
	write(t, path, line(now.Add(-time.Hour))+line(now.Add(time.Minute))+line(now.Add(7*time.Hour))+line(now.Add(7*time.Hour+30*time.Minute)))
	p, err := loadGatewayAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Ahead == nil || p.Ahead.Requests != 2 || p.Ahead.Seconds != int64((7*time.Hour+30*time.Minute)/time.Second) {
		t.Errorf("ahead = %+v, want 2 requests, the newest 7 h 30 min ahead (a minute of skew is tolerated)", p.Ahead)
	}

	write(t, path, line(now.Add(-time.Hour))+line(now.Add(ClockTolerance)))
	p, err = loadGatewayAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Ahead != nil {
		t.Errorf("ahead = %+v, want none within the tolerance", p.Ahead)
	}
}

func TestTheGatewayRouteReadsTheLogAgainstTheServersClock(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "gateway.jsonl")
	write(t, path, `{"v":1,"time":"2026-12-06T17:00:00Z","decision":"forwarded","status":200}`+"\n")
	s := newServer(t, Source{GatewayLog: path})
	s.now = func() time.Time { return now }
	var p GatewayPayload
	decode(t, get(t, s, "/api/gateway", bearer), &p)
	if p.Ahead == nil || p.Ahead.Requests != 1 || p.Ahead.Seconds != 7*3600 {
		t.Errorf("ahead = %+v, want 1 request 7 h ahead", p.Ahead)
	}
}
