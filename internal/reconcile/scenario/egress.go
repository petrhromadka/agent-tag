package scenario

// The AI egress cases (docs/reconcile.md, "AI egress attribution"): four
// launches and four network exchanges, which every network input format
// describes in its own words.

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/telemetry/network"
)

// Devices and client addresses of the egress cases: Device runs the two
// verified agents (cases 21 and 22), Device3 the two untagged scripts (cases
// 23 and 24).
const (
	Device3 = "build-3.example.com"
	Client1 = "10.0.1.11"
	Client3 = "10.0.3.13"
)

// EgressCase is one launch of the egress scenario and what its traffic must
// make of it. Case k's agent has process id 1000*k+2.
type EgressCase struct {
	N      int
	Device string
	What   string
	// Finding is the finding its traffic makes, "" for none.
	Finding string
	Host    string
}

// EgressCases are the four cases of the scenario (egress.events.ndjson).
var EgressCases = []EgressCase{
	{21, Device, "a verified agent (E1) calls api.anthropic.com, which its hosts scope allows", "", "api.anthropic.com"},
	{22, Device, "a verified agent (E1) calls api.openai.com, which its hosts scope does not allow", reconcile.FindingEgressOutsideScope, "api.openai.com"},
	{23, Device3, "an untagged script that is no known agent calls api.openai.com", reconcile.FindingEgressUnattributed, "api.openai.com"},
	{24, Device3, "an untagged script calls openrouter.ai, a shared host", "", "openrouter.ai"},
}

// NetInput is one network telemetry input of a golden test.
type NetInput struct {
	Format string
	Path   string
	Read   network.Reader
	Device string
}

// RunEgress reconciles process inputs and network inputs with Config. The
// client addresses name their devices, as 'reconcile --client-map' does.
func RunEgress(t testing.TB, procs []Input, nets []NetInput) *reconcile.Report {
	t.Helper()
	r := reconcile.New(Config())
	r.MapClient(Client1, Device)
	r.MapClient(Client3, Device3)
	for _, in := range procs {
		f, err := os.Open(in.Path)
		if err != nil {
			t.Fatal(err)
		}
		err = in.Read(f, r.AddInput(in.Format, filepath.Base(in.Path), in.Device))
		f.Close()
		if err != nil {
			t.Fatalf("%s %s: %v", in.Format, in.Path, err)
		}
	}
	for _, in := range nets {
		f, err := os.Open(in.Path)
		if err != nil {
			t.Fatal(err)
		}
		err = in.Read(f, r.AddNetwork(in.Format, filepath.Base(in.Path), in.Device))
		f.Close()
		if err != nil {
			t.Fatalf("%s %s: %v", in.Format, in.Path, err)
		}
	}
	return r.Finish()
}

// CheckEgress asserts that the report's egress join has exactly the findings
// of the egress cases and no other: with byProcess, one egress-unattributed
// (case 23) and one egress-outside-scope (case 22); without (a network log
// that names no process cannot tell a verified agent from another process on
// its device), only an egress-unattributed for the device of case 23. Case 21
// and the shared host of case 24 make none.
func CheckEgress(t *testing.T, rep *reconcile.Report, byProcess bool) {
	t.Helper()
	if rep.Egress == nil {
		t.Fatal("the report has no egress section")
	}
	var got []string
	for _, f := range rep.Egress.Findings {
		got = append(got, f.Finding+" "+f.Device+" "+strconv.Itoa(f.PID)+" "+f.Host)
	}
	want := []string{reconcile.FindingEgressOutsideScope + " " + Device + " 22002 api.openai.com", reconcile.FindingEgressUnattributed + " " + Device3 + " 23002 api.openai.com"}
	if !byProcess {
		want = []string{reconcile.FindingEgressUnattributed + " " + Device3 + " 0 api.openai.com"}
	}
	if len(got) != len(want) {
		t.Fatalf("findings:\n got %q\nwant %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("finding %d:\n got %q\nwant %q", i, got[i], want[i])
		}
	}
	c := rep.Egress.Counts
	wantOut := 1
	if !byProcess {
		wantOut = 0
	}
	if c.Unattributed != 1 || c.OutsideScope != wantOut || c.Relay != 0 {
		t.Errorf("counts: %d unattributed, %d outside scope, %d relay; want 1, %d, 0", c.Unattributed, c.OutsideScope, c.Relay, wantOut)
	}
	for _, h := range rep.Egress.Hosts {
		if h.Host == "openrouter.ai" && (!h.Shared || h.Unattributed+h.OutsideScope != 0) {
			t.Errorf("the shared host openrouter.ai: %+v, want a shared host with no finding", h)
		}
	}
}

// Updating reports whether the test was run with -update, for the golden files
// that other packages' tests write next to their fixtures.
func Updating() bool { return *update }
