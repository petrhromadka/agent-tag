package network_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/network"
)

const processes = "../../reconcile/testdata/egress.events.ndjson"

func read(t *testing.T, rd network.Reader, path string) []network.Event {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", path))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []network.Event
	if err := rd(f, func(e network.Event) error { out = append(out, e); return nil }); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return out
}

// golden compares the events a reader emits with testdata/<name>.golden.json.
func golden(t *testing.T, name string, events []network.Event) {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(events); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("testdata", name+".golden.json")
	if scenario.Updating() {
		if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the test with -update to create it)", err)
	}
	if !bytes.Equal(b.Bytes(), want) {
		t.Errorf("%s differs from the events read (run with -update after checking the new output)", path)
	}
}

func procInput() []scenario.Input {
	return []scenario.Input{{Format: "events", Path: processes, Read: telemetry.ReadEvents}}
}

// TestEgressSysmon: Sysmon events 22 and 3 give the findings of the four cases
// by process; the inbound connection, the failed lookups and event 1 add none.
func TestEgressSysmon(t *testing.T) {
	events := read(t, network.ReadSysmon, "sysmon-net.xml")
	golden(t, "sysmon-net", events)
	rep := scenario.RunEgress(t, procInput(), []scenario.NetInput{{Format: "sysmon-net", Path: "testdata/sysmon-net.xml", Read: network.ReadSysmon}})
	scenario.CheckEgress(t, rep, true)
	// event 3 of case 21 names no host: the DNS answer of event 22 does
	var joined bool
	for _, h := range rep.Egress.Hosts {
		if h.Host == "api.anthropic.com" && h.Events == 2 && h.Attributed == 2 {
			joined = true
		}
	}
	if !joined {
		t.Errorf("the connection by address was not named by the DNS answer: %+v", rep.Egress.Hosts)
	}
}

// TestEgressDefender: DeviceNetworkEvents rows, by device, process id and
// creation time; a github.com row is no AI endpoint, an inbound row is skipped.
func TestEgressDefender(t *testing.T) {
	events := read(t, network.ReadDefender, "defender-net.csv")
	golden(t, "defender-net", events)
	rep := scenario.RunEgress(t, procInput(), []scenario.NetInput{{Format: "defender-net", Path: "testdata/defender-net.csv", Read: network.ReadDefender}})
	scenario.CheckEgress(t, rep, true)
	if rep.Egress.Counts.Unmatched != 1 {
		t.Errorf("unmatched = %d, want the github.com row only", rep.Egress.Counts.Unmatched)
	}
}

// TestEgressElastic: ECS network and DNS documents, by entity id.
func TestEgressElastic(t *testing.T) {
	events := read(t, network.ReadElastic, "elastic-net.ndjson")
	golden(t, "elastic-net", events)
	procs := []scenario.Input{{Format: "events", Path: "testdata/elastic-net.processes.ndjson", Read: telemetry.ReadEvents}}
	rep := scenario.RunEgress(t, procs, []scenario.NetInput{{Format: "elastic-net", Path: "testdata/elastic-net.ndjson", Read: network.ReadElastic}})
	scenario.CheckEgress(t, rep, true)
}

// TestEgressNetworkEvents: the normalized format.
func TestEgressNetworkEvents(t *testing.T) {
	rep := scenario.RunEgress(t, procInput(), []scenario.NetInput{{Format: "network", Path: "testdata/network-events.ndjson", Read: network.ReadEvents}})
	scenario.CheckEgress(t, rep, true)
}

// TestEgressZeek: dns.log and conn.log as TSV and as JSON read to the same
// events, and name the same finding: the device that runs no accepted agent.
func TestEgressZeek(t *testing.T) {
	for _, form := range []struct{ name, dns, conn string }{{"tsv", "zeek-dns.log", "zeek-conn.log"}, {"json", "zeek-dns.json.log", "zeek-conn.json.log"}} {
		t.Run(form.name, func(t *testing.T) {
			dns, conn := read(t, network.ReadZeek, form.dns), read(t, network.ReadZeek, form.conn)
			if len(dns) != 4 || len(conn) != 4 {
				t.Fatalf("read %d DNS and %d connection events, want 4 each (the NXDOMAIN row is no event)", len(dns), len(conn))
			}
			golden(t, "zeek-"+form.name, append(append([]network.Event{}, dns...), conn...))
			rep := scenario.RunEgress(t, procInput(), []scenario.NetInput{
				{Format: "zeek", Path: "testdata/" + form.dns, Read: network.ReadZeek},
				{Format: "zeek", Path: "testdata/" + form.conn, Read: network.ReadZeek},
			})
			scenario.CheckEgress(t, rep, false)
			// the connections have no names: the DNS answers of the same client name them
			if rep.Egress.Counts.Matched != 8 {
				t.Errorf("matched %d events of 8", rep.Egress.Counts.Matched)
			}
		})
	}
}

// TestEgressZeekConnOnly: a connection log alone names no host; the address
// ranges of the endpoint catalog do (Anthropic documents its API ranges).
func TestEgressZeekConnOnly(t *testing.T) {
	rep := scenario.RunEgress(t, procInput(), []scenario.NetInput{{Format: "zeek", Path: "testdata/zeek-conn.log", Read: network.ReadZeek}})
	if rep.Egress.Counts.Matched != 1 || rep.Egress.Counts.Events != 4 {
		t.Fatalf("matched %d of %d events, want the Anthropic address only", rep.Egress.Counts.Matched, rep.Egress.Counts.Events)
	}
	if len(rep.Egress.Findings) != 0 {
		t.Errorf("findings = %+v: the client of the Anthropic connection runs a verified agent", rep.Egress.Findings)
	}
}

// TestEgressProxy: a proxy CSV in the default columns and in another product's,
// with a column map. Without a client address the account is all there is to
// judge by.
func TestEgressProxy(t *testing.T) {
	events := read(t, network.ProxyReader(nil), "proxy.csv")
	golden(t, "proxy", events)
	rep := scenario.RunEgress(t, procInput(), []scenario.NetInput{{Format: "proxy", Path: "testdata/proxy.csv", Read: network.ProxyReader(nil)}})
	scenario.CheckEgress(t, rep, false)

	cols, err := network.ParseProxyColumns("time=ts,client=c-ip,user=cs-username,host=cs-host,url=cs-uri,bytes=sc-bytes")
	if err != nil {
		t.Fatal(err)
	}
	rep = scenario.RunEgress(t, procInput(), []scenario.NetInput{{Format: "proxy", Path: "testdata/proxy-squid-like.csv", Read: network.ProxyReader(cols)}})
	scenario.CheckEgress(t, rep, false)

	// no client column: the account decides
	cols, _ = network.ParseProxyColumns("time=ts,user=cs-username,host=cs-host")
	rep = scenario.RunEgress(t, procInput(), []scenario.NetInput{{Format: "proxy", Path: "testdata/proxy-squid-like.csv", Read: network.ProxyReader(cols)}})
	if len(rep.Egress.Findings) != 1 || rep.Egress.Findings[0].Via != reconcile.ViaAccount || rep.Egress.Findings[0].Account != "contractor" {
		t.Errorf("findings = %+v, want one egress-unattributed of the account contractor", rep.Egress.Findings)
	}
}

func TestProxyColumnsErrors(t *testing.T) {
	for _, s := range []string{"time", "time=", "when=ts", "=x"} {
		if _, err := network.ParseProxyColumns(s); err == nil {
			t.Errorf("ParseProxyColumns(%q) = nil error", s)
		}
	}
	rd := network.ProxyReader(nil)
	err := rd(strings.NewReader("a,b\n1,2\n"), func(network.Event) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "--proxy-columns") {
		t.Errorf("a header without the columns: %v, want a hint at --proxy-columns", err)
	}
}

func TestZeekErrors(t *testing.T) {
	err := network.ReadZeek(strings.NewReader("1796120470.0\tCd1\n"), func(network.Event) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "#fields") {
		t.Errorf("a record before the header: %v", err)
	}
}

func TestReadEventsKind(t *testing.T) {
	err := network.ReadEvents(strings.NewReader(`{"time":"2026-12-01T10:00:00Z","kind":"flow","host":"x"}`+"\n"), func(network.Event) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "kind") {
		t.Errorf("an unknown kind: %v", err)
	}
}

func TestHostOf(t *testing.T) {
	for in, want := range map[string]string{
		"API.OpenAI.com.":                    "api.openai.com",
		"https://u:p@api.openai.com:443/v1/": "api.openai.com",
		"api.openai.com:8443":                "api.openai.com",
		"[2607:6bc0::1]:443":                 "2607:6bc0::1",
		"-":                                  "",
		"":                                   "",
	} {
		if got := network.HostOf(in); got != want {
			t.Errorf("HostOf(%q) = %q, want %q", in, got, want)
		}
	}
}
