package network_test

import (
	"io"
	"reflect"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/telemetry/fuzzcheck"
	"github.com/petrhromadka/agent-tag/internal/telemetry/network"
)

// checkEvent asserts what the network readers promise about every event they
// emit: a source, a kind that is a DNS query or a connection, and a Normalize
// that does not change the event any more.
func checkEvent(t *testing.T, e network.Event) {
	t.Helper()
	if e.Source == "" {
		t.Fatalf("an event without a source: %+v", e)
	}
	if e.Kind != network.KindDNS && e.Kind != network.KindConnect {
		t.Fatalf("an event of kind %q: %+v", e.Kind, e)
	}
	once := e
	once.Normalize()
	twice := once
	twice.Normalize()
	if !reflect.DeepEqual(once, twice) {
		t.Fatalf("Normalize is not idempotent:\n%+v\n%+v", once, twice)
	}
}

func fuzzReader(f *testing.F, read network.Reader, globs ...string) {
	f.Helper()
	fuzzcheck.Reader(f, func(r io.Reader, emit func(network.Event) error) error { return read(r, emit) }, checkEvent, globs...)
}

// FuzzReadEvents: for any bytes, the reader of normalized network events
// never panics, reads the same bytes the same way twice, stops at the error of
// the function it emits to, and gives events of a source and a kind that
// Normalize leaves as they are. It takes an io.Reader, so it writes no file,
// and its events carry no verdict.
func FuzzReadEvents(f *testing.F) {
	fuzzReader(f, network.ReadEvents, "testdata/network-events.ndjson")
}

// FuzzReadSysmon: for any bytes, the Sysmon network connection and DNS query
// (events 3 and 22) reader never panics, reads the same bytes the same way
// twice, stops at the error of the function it emits to, and gives events of a
// known kind with a stable Normalize.
func FuzzReadSysmon(f *testing.F) {
	fuzzReader(f, network.ReadSysmon, "testdata/sysmon-net.xml")
}

// FuzzReadElastic: for any bytes, the Elastic ECS network and DNS reader never
// panics, reads the same bytes the same way twice, stops at the error of the
// function it emits to, and gives events of a known kind with a stable
// Normalize.
func FuzzReadElastic(f *testing.F) {
	fuzzReader(f, network.ReadElastic, "testdata/elastic-net.ndjson", "testdata/elastic-net.processes.ndjson")
}

// FuzzReadDefender: for any bytes, the Defender DeviceNetworkEvents reader
// never panics, reads the same bytes the same way twice, stops at the error of
// the function it emits to, and gives events of a known kind with a stable
// Normalize.
func FuzzReadDefender(f *testing.F) {
	fuzzReader(f, network.ReadDefender, "testdata/defender-net.csv")
}

// FuzzReadZeek: for any bytes, the Zeek dns.log and conn.log reader (TSV and
// JSON) never panics, reads the same bytes the same way twice, stops at the
// error of the function it emits to, and gives events of a known kind with a
// stable Normalize.
func FuzzReadZeek(f *testing.F) {
	fuzzReader(f, network.ReadZeek, "testdata/zeek-*.log")
}

// FuzzProxyReader: for any CSV and any column map that ParseProxyColumns
// accepts, the web proxy reader never panics, reads the same bytes the same
// way twice, stops at the error of the function it emits to, and gives only
// connections that name a host.
func FuzzProxyReader(f *testing.F) {
	for _, g := range []struct{ file, cols string }{
		{"testdata/proxy.csv", ""},
		{"testdata/proxy-squid-like.csv", "time=ts,client=c-ip,user=cs-username,host=cs-host,url=cs-uri,bytes=sc-bytes"},
		{"testdata/proxy-squid-like.csv", "time=ts,user=cs-username,host=cs-host"},
	} {
		fuzzcheck.SeedWith(f, g.file, g.cols)
	}
	for _, s := range fuzzcheck.Malformed() {
		f.Add([]byte(s), "")
	}
	f.Fuzz(func(t *testing.T, data []byte, spec string) {
		cols, err := network.ParseProxyColumns(spec)
		if err != nil {
			return
		}
		fuzzcheck.Body(t, data, func(r io.Reader, emit func(network.Event) error) error {
			return network.ProxyReader(cols)(r, emit)
		}, func(t *testing.T, e network.Event) {
			t.Helper()
			checkEvent(t, e)
			if e.Kind != network.KindConnect || e.Host == "" {
				t.Fatalf("a proxy event that is not a connection to a host: %+v", e)
			}
		})
	})
}

// FuzzParseProxyColumns: for any flag value, ParseProxyColumns never panics,
// and a map it accepts is written by String as a value it accepts again, to
// the same map.
func FuzzParseProxyColumns(f *testing.F) {
	for _, s := range []string{"", "time=ts,host=h", "time=ts,client=c-ip,user=cs-username,host=cs-host,url=cs-uri,bytes=sc-bytes", "time", "x=y", "time=", ",,", "host=a=b", "TIME = ts "} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		cols, err := network.ParseProxyColumns(s)
		if err != nil {
			return
		}
		again, err := network.ParseProxyColumns(cols.String())
		if err != nil || !reflect.DeepEqual(cols, again) {
			t.Fatalf("%q reads as %v, which is written as %q and reads as %v (%v)", s, cols, cols.String(), again, err)
		}
	})
}
