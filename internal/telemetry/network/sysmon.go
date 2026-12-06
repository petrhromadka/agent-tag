package network

import (
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/telemetry/sysmon"
)

// SourceSysmon is the Source of the events ReadSysmon emits.
const SourceSysmon = "sysmon-net"

// ReadSysmon reads Sysmon event 3 (network connection) and event 22 (DNS
// query) from an export in either form that internal/telemetry/sysmon reads
// (wevtutil XML, evtx_dump JSON). Other event ids are skipped, so the file of
// the process creations can be read again as it is.
//
// Event 3 is read when Initiated is true (an outbound connection); Sysmon
// writes the peer's reverse-DNS name in DestinationHostname, which is a hint
// and not the name the process asked for, so a connection counts as a
// connection to a name only through its address (the DNS answers of the same
// device, see the reconciler's DNS window) or when the hint is itself a name of
// the endpoint catalog. Event 22 names the process, the name and the
// addresses of the answer (QueryResults, entries separated by ";").
//
// Sources (read 2026-12-06):
//   - https://logtriage.app/reference/sysmon-events/3/ and /22/ (the fields of
//     both events, schema 4.90; a third-party reference of the manifest);
//   - https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon (event 3
//     is disabled by default and links the connection to the process by
//     ProcessId and ProcessGuid).
func ReadSysmon(r io.Reader, emit func(Event) error) error {
	return sysmon.Each(r, func(n int, rec sysmon.Record) error {
		if rec.ID != "3" && rec.ID != "22" {
			return nil
		}
		if rec.Provider != "" && !strings.EqualFold(rec.Provider, sysmon.Provider) {
			return nil
		}
		d := rec.Data
		for k, v := range d {
			if v == "-" {
				d[k] = ""
			}
		}
		e := Event{Source: SourceSysmon, Device: rec.Computer, Image: d["Image"], User: d["User"], EntityID: guid(d["ProcessGuid"])}
		if e.Device == "" {
			return fmt.Errorf("record %d: no System/Computer", n)
		}
		var err error
		if e.Time, err = parseTime(fmt.Sprintf("record %d: UtcTime", n), firstNonEmpty(d["UtcTime"], rec.Time)); err != nil {
			return err
		}
		if s := d["ProcessId"]; s != "" {
			if e.PID, err = strconv.Atoi(s); err != nil || e.PID < 0 {
				return fmt.Errorf("record %d: invalid ProcessId %q", n, s)
			}
		}
		if e.PID <= 0 && e.EntityID == "" {
			return fmt.Errorf("record %d: event %s names no process (no ProcessId, no ProcessGuid)", n, rec.ID)
		}
		switch rec.ID {
		case "22":
			e.Kind, e.Host = KindDNS, d["QueryName"]
			if st := d["QueryStatus"]; st != "" && st != "0" {
				return nil // the lookup failed: nothing was resolved, nothing was asked of a peer
			}
			e.Answers = queryResults(d["QueryResults"])
		default:
			if strings.EqualFold(d["Initiated"], "false") {
				return nil
			}
			e.Kind, e.Host, e.RemoteIP, e.Client = KindConnect, d["DestinationHostname"], d["DestinationIp"], d["SourceIp"]
			if p := d["DestinationPort"]; p != "" {
				e.RemotePort, _ = strconv.Atoi(p)
			}
		}
		e.Normalize()
		return emit(e)
	})
}

// queryResults returns the addresses of Sysmon's QueryResults: entries
// separated by ";", an address, or "type:  5 name" for a CNAME.
func queryResults(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if ip, err := netip.ParseAddr(part); err == nil {
			out = append(out, ip.Unmap().String())
		}
	}
	return out
}

func guid(s string) string {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "{}"))
	if s == "" {
		return ""
	}
	return "{" + s + "}"
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}
