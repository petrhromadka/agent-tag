// Package network reads network telemetry for 'agent-tag reconcile': the
// connections and DNS queries that Sysmon (events 3 and 22), Microsoft
// Defender (DeviceNetworkEvents), Elastic (ECS network and dns events), Zeek
// (dns.log and conn.log, as TSV or JSON) and a web proxy (a CSV with a column
// map) record. The reconciler joins them with its process tree and the AI
// endpoint catalog (catalog/endpoints.json) to say which process talked to
// which model API, and whether an accepted verdict stands behind it
// (docs/reconcile.md, "AI egress attribution").
//
// What the formats record differs, and the Event says so by what it leaves
// empty. Sysmon, Defender and Elastic name the process (its id, and its
// creation time or entity id), so a connection joins a process of the tree.
// Zeek and a proxy see the network, not the process: they name a client
// address or an account and nothing else, so what they show is judged per
// device or per account.
package network

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Event kinds.
const (
	// KindDNS is a DNS query; Host is the name asked for and Answers the
	// addresses of the response, when the record has them.
	KindDNS = "dns"
	// KindConnect is a connection (or an HTTP request through a proxy); Host
	// is the name the record gives for the peer, when it does.
	KindConnect = "connect"
)

// Event is one observation of network traffic of a device or a client.
// Zero values mean "not recorded".
type Event struct {
	// Source names the reader that produced the event, e.g. "sysmon-net".
	Source string `json:"source"`
	// Time is when the telemetry recorded the event.
	Time time.Time `json:"time,omitzero"`
	Kind string    `json:"kind"`
	// Device is the host name as the telemetry records it, DeviceID its own
	// id for it. Zeek and a proxy record neither.
	Device   string `json:"device,omitempty"`
	DeviceID string `json:"device_id,omitempty"`
	// Client is the address of the machine that made the connection, or what
	// a proxy log calls the client; User is the account of the process (or
	// the proxy's user).
	Client string `json:"client,omitempty"`
	User   string `json:"user,omitempty"`

	// PID, Start (the process creation time) and EntityID (Sysmon
	// ProcessGuid, Elastic process.entity_id, Defender process start key)
	// say which process; Image is its executable.
	PID      int       `json:"pid,omitempty"`
	Start    time.Time `json:"start,omitzero"`
	EntityID string    `json:"entity_id,omitempty"`
	Image    string    `json:"image,omitempty"`

	// Host is the host name of the peer (the name asked for, the name the
	// connection record gives, the host of the URL), lower case without a
	// trailing dot; URL is the full URL when the record has one; RemoteIP and
	// RemotePort are the peer's address.
	Host       string `json:"host,omitempty"`
	URL        string `json:"url,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	// Answers are the addresses a DNS response holds.
	Answers []string `json:"answers,omitempty"`
	// Bytes is the size of the exchange, when the record has one.
	Bytes int64 `json:"bytes,omitempty"`
}

// ProcessKnown reports whether the event says which process made it.
func (e *Event) ProcessKnown() bool {
	return e.PID > 0 || e.EntityID != ""
}

// Reader reads one exported file and calls emit for every event in it, like
// telemetry.Reader does for process events. Records that are not network
// events, or are of the wrong direction, are skipped.
type Reader func(r io.Reader, emit func(Event) error) error

// Normalize trims what readers leave untidy and derives Host from URL.
func (e *Event) Normalize() {
	e.Device = strings.TrimSpace(e.Device)
	e.Client = strings.TrimSpace(e.Client)
	e.Host = HostOf(e.Host)
	if e.Host == "" && e.URL != "" {
		e.Host = HostOf(e.URL)
	}
	if e.Host == "" && e.Kind == KindDNS {
		return
	}
	if ip, err := netip.ParseAddr(e.RemoteIP); err == nil {
		e.RemoteIP = ip.Unmap().String()
	}
}

// HostOf returns the lower case host name of s, which is a host name, a host
// and a port, or a URL; an IP address literal is returned as it is.
func HostOf(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return ""
	}
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.IndexByte(s, ']'); i > 0 {
			return strings.ToLower(s[1:i])
		}
	}
	if i := strings.LastIndexByte(s, ':'); i > 0 && strings.Count(s, ":") == 1 {
		s = s[:i]
	}
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

// IsIP reports whether s is an IP address literal.
func IsIP(s string) bool {
	_, err := netip.ParseAddr(strings.TrimSpace(s))
	return err == nil
}

// parseTime reads a time of an export for the error of a reader.
func parseTime(what, s string) (time.Time, error) {
	t, err := telemetry.ParseTime(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: %w", what, err)
	}
	return t, nil
}

// SourceEvents is the Source of the events ReadEvents reads when they name none.
const SourceEvents = "network"

// ReadEvents reads normalized network events, one JSON object per line (the
// "network" input format of 'agent-tag reconcile'): the Event type as it is
// written here. Blank lines are skipped. It is the format for telemetry that
// has no reader of its own: a script turns the product's export into these
// lines.
func ReadEvents(r io.Reader, emit func(Event) error) error {
	return telemetry.EachLine(r, func(n int, line []byte) error {
		var e Event
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if e.Source == "" {
			e.Source = SourceEvents
		}
		if e.Kind != KindDNS && e.Kind != KindConnect {
			return fmt.Errorf("line %d: kind must be %q or %q, not %q", n, KindDNS, KindConnect, e.Kind)
		}
		return emit(e)
	})
}
