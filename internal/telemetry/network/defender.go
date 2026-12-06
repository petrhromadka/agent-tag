package network

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/telemetry/hunting"
)

// SourceDefender is the Source of the events ReadDefender emits.
const SourceDefender = "defender-net"

var defenderFormat = hunting.Format{
	Name:     "defender-net",
	Table:    "a DeviceNetworkEvents export",
	Known:    []string{"devicename", "remoteurl", "remoteip", "initiatingprocessid", "initiatingprocessfilename"},
	Expected: "Timestamp, DeviceName, ActionType, RemoteIP, RemotePort, RemoteUrl, LocalIP, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessFolderPath, InitiatingProcessFileName",
}

// ReadDefender reads a Microsoft Defender XDR advanced hunting export of the
// DeviceNetworkEvents table, in the forms internal/telemetry/hunting reads
// (CSV with a header, the Graph or the Defender for Endpoint API response, a
// JSON array or one row per line).
//
// Every outbound record is an event. A record's host is RemoteUrl (a host name
// or a URL; Defender fills it for connections it could name), and for the
// inspection action types it is read from AdditionalFields when that JSON has
// a "query" (DnsConnectionInspected), "server_name" or "host" member. Inbound
// action types (InboundConnectionAccepted, ListeningConnectionCreated, ...) are
// skipped. The process is the initiating process: InitiatingProcessId with
// InitiatingProcessCreationTime, which join the process tree by device, id and
// start time. DeviceName is the device's FQDN and DeviceId its service id;
// LocalIP is the client address.
//
// Sources (read 2026-12-06):
//   - https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table
//     (the columns; the ActionType values are only in the portal's schema
//     reference, and the AdditionalFields keys are not documented, so those
//     are read as practitioners show them and are best effort).
//
// The fixtures are synthetic; the reader has not run against a live tenant.
func ReadDefender(r io.Reader, emit func(Event) error) error {
	return hunting.Read(r, defenderFormat, func(n int, row hunting.Row) error {
		action := row.Get("ActionType")
		if isInbound(action) {
			return nil
		}
		e := Event{
			Source: SourceDefender, Kind: KindConnect, Device: row.Get("DeviceName"), DeviceID: row.Get("DeviceId"),
			Client: row.Get("LocalIP"), RemoteIP: row.Get("RemoteIP"), Image: joinPath(row.Get("InitiatingProcessFolderPath"), row.Get("InitiatingProcessFileName")),
			User: defenderUser(row),
		}
		if e.Device == "" {
			return fmt.Errorf("defender-net record %d: no DeviceName", n)
		}
		var err error
		if e.Time, err = parseTime(fmt.Sprintf("defender-net record %d: Timestamp", n), row.Get("Timestamp")); err != nil {
			return err
		}
		if s := row.Get("InitiatingProcessId"); s != "" {
			if e.PID, err = strconv.Atoi(s); err != nil || e.PID < 0 {
				return fmt.Errorf("defender-net record %d: invalid InitiatingProcessId %q", n, s)
			}
		}
		if s := row.Get("InitiatingProcessCreationTime"); s != "" {
			if e.Start, err = parseTime(fmt.Sprintf("defender-net record %d: InitiatingProcessCreationTime", n), s); err != nil {
				return err
			}
		}
		if s := row.Get("RemotePort"); s != "" {
			e.RemotePort, _ = strconv.Atoi(s)
		}
		e.Host = row.Get("RemoteUrl")
		if strings.Contains(e.Host, "/") {
			e.URL = e.Host
		}
		if extra := additionalFields(row.Get("AdditionalFields")); extra != nil {
			if q, ok := extra["query"].(string); ok && q != "" && strings.Contains(action, "Dns") {
				e.Kind, e.Host = KindDNS, q
			}
			if e.Host == "" {
				for _, k := range []string{"server_name", "host"} {
					if v, ok := extra[k].(string); ok && v != "" {
						e.Host = v
						break
					}
				}
			}
		}
		e.Normalize()
		return emit(e)
	})
}

// isInbound says whether an ActionType is about a connection the device
// accepted or a listener it opened.
func isInbound(action string) bool {
	a := strings.ToLower(action)
	return strings.HasPrefix(a, "inbound") || strings.HasPrefix(a, "listening")
}

func defenderUser(row hunting.Row) string {
	name := row.Get("InitiatingProcessAccountName")
	if d := row.Get("InitiatingProcessAccountDomain"); d != "" && name != "" {
		return d + `\` + name
	}
	return name
}

func joinPath(folder, name string) string {
	if folder == "" || name == "" {
		return firstNonEmpty(folder, name)
	}
	if strings.HasSuffix(strings.ToLower(folder), strings.ToLower(name)) {
		return folder
	}
	sep := "/"
	if strings.Contains(folder, `\`) {
		sep = `\`
	}
	return strings.TrimRight(folder, `/\`) + sep + name
}

// additionalFields parses the AdditionalFields column: a JSON object, or the
// array of one object that some exports wrap it in. It returns nil for
// anything else.
func additionalFields(s string) map[string]any {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(s), &obj); err == nil {
		return obj
	}
	var arr []map[string]any
	if err := json.Unmarshal([]byte(s), &arr); err == nil && len(arr) > 0 {
		return arr[0]
	}
	return nil
}
