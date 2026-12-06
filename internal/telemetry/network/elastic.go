package network

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// SourceElastic is the Source of the events ReadElastic emits.
const SourceElastic = "elastic-net"

// ReadElastic reads network and DNS events in the Elastic Common Schema as
// exported from Elasticsearch, in the forms internal/telemetry/elastic reads
// (documents, search hits, a whole _search response, a JSON array, nested
// objects or flattened dotted keys). Elastic Defend, Winlogbeat with Sysmon,
// Packetbeat and Auditbeat write these fields.
//
// A document is a DNS event when it has dns.question.name, and a connection
// when its event.category holds "network" and it names a peer (destination.domain,
// url.domain or url.full, tls.client.server_name, or destination.ip). Inbound
// traffic (network.direction ingress or inbound, event.action
// connection_accepted) is skipped. The process is process.pid with
// process.start and process.entity_id; the device is host.name (else
// host.hostname) and host.id; the client address is source.ip (else the first
// host.ip). A DNS response's addresses are dns.resolved_ip and the data of
// dns.answers.
//
// Sources (read 2026-12-06):
//   - https://github.com/elastic/ecs/blob/main/docs/reference/ecs-dns.md,
//     ecs-destination.md, ecs-url.md, ecs-tls.md, ecs-network.md, ecs-process.md
//     (the fields);
//   - https://github.com/elastic/endpoint-package/tree/main/custom_documentation/doc/endpoint/network
//     (Elastic Defend's network events and their event.action values).
func ReadElastic(r io.Reader, emit func(Event) error) error {
	br := bufio.NewReaderSize(r, 1<<20)
	if b, _ := br.Peek(3); bytes.Equal(b, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = br.Discard(3)
	}
	dec := json.NewDecoder(br)
	dec.UseNumber()
	rd := &ecsReader{emit: emit}
	for n := 1; ; n++ {
		var v any
		err := dec.Decode(&v)
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("record %d: %w", n, err)
		}
		if err := rd.value(n, v); err != nil {
			return err
		}
	}
	if rd.docs > 0 && !rd.ecs {
		return fmt.Errorf("not Elastic ECS output: none of the %d documents has an ECS field (@timestamp, event, host, process, dns or destination)", rd.docs)
	}
	return nil
}

type ecsReader struct {
	emit func(Event) error
	docs int
	ecs  bool
}

func (rd *ecsReader) value(n int, v any) error {
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			if err := rd.value(n, e); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		if rs, ok := v["responses"].([]any); ok {
			return rd.value(n, rs)
		}
		if h, ok := v["hits"].(map[string]any); ok {
			if list, ok := h["hits"].([]any); ok {
				return rd.value(n, list)
			}
		}
		if src, ok := v["_source"].(map[string]any); ok {
			return rd.doc(n, src)
		}
		return rd.doc(n, v)
	}
	return fmt.Errorf("record %d: not a JSON object or array", n)
}

func flatten(prefix string, m map[string]any, out map[string]any) {
	for k, v := range m {
		key := prefix + k
		if sub, ok := v.(map[string]any); ok {
			flatten(key+".", sub, out)
			continue
		}
		out[key] = v
	}
}

type ecsDoc map[string]any

func (d ecsDoc) str(key string) string { return scalar(d[key]) }

func scalar(v any) string {
	switch v := v.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	case []any:
		if len(v) > 0 {
			return scalar(v[0])
		}
	}
	return ""
}

func (d ecsDoc) list(key string) []string {
	switch v := d[key].(type) {
	case []any:
		var out []string
		for _, e := range v {
			if s := scalar(e); s != "" {
				out = append(out, s)
			}
		}
		return out
	case nil:
		return nil
	}
	if s := d.str(key); s != "" {
		return []string{s}
	}
	return nil
}

func (rd *ecsReader) doc(n int, m map[string]any) error {
	rd.docs++
	d := ecsDoc{}
	flatten("", m, d)
	for _, k := range []string{"@timestamp", "event.category", "host.name", "process.pid", "dns.question.name", "destination.ip"} {
		if _, ok := d[k]; ok {
			rd.ecs = true
		}
	}
	e := Event{Source: SourceElastic, Device: firstNonEmpty(d.str("host.name"), d.str("host.hostname")), DeviceID: d.str("host.id"),
		User: firstNonEmpty(d.str("user.name"), d.str("process.user.name")), Image: firstNonEmpty(d.str("process.executable"), d.str("process.name")),
		EntityID: d.str("process.entity_id")}
	if dir := strings.ToLower(d.str("network.direction")); dir == "ingress" || dir == "inbound" {
		return nil
	}
	if strings.Contains(strings.ToLower(d.str("event.action")), "accepted") {
		return nil
	}
	e.Client = firstNonEmpty(d.str("source.ip"), firstOf(d.list("host.ip")))
	switch {
	case d.str("dns.question.name") != "":
		e.Kind, e.Host = KindDNS, d.str("dns.question.name")
		e.Answers = append(e.Answers, d.list("dns.resolved_ip")...)
		e.Answers = append(e.Answers, answersData(m)...)
	case hasCategory(d, "network"):
		e.Kind = KindConnect
		e.Host = firstNonEmpty(d.str("destination.domain"), d.str("tls.client.server_name"), d.str("url.domain"))
		e.URL = d.str("url.full")
		e.RemoteIP = d.str("destination.ip")
		if p := d.str("destination.port"); p != "" {
			e.RemotePort, _ = strconv.Atoi(p)
		}
		e.Bytes = bytesOf(d)
		if e.Host == "" && e.URL == "" && e.RemoteIP == "" {
			return nil
		}
	default:
		return nil
	}
	if e.Device == "" {
		return fmt.Errorf("record %d: no host.name", n)
	}
	var err error
	if e.Time, err = parseTime(fmt.Sprintf("record %d: @timestamp", n), d.str("@timestamp")); err != nil {
		return err
	}
	if p := d.str("process.pid"); p != "" {
		if e.PID, err = strconv.Atoi(p); err != nil || e.PID < 0 {
			return fmt.Errorf("record %d: invalid process.pid %q", n, p)
		}
	}
	if s := d.str("process.start"); s != "" {
		if e.Start, err = parseTime(fmt.Sprintf("record %d: process.start", n), s); err != nil {
			return err
		}
	}
	if !e.ProcessKnown() {
		return nil // an event of the network, not of a process: Packetbeat's, for one
	}
	e.Normalize()
	return rd.emit(e)
}

func hasCategory(d ecsDoc, want string) bool {
	for _, c := range d.list("event.category") {
		if strings.EqualFold(c, want) {
			return true
		}
	}
	return false
}

func firstOf(list []string) string {
	if len(list) > 0 {
		return list[0]
	}
	return ""
}

func bytesOf(d ecsDoc) int64 {
	if v, err := strconv.ParseInt(d.str("network.bytes"), 10, 64); err == nil {
		return v
	}
	return 0
}

// answersData returns dns.answers[].data of a document that has the answers as
// an array of objects (flattening leaves arrays alone).
func answersData(m map[string]any) []string {
	raw := m["dns"]
	if obj, ok := raw.(map[string]any); ok {
		raw = obj["answers"]
	} else {
		raw = m["dns.answers"]
	}
	var out []string
	if list, ok := raw.([]any); ok {
		for _, a := range list {
			if obj, ok := a.(map[string]any); ok {
				if s := scalar(obj["data"]); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}
