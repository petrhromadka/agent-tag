package network

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// SourceZeek is the Source of the events ReadZeek emits.
const SourceZeek = "zeek"

// ReadZeek reads a Zeek dns.log or conn.log, as the default tab separated
// text (with its #fields header) or as JSON lines (LogAscii::use_json, with
// the time as epoch seconds or as an ISO 8601 string). The two logs are told
// apart by their #path header, or in JSON by their fields: dns.log has
// "query", conn.log has "id.resp_h" and "conn_state" or "proto".
//
// Zeek sees the network and not the process: an event names a client address
// (id.orig_h) and no device, no account and no process. A dns.log row is a DNS
// event with the name (query) and the addresses of its answer (answers); only
// queries that were answered are read. A conn.log row is a connection to
// id.resp_h, with no name: the reconciler names it through the DNS answers of
// the same client or through the documented address ranges of the endpoint
// catalog. Connections the client did not originate are not distinguished by
// Zeek's default logs and are all read as connections of id.orig_h.
//
// Sources (read 2026-12-06):
//   - https://docs.zeek.org/en/current/scripts/base/protocols/dns/main.zeek.html
//     (DNS::Info: ts, uid, id, query, answers, rcode_name, ...) and
//     https://docs.zeek.org/en/current/scripts/base/protocols/conn/main.zeek.html
//     (Conn::Info);
//   - https://docs.zeek.org/en/current/log-formats.html (the TSV header with
//     #separator, #set_separator, #empty_field, #unset_field, #fields and
//     #types, and the JSON form).
func ReadZeek(r io.Reader, emit func(Event) error) error {
	br := bufio.NewReaderSize(r, 1<<20)
	if b, _ := br.Peek(3); len(b) == 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf {
		_, _ = br.Discard(3)
	}
	first, err := br.Peek(1)
	if errors.Is(err, io.EOF) {
		return nil // an empty file
	}
	if err != nil {
		return err
	}
	if first[0] == '{' {
		return readZeekJSON(br, emit)
	}
	return readZeekTSV(br, emit)
}

// zeekRow is one record of either form, by field name.
type zeekRow map[string]string

func (z zeekRow) event(source string) (Event, bool, error) {
	var kind string
	switch {
	case z["_path"] == "dns" || (z["_path"] == "" && z.has("query")):
		kind = KindDNS
	case z["_path"] == "conn" || (z["_path"] == "" && z.has("id.resp_h") && (z.has("conn_state") || z.has("proto"))):
		kind = KindConnect
	default:
		return Event{}, false, nil // another log
	}
	e := Event{Source: source, Kind: kind, Client: z["id.orig_h"]}
	var err error
	if e.Time, err = parseTime("ts", z["ts"]); err != nil {
		return Event{}, false, err
	}
	if e.Client == "" {
		return Event{}, false, errors.New("no id.orig_h")
	}
	if kind == KindDNS {
		e.Host = z["query"]
		if e.Host == "" {
			return Event{}, false, nil
		}
		if rc := z["rcode_name"]; rc != "" && !strings.EqualFold(rc, "NOERROR") {
			return Event{}, false, nil
		}
		e.Answers = splitSet(z["answers"])
		if len(e.Answers) == 0 && z["rcode_name"] == "" {
			return Event{}, false, nil
		}
	} else {
		e.RemoteIP = z["id.resp_h"]
		if p := z["id.resp_p"]; p != "" {
			e.RemotePort, _ = strconv.Atoi(p)
		}
		e.Bytes = intField(z["orig_bytes"]) + intField(z["resp_bytes"])
	}
	e.Normalize()
	return e, true, nil
}

func (z zeekRow) has(k string) bool { _, ok := z[k]; return ok }

func intField(s string) int64 {
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

// splitSet splits a Zeek set or vector as the TSV writes it (separated by the
// set separator, "," by default; the JSON form joins nothing: its arrays are
// rendered with the same separator by the caller).
func splitSet(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ---- TSV

func readZeekTSV(br *bufio.Reader, emit func(Event) error) error {
	sep, setSep, empty, unset := "\t", ",", "(empty)", "-"
	var fields []string
	path := ""
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if v, ok := strings.CutPrefix(line, "#separator "); ok {
				// the separator is written escaped (\x09) on a line that a space separates
				sep = unescape(v)
				continue
			}
			key, val, _ := strings.Cut(line, sep)
			switch key {
			case "#set_separator":
				setSep = val
			case "#empty_field":
				empty = val
			case "#unset_field":
				unset = val
			case "#path":
				path = val
			case "#fields":
				fields = strings.Split(val, sep)
			case "#close":
				fields, path = nil, ""
			}
			continue
		}
		if fields == nil {
			return fmt.Errorf("zeek line %d: a record before the #fields header (not a Zeek log in the tab separated form)", n)
		}
		cols := strings.Split(line, sep)
		row := zeekRow{"_path": path}
		for i, f := range fields {
			if i >= len(cols) {
				break
			}
			v := cols[i]
			if v == unset || v == empty {
				continue
			}
			if setSep != "," && strings.Contains(v, setSep) {
				v = strings.ReplaceAll(v, setSep, ",")
			}
			row[f] = v
		}
		e, ok, err := row.event(SourceZeek)
		if err != nil {
			return fmt.Errorf("zeek line %d: %w", n, err)
		}
		if !ok {
			continue
		}
		if err := emit(e); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("zeek line %d: %w", n+1, err)
	}
	return nil
}

// unescape reads Zeek's \xNN escapes of the separator header.
func unescape(s string) string {
	if strings.HasPrefix(s, `\x`) && len(s) == 4 {
		if v, err := strconv.ParseUint(s[2:], 16, 8); err == nil {
			return string(rune(v))
		}
	}
	return s
}

// ---- JSON

func readZeekJSON(br *bufio.Reader, emit func(Event) error) error {
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return fmt.Errorf("zeek line %d: %w", n, err)
		}
		row := zeekRow{}
		flat := map[string]any{}
		flatten("", obj, flat)
		for k, v := range flat {
			switch v := v.(type) {
			case []any:
				var parts []string
				for _, e := range v {
					if s := scalar(e); s != "" {
						parts = append(parts, s)
					}
				}
				row[k] = strings.Join(parts, ",")
			case nil:
			default:
				row[k] = scalar(v)
			}
		}
		e, ok, err := row.event(SourceZeek)
		if err != nil {
			return fmt.Errorf("zeek line %d: %w", n, err)
		}
		if !ok {
			continue
		}
		if err := emit(e); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("zeek line %d: %w", n+1, err)
	}
	return nil
}
