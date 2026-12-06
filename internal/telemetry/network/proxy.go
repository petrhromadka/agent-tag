package network

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// SourceProxy is the Source of the events a proxy reader emits.
const SourceProxy = "proxy"

// ProxyColumns maps the roles of a proxy log to the names of its CSV columns.
// The default is the role names themselves: time, host, user, url, bytes (and,
// optionally, client). A role the log has no column for is left out of the map.
type ProxyColumns map[string]string

// Roles of a proxy log's columns.
const (
	ColTime   = "time"
	ColHost   = "host"
	ColUser   = "user"
	ColURL    = "url"
	ColBytes  = "bytes"
	ColClient = "client"
)

var proxyRoles = []string{ColTime, ColHost, ColUser, ColURL, ColBytes, ColClient}

// ParseProxyColumns reads "time=ts,host=cs-host,user=cs-username,url=cs-uri,bytes=sc-bytes,client=c-ip"
// (a flag's value) into a column map. An empty string is the default map.
func ParseProxyColumns(s string) (ProxyColumns, error) {
	cols := ProxyColumns{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		role, name, ok := strings.Cut(part, "=")
		role, name = strings.ToLower(strings.TrimSpace(role)), strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, fmt.Errorf("column map entry %q: want <role>=<column name>", part)
		}
		known := false
		for _, r := range proxyRoles {
			known = known || r == role
		}
		if !known {
			return nil, fmt.Errorf("column map entry %q: the role must be one of %s", part, strings.Join(proxyRoles, ", "))
		}
		cols[role] = name
	}
	return cols, nil
}

// String renders the map as ParseProxyColumns reads it.
func (c ProxyColumns) String() string {
	var parts []string
	for _, r := range proxyRoles {
		if n, ok := c[r]; ok {
			parts = append(parts, r+"="+n)
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

func (c ProxyColumns) name(role string) string {
	if n, ok := c[role]; ok {
		return strings.ToLower(n)
	}
	return role
}

// ProxyReader returns a Reader of a web proxy's log exported as CSV with a
// header row: one request per row, with the time, the host (or the URL), the
// user, and optionally the bytes and the client address. cols says which
// column plays which role; a log without a host column gives the host of its
// URL column.
//
// A proxy sees requests, not processes: an event names a user (and a client
// address if the log has one) and nothing else, and it is judged per account
// and per client, not per process.
func ProxyReader(cols ProxyColumns) Reader {
	return func(r io.Reader, emit func(Event) error) error {
		cr := csv.NewReader(r)
		cr.FieldsPerRecord = -1
		cr.LazyQuotes = true
		head, err := cr.Read()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("proxy: CSV header: %w", err)
		}
		if len(head) > 0 {
			head[0] = strings.TrimPrefix(head[0], "\ufeff")
		}
		idx := map[string]int{}
		for i, h := range head {
			idx[strings.ToLower(strings.TrimSpace(h))] = i
		}
		at := func(role string) int {
			if i, ok := idx[cols.name(role)]; ok {
				return i
			}
			return -1
		}
		iTime, iHost, iUser, iURL, iBytes, iClient := at(ColTime), at(ColHost), at(ColUser), at(ColURL), at(ColBytes), at(ColClient)
		if iTime < 0 || (iHost < 0 && iURL < 0) {
			return fmt.Errorf("proxy: the header has no column for the time (%q) or for the host (%q) or the URL (%q); map the columns with --proxy-columns (roles: %s)",
				cols.name(ColTime), cols.name(ColHost), cols.name(ColURL), strings.Join(proxyRoles, ", "))
		}
		get := func(rec []string, i int) string {
			if i >= 0 && i < len(rec) {
				return strings.TrimSpace(rec[i])
			}
			return ""
		}
		for n := 1; ; n++ {
			rec, err := cr.Read()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return fmt.Errorf("proxy: CSV record %d: %w", n, err)
			}
			e := Event{Source: SourceProxy, Kind: KindConnect, User: get(rec, iUser), Client: get(rec, iClient), Host: get(rec, iHost), URL: get(rec, iURL)}
			if e.Time, err = parseTime(fmt.Sprintf("proxy: CSV record %d: %s", n, cols.name(ColTime)), get(rec, iTime)); err != nil {
				return err
			}
			if s := get(rec, iBytes); s != "" {
				e.Bytes, _ = strconv.ParseInt(s, 10, 64)
			}
			if !strings.Contains(e.URL, "://") && !strings.Contains(e.URL, "/") {
				e.URL = "" // a bare host in the URL column is not a URL
				if e.Host == "" {
					e.Host = get(rec, iURL)
				}
			}
			e.Normalize()
			if e.Host == "" {
				continue
			}
			if err := emit(e); err != nil {
				return err
			}
		}
	}
}
