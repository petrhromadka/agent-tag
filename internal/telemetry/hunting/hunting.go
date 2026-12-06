// Package hunting reads the result of a Microsoft Defender XDR advanced
// hunting query as rows of named columns, whatever form it was saved in. The
// readers of the tables (internal/telemetry/defender for DeviceProcessEvents,
// internal/telemetry/agentsinfo for AgentsInfo) share it, so the forms are
// handled in one place.
//
// Forms read (the first byte of the input tells JSON from CSV; a UTF-8 byte
// order mark and CRLF line ends are accepted):
//
//   - CSV with a header row of column names, as saved from the results of the
//     advanced hunting page;
//   - the Microsoft Graph security/runHuntingQuery response
//     {"schema": [...], "results": [...]};
//   - the older Defender for Endpoint API response
//     {"Schema": [...], "Results": [...]};
//   - a plain JSON array of row objects, or one row object per line.
//
// Column names are matched case-insensitively. A value that is not text (a
// number, a boolean, a dynamic column's object or array) is kept as its JSON.
package hunting

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Row is one record: lower-cased column name to text.
type Row map[string]string

// Get returns the trimmed value of a column, "" when it is absent.
func (r Row) Get(col string) string { return strings.TrimSpace(r[strings.ToLower(col)]) }

// Has reports whether the record has the column.
func (r Row) Has(col string) bool { _, ok := r[strings.ToLower(col)]; return ok }

// Format says what a reader expects, for its error messages and for telling a
// CSV of another table from its own.
type Format struct {
	// Name prefixes every error ("defender").
	Name string
	// Table names the export for the error of a CSV that is none ("a
	// DeviceProcessEvents export").
	Table string
	// Known are lower-case column names; a CSV header with none of them is
	// not an export of the table.
	Known []string
	// Expected lists the columns for that error ("DeviceName, ProcessId, ...").
	Expected string
}

// Read reads one export and calls handle for every record, with its number
// (from 1).
func Read(rd io.Reader, f Format, handle func(n int, r Row) error) error {
	br := bufio.NewReaderSize(rd, 64<<10)
	if b, err := br.Peek(3); err == nil && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf {
		_, _ = br.Discard(3)
	}
	var first byte
	for {
		c, err := br.ReadByte()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			first = c
			_ = br.UnreadByte()
			break
		}
	}
	n := 0
	next := func(r Row) error {
		n++
		return handle(n, r)
	}
	if first == '[' || first == '{' {
		return readJSON(br, f, next, &n)
	}
	return readCSV(br, f, next, &n)
}

func readCSV(rd io.Reader, f Format, handle func(Row) error, n *int) error {
	cr := csv.NewReader(rd)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	head, err := cr.Read()
	if err != nil {
		return fmt.Errorf("%s: CSV header: %w", f.Name, err)
	}
	for i := range head {
		head[i] = strings.ToLower(strings.TrimSpace(head[i]))
	}
	known := false
	for _, h := range head {
		for _, k := range f.Known {
			known = known || h == k
		}
	}
	if !known {
		return fmt.Errorf("%s: not %s: the first line is not a header of column names (expected %s)", f.Name, f.Table, f.Expected)
	}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: CSV record %d: %w", f.Name, *n+1, err)
		}
		r := make(Row, len(head))
		for i, h := range head {
			if i < len(rec) {
				r[h] = rec[i]
			} else {
				r[h] = ""
			}
		}
		if err := handle(r); err != nil {
			return err
		}
	}
}

// readJSON reads a stream of JSON values: an array of rows, a response
// object with "results" (any case), or row objects one after the other.
func readJSON(rd io.Reader, f Format, handle func(Row) error, n *int) error {
	dec := json.NewDecoder(rd)
	dec.UseNumber()
	bad := func(err error) error { return fmt.Errorf("%s: JSON near record %d: %w", f.Name, *n+1, err) }
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return bad(err)
		}
		switch tok {
		case json.Delim('['):
			if err := rowsOfArray(dec, handle, bad); err != nil {
				return err
			}
		case json.Delim('{'):
			single, wrapper := Row{}, false
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return bad(err)
				}
				key, _ := kt.(string)
				if strings.EqualFold(key, "results") {
					wrapper = true
					t, err := dec.Token()
					if err != nil {
						return bad(err)
					}
					if t == nil {
						continue
					}
					if t != json.Delim('[') {
						return fmt.Errorf("%s: JSON: %q is not an array of rows", f.Name, key)
					}
					if err := rowsOfArray(dec, handle, bad); err != nil {
						return err
					}
					continue
				}
				var v any
				if err := dec.Decode(&v); err != nil {
					return bad(err)
				}
				wrapper = wrapper || strings.EqualFold(key, "schema") || strings.HasPrefix(key, "@")
				single[strings.ToLower(key)] = Text(v)
			}
			if _, err := dec.Token(); err != nil { // the closing brace
				return bad(err)
			}
			if len(single) > 0 && !wrapper {
				if err := handle(single); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("%s: JSON: unexpected %v where a row, an array of rows or a response object should start", f.Name, tok)
		}
	}
	return nil
}

func rowsOfArray(dec *json.Decoder, handle func(Row) error, bad func(error) error) error {
	for dec.More() {
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return bad(err)
		}
		r := make(Row, len(obj))
		for k, v := range obj {
			r[strings.ToLower(k)] = Text(v)
		}
		if err := handle(r); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // the closing bracket
		return bad(err)
	}
	return nil
}

// Text is the text of a decoded JSON value: a string as it is, null as
// nothing, anything else as compact JSON.
func Text(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// ErrNotJSON is returned by Object for a value that is not a JSON object.
var ErrNotJSON = errors.New("not a JSON object")

// Object decodes the text of a dynamic column that holds a JSON object. An
// empty value or "null" is an empty object.
func Object(s string) (map[string]any, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" {
		return nil, nil
	}
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, ErrNotJSON
	}
	return m, nil
}

// Array decodes the text of a dynamic column that holds a JSON array. An
// empty value or "null" is an empty array.
func Array(s string) ([]any, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" {
		return nil, nil
	}
	var a []any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&a); err != nil {
		return nil, errors.New("not a JSON array")
	}
	return a, nil
}
