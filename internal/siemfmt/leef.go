package siemfmt

import (
	"io"
	"strconv"
	"strings"
)

// LEEF is the Log Event Extended Format 2.0 of IBM QRadar:
//
//	LEEF:2.0|Vendor|Product|Version|EventID|x09|key=value<TAB>key=value
//
// The sixth header field names the character that separates the attributes;
// x09 is the tab, which no value can hold because every value is cleaned of
// control characters first. LEEF defines no escaping for values: a value
// cannot contain the delimiter or a line break, and a pipe is only special in
// the header (IBM QRadar, Log Event Extended Format guide).

// leefHeader makes a header field safe: the pipe is the header's delimiter and
// LEEF has no escape for it, so it becomes a slash.
func leefHeader(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '|':
			b.WriteByte('/')
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r >= ' ' && r != 0x7f:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// leefValue makes the value of an attribute safe: no tab, which is the
// delimiter, and no line break.
func leefValue(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r >= ' ' && r != 0x7f:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// leefTimeFormat is the format of devTime (Java's SimpleDateFormat, which
// LEEF names): RFC 3339 with milliseconds, in UTC.
const leefTimeFormat = "yyyy-MM-dd'T'HH:mm:ss.SSSX"

// LEEF returns one event as a LEEF 2.0 line, without the line break.
func LEEF(e *Event, opt Options) string {
	var b strings.Builder
	b.WriteString("LEEF:2.0|")
	b.WriteString(leefHeader(VendorName))
	b.WriteByte('|')
	b.WriteString(leefHeader(ProductName))
	b.WriteByte('|')
	b.WriteString(leefHeader(headerText(opt.Version, MaxID)))
	b.WriteByte('|')
	b.WriteString(leefHeader(headerText(e.SignatureID(), MaxName)))
	b.WriteString("|x09|")
	attr := func(k, v string, first bool) {
		if !first {
			b.WriteByte('\t')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(leefValue(v))
	}
	attr("devTime", e.Time.UTC().Format("2006-01-02T15:04:05.000Z"), true)
	attr("devTimeFormat", leefTimeFormat, false)
	attr("cat", string(e.Kind), false)
	attr("sev", strconv.Itoa(severity10(e.Severity())), false)
	for _, f := range e.fields() {
		if f.key == "suser" {
			f.key = "usrName"
		}
		attr(f.key, f.value, false)
	}
	return b.String()
}

// WriteLEEF writes the events as LEEF 2.0, one line each.
func WriteLEEF(w io.Writer, events []Event, opt Options) error {
	for i := range events {
		if _, err := io.WriteString(w, LEEF(&events[i], opt)+"\n"); err != nil {
			return err
		}
	}
	return nil
}
