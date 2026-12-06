package siemfmt

import (
	"io"
	"strconv"
	"strings"
)

// CEF is the Common Event Format of ArcSight (CEF version 0), the line format
// that Splunk, Microsoft Sentinel, Elastic, Wazuh and most syslog pipelines
// parse:
//
//	CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|key=value key=value
//
// The header escapes the backslash and the pipe with a backslash. A value in
// the extension escapes the backslash and the equals sign, and writes a line
// break as \n or \r; only a value may span lines this way, so every record is
// one line (CEF implementation standard, SIEM SmartConnector, version 27).

// cefHeader escapes one field of the header.
func cefHeader(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '|':
			b.WriteString(`\|`)
		case '\n', '\r':
			b.WriteByte(' ')
		default:
			if r >= ' ' && r != 0x7f {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// cefValue escapes the value of an extension key.
func cefValue(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '=':
			b.WriteString(`\=`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r >= ' ' && r != 0x7f {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// CEF returns one event as a CEF line, without the line break.
func CEF(e *Event, opt Options) string {
	var b strings.Builder
	b.WriteString("CEF:0|")
	b.WriteString(cefHeader(VendorName))
	b.WriteByte('|')
	b.WriteString(cefHeader(ProductName))
	b.WriteByte('|')
	b.WriteString(cefHeader(headerText(opt.Version, MaxID)))
	b.WriteByte('|')
	b.WriteString(cefHeader(headerText(e.SignatureID(), MaxName)))
	b.WriteByte('|')
	b.WriteString(cefHeader(headerText(e.Title(), MaxName)))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(severity10(e.Severity())))
	b.WriteString("|rt=")
	b.WriteString(strconv.FormatInt(ms(e.Time), 10))
	for _, f := range e.fields() {
		b.WriteByte(' ')
		b.WriteString(f.key)
		b.WriteByte('=')
		b.WriteString(cefValue(f.value))
	}
	return b.String()
}

// WriteCEF writes the events as CEF, one line each.
func WriteCEF(w io.Writer, events []Event, opt Options) error {
	for i := range events {
		if _, err := io.WriteString(w, CEF(&events[i], opt)+"\n"); err != nil {
			return err
		}
	}
	return nil
}
