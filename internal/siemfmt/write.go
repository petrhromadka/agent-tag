package siemfmt

import (
	"fmt"
	"io"
	"strings"
)

// Format is a SIEM event format.
type Format string

// The formats.
const (
	FormatOCSF Format = "ocsf"
	FormatCEF  Format = "cef"
	FormatLEEF Format = "leef"
)

// Formats lists the formats for a usage text: "ocsf, cef or leef".
const Formats = "ocsf, cef or leef"

// ParseFormat reads the name of a format.
func ParseFormat(s string) (Format, error) {
	switch f := Format(strings.ToLower(strings.TrimSpace(s))); f {
	case FormatOCSF, FormatCEF, FormatLEEF:
		return f, nil
	}
	return "", fmt.Errorf("unknown event format %q: want %s", s, Formats)
}

// Is reports whether s names a SIEM event format.
func Is(s string) bool {
	_, err := ParseFormat(s)
	return err == nil
}

// FileName is the name of the file a format is written to ("events.ocsf.ndjson").
func (f Format) FileName() string {
	switch f {
	case FormatOCSF:
		return "events.ocsf.ndjson"
	case FormatCEF:
		return "events.cef"
	}
	return "events.leef"
}

// Write writes the events in the format, one line each.
func Write(w io.Writer, f Format, events []Event, opt Options) error {
	switch f {
	case FormatOCSF:
		return WriteOCSF(w, events, opt)
	case FormatCEF:
		return WriteCEF(w, events, opt)
	case FormatLEEF:
		return WriteLEEF(w, events, opt)
	}
	return fmt.Errorf("unknown event format %q", f)
}
