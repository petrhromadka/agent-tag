package telemetry

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// timeLayouts are the textual time formats exported telemetry uses. Times
// without a zone are UTC, which is what every supported product exports.
var timeLayouts = []string{
	time.RFC3339Nano,                 // 2026-12-04T10:11:12.1234567Z, Defender, Elastic
	"2006-01-02T15:04:05.999999999",  // ISO 8601 without a zone
	"2006-01-02 15:04:05.999999999Z", // ISO 8601 with a space and a Z
	"2006-01-02 15:04:05.999999999",  // Sysmon UtcTime: 2026-12-04 10:11:12.123
	"2006-01-02 15:04:05.999999999 -0700 MST",
}

// ParseTime parses a time as exported telemetry writes it: RFC 3339 with
// any number of fractional digits, ISO 8601 without a zone (taken as UTC),
// or a Unix time in seconds (optionally fractional, as Falcon writes
// ProcessStartTime) or milliseconds (13 digits or more, as Falcon writes
// timestamp). The result is UTC.
func ParseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, errors.New("empty time")
	}
	if isNumber(s) {
		return parseEpoch(s)
	}
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized time %q", s)
}

func isNumber(s string) bool {
	dot := false
	for i, c := range s {
		switch {
		case c >= '0' && c <= '9':
		case c == '.' && !dot && i > 0:
			dot = true
		default:
			return false
		}
	}
	return true
}

// parseEpoch reads Unix seconds, or milliseconds when the integer part has
// 13 or more digits (seconds reach 13 digits only in the year 33658).
func parseEpoch(s string) (time.Time, error) {
	intPart, frac, _ := strings.Cut(s, ".")
	if len(intPart) >= 13 {
		ms, err := strconv.ParseInt(intPart, 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("invalid time %q", s)
		}
		return time.UnixMilli(ms).UTC(), nil
	}
	sec, err := strconv.ParseInt(intPart, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid time %q", s)
	}
	var nsec int64
	if frac != "" {
		if len(frac) > 9 {
			frac = frac[:9]
		}
		f, err := strconv.ParseInt(frac, 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("invalid time %q", s)
		}
		nsec = f * int64(math.Pow10(9-len(frac)))
	}
	return time.Unix(sec, nsec).UTC(), nil
}

// FormatTime renders a time the way reconcile outputs and the normalized
// schema write it: RFC 3339 UTC with as many fractional digits as needed.
func FormatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
