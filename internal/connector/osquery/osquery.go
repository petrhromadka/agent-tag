// Package osquery is the "osquery" source of 'agent-tag reconcile --from':
// it reads the results logs of osqueryd (the filesystem logger, one JSON
// object per line) from files on this machine, for example where a log
// shipper or the osquery TLS logger endpoint collects the fleet's logs, and
// keeps the lines whose unixTime (when osqueryd logged the result) falls in
// the window. The lines go through the osquery adapter
// (internal/telemetry/osquery), which reads the event, batch and snapshot
// formats of process_events and es_process_events, so a pull means exactly
// what 'reconcile --input osquery:<file>' means for the same lines.
//
// Options:
//
//	paths   files or glob patterns (filepath.Match syntax), relative to the
//	        configuration file; rotated files (osqueryd.results.log.1, ...)
//	        and gzip-compressed ones (.gz) are read too when a pattern names
//	        them. At least one file must match.
//
// What it does not do: it does not ask osqueryd anything (osquery has no
// query API to pull from; the results log is its export), and it reads the
// whole of every matching file on every pull, keeping only the window, so
// keep the files rotated. A line without unixTime is kept in every window
// (the spool removes the duplicates). An unfinished last line, which
// osqueryd may be writing while it is read, is left for the next pull.
// Contract-tested against the documented log format, not against a live
// fleet.
package osquery

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/osquery"
)

// Type is the configuration type of the source.
const Type = "osquery"

type config struct {
	Paths []string `json:"paths"`
}

type source struct {
	env      *connector.Env
	patterns []string
}

// NewSource builds an osquery results log source.
func NewSource(raw json.RawMessage, env *connector.Env) (connector.Source, error) {
	var c config
	if err := connector.Decode(raw, &c); err != nil {
		return nil, err
	}
	if len(c.Paths) == 0 {
		return nil, errors.New(`"paths" is empty: name the osqueryd results log files`)
	}
	s := &source{env: env}
	for _, p := range c.Paths {
		p = env.Path(p)
		if _, err := filepath.Match(p, ""); err != nil {
			return nil, fmt.Errorf("paths: %q: %v", p, err)
		}
		s.patterns = append(s.patterns, p)
	}
	return s, nil
}

// Pull reads every matching file and delivers the process events of the
// lines logged in w.
func (s *source) Pull(ctx context.Context, w connector.Window, sink connector.Sink) error {
	files, err := s.files()
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		lines, err := readWindow(f, w)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if len(lines) == 0 {
			continue
		}
		if err := osquery.Read(bytes.NewReader(lines), sink.Event); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	return nil
}

func (s *source) files() ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, p := range s.patterns {
		matches, err := filepath.Glob(p)
		if err != nil {
			return nil, err
		}
		for _, m := range matches {
			if fi, err := os.Stat(m); err != nil || !fi.Mode().IsRegular() || seen[m] {
				continue
			}
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no file matches %s", strings.Join(s.patterns, ", "))
	}
	sort.Strings(out)
	return out, nil
}

// readWindow returns the lines of a results log logged in w, and the lines
// that carry no unixTime. A last line without its newline is skipped.
func readWindow(path string, w connector.Window) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		r = gz
	}
	br := bufio.NewReaderSize(r, 1<<20)
	var out bytes.Buffer
	for {
		line, err := br.ReadBytes('\n')
		if err == io.EOF {
			return out.Bytes(), nil // a line without its newline is still being written
		}
		if err != nil {
			return nil, err
		}
		if t, ok := loggedAt(line); ok && (t.Before(w.From) || !t.Before(w.To)) {
			continue
		}
		out.Write(line)
	}
}

// loggedAt reads the unixTime of a results log line.
func loggedAt(line []byte) (time.Time, bool) {
	var l struct {
		UnixTime json.RawMessage `json:"unixTime"`
	}
	if json.Unmarshal(line, &l) != nil || len(l.UnixTime) == 0 {
		return time.Time{}, false
	}
	v := strings.Trim(string(l.UnixTime), `"`)
	if _, err := strconv.ParseFloat(v, 64); err != nil {
		return time.Time{}, false
	}
	t, err := telemetry.ParseTime(v)
	return t, err == nil
}
