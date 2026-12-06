package dashboard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/internal/fleet"
)

// The fleet pages read a directory of reports that hosts drop (see package
// fleet). The directory is named on the command line, never by a request; the
// requests only choose which host, which two moments, how many days.

const (
	// fleetTTL is how long the directory listing answers requests before it is
	// looked at again: listing thousands of files is cheap but not free.
	fleetTTL = 2 * time.Second
	// fleetBlobTTL is how long a built payload answers requests while the
	// directory does not change: ages and staleness move with the clock.
	fleetBlobTTL = 15 * time.Second
	// maxFleetDays bounds the trend a request can ask for.
	maxFleetDays     = 365
	defaultFleetDays = 30
	maxFleetBlobs    = 96
	maxKeyLen        = 400
)

// fleetState is the dashboard's view of the fleet directory: the index that
// remembers what it read, the model of the last listing and the payloads built
// from that model.
type fleetState struct {
	mu      sync.Mutex
	ix      *fleet.Index
	model   *fleet.Model
	checked time.Time

	blobMu sync.Mutex
	blobs  map[string]*fleetBlob
}

type fleetBlob struct {
	gen  uint64
	at   time.Time
	blob *blob
}

func (s *Server) fleet() *fleetState {
	s.fleetOnce.Do(func() {
		if s.src.Fleet != "" {
			s.fleetSt = &fleetState{ix: fleet.NewIndex(s.src.Fleet), blobs: map[string]*fleetBlob{}}
		}
	})
	return s.fleetSt
}

func (s *Server) fleetWindow() time.Duration {
	if s.src.FleetWindow > 0 {
		return s.src.FleetWindow
	}
	return fleet.DefaultWindow
}

// model returns the model of the directory, listed again when the last
// listing is older than fleetTTL.
func (f *fleetState) current(now time.Time) (*fleet.Model, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.model != nil && now.Sub(f.checked) < fleetTTL && now.After(f.checked) {
		return f.model, nil
	}
	m, err := f.ix.Refresh(now)
	if err != nil {
		return nil, err
	}
	f.model, f.checked = m, now
	return m, nil
}

var errNotFound = errors.New("no such host in the fleet directory")

// payload answers with the JSON build makes from the model, kept for
// fleetBlobTTL while the model stays the same.
func (s *Server) fleetPayload(w http.ResponseWriter, r *http.Request, key string, build func(m *fleet.Model, now time.Time) (any, error)) {
	f := s.fleet()
	if f == nil {
		fail(w, http.StatusNotFound, errors.New("no fleet directory was given: start the dashboard with --fleet <directory>"))
		return
	}
	now := s.now().UTC()
	m, err := f.current(now)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, fmt.Errorf("cannot read the fleet directory: %w", err))
		return
	}
	f.blobMu.Lock()
	defer f.blobMu.Unlock()
	if c := f.blobs[key]; c != nil && c.gen == m.Gen && now.Sub(c.at) < fleetBlobTTL && !now.Before(c.at) {
		s.send(w, r, jsonType, c.blob, "")
		return
	}
	start := time.Now()
	v, err := build(m, now)
	if errors.Is(err, errNotFound) {
		fail(w, http.StatusNotFound, err)
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, fmt.Errorf("cannot read the fleet reports: %w", err))
		return
	}
	body, err := json.Marshal(v)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	b := newBlob(body)
	b.took = time.Since(start)
	if len(f.blobs) >= maxFleetBlobs {
		clear(f.blobs)
	}
	f.blobs[key] = &fleetBlob{gen: m.Gen, at: now, blob: b}
	s.send(w, r, jsonType, b, fmt.Sprintf(`fleet;dur=%d;desc="%d files"`, b.took.Milliseconds(), m.Files))
}

func (s *Server) serveFleet(w http.ResponseWriter, r *http.Request) {
	days := defaultFleetDays
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxFleetDays {
			fail(w, http.StatusBadRequest, fmt.Errorf("days must be 1 to %d", maxFleetDays))
			return
		}
		days = n
	}
	window := s.fleetWindow()
	s.fleetPayload(w, r, "overview?days="+strconv.Itoa(days), func(m *fleet.Model, now time.Time) (any, error) {
		return m.Overview(now, window, days, s.src.Fleet)
	})
}

func (s *Server) serveFleetHosts(w http.ResponseWriter, r *http.Request) {
	window := s.fleetWindow()
	s.fleetPayload(w, r, "hosts", func(m *fleet.Model, now time.Time) (any, error) {
		return struct {
			Now    time.Time       `json:"now"`
			Window int64           `json:"window"`
			Hosts  []fleet.HostRow `json:"hosts"`
		}{now, int64(window / time.Second), m.HostRows(now, window)}, nil
	})
}

func (s *Server) serveFleetHost(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if key == "" || len(key) > maxKeyLen {
		fail(w, http.StatusBadRequest, errors.New("key names the host: the key member of a row of /api/fleet/hosts"))
		return
	}
	window := s.fleetWindow()
	s.fleetPayload(w, r, "host?key="+key, func(m *fleet.Model, now time.Time) (any, error) {
		d, err := m.Detail(key, now, window)
		if d == nil && err == nil {
			return nil, errNotFound
		}
		return d, err
	})
}

// when reads a moment of a request: "latest" or empty (now), a day
// ("2026-12-05", the end of that day, UTC) or an RFC 3339 time.
func when(v string, now time.Time, def time.Time) (time.Time, error) {
	v = strings.TrimSpace(v)
	switch v {
	case "":
		return def, nil
	case "latest", "now":
		return now, nil
	}
	if d, err := time.Parse("2006-01-02", v); err == nil {
		end := d.UTC().Add(24*time.Hour - time.Nanosecond)
		if end.After(now) {
			return now, nil
		}
		return end, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is neither a day (2006-01-02) nor an RFC 3339 time nor \"latest\"", v)
	}
	return t.UTC(), nil
}

func (s *Server) serveFleetChanges(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	now := s.now().UTC()
	to, err := when(q.Get("to"), now, now)
	if err != nil {
		fail(w, http.StatusBadRequest, fmt.Errorf("to: %w", err))
		return
	}
	from, err := when(q.Get("from"), now, to.AddDate(0, 0, -7))
	if err != nil {
		fail(w, http.StatusBadRequest, fmt.Errorf("from: %w", err))
		return
	}
	if !from.Before(to) {
		fail(w, http.StatusBadRequest, errors.New("from must be earlier than to"))
		return
	}
	window := s.fleetWindow()
	// The two moments as the request named them: "latest" and today move with
	// the clock, which fleetBlobTTL bounds.
	key := "changes?from=" + q.Get("from") + "&to=" + q.Get("to")
	s.fleetPayload(w, r, key, func(m *fleet.Model, now time.Time) (any, error) {
		return fleet.Compare(m.StateAt(from, window), m.StateAt(to, window), m.Agents)
	})
}
