// Package marker writes and reads the per-launch marker file that makes a
// tagged agent visible to EDR file telemetry.
package marker

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// EnvDir overrides the marker directory.
const EnvDir = "AGENT_TAG_MARKER_DIR"

// Marker is the JSON content of a marker file. The file name is
// "<tag id>.<launcher pid>.json".
type Marker struct {
	V           int      `json:"v"`
	TagID       string   `json:"tag_id"`
	KID         string   `json:"kid"`
	Owner       string   `json:"owner"`
	Agent       string   `json:"agent"`
	Kind        string   `json:"kind,omitempty"`
	Purpose     string   `json:"purpose,omitempty"`
	Command     string   `json:"command"`
	Host        string   `json:"host"`
	LauncherPID int      `json:"launcher_pid"`
	Started     string   `json:"started"`
	Expires     string   `json:"expires"`
	Token       string   `json:"token"`
	Hosts       []string `json:"hosts,omitempty"`

	Path string `json:"-"`
}

// Dir returns the marker directory: $AGENT_TAG_MARKER_DIR, else a per-user
// well-known path whose last two elements are always "agent-tag/active":
//
//	Linux    $XDG_STATE_HOME/agent-tag/active (default ~/.local/state/...)
//	macOS    ~/Library/Application Support/agent-tag/active
//	Windows  %LOCALAPPDATA%\agent-tag\active
func Dir() (string, error) {
	if v := os.Getenv(EnvDir); v != "" {
		return v, nil
	}
	var base string
	switch runtime.GOOS {
	case "windows":
		base = os.Getenv("LOCALAPPDATA")
		if base == "" {
			return "", errors.New("LOCALAPPDATA is not set")
		}
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, "Library", "Application Support")
	default:
		base = os.Getenv("XDG_STATE_HOME")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			base = filepath.Join(home, ".local", "state")
		}
	}
	return filepath.Join(base, "agent-tag", "active"), nil
}

// FileName returns the marker file name for a launch.
func FileName(tagID string, launcherPID int) string {
	return tagID + "." + strconv.Itoa(launcherPID) + ".json"
}

// Write creates the marker file in dir and returns its path.
func Write(dir string, m Marker) (string, error) {
	m.V = 1
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, FileName(m.TagID, m.LauncherPID))
	return path, os.WriteFile(path, append(data, '\n'), 0o644)
}

// Remove deletes a marker file. A missing file is not an error.
func Remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Entry is a marker found on disk together with its liveness.
type Entry struct {
	Marker
	Alive bool
}

// Scan reads all markers in dir, ordered by start time. Unreadable or foreign
// files are skipped. A marker whose launcher process is gone is reported with
// Alive false (the launcher crashed or was killed before it could clean up).
func Scan(dir string) ([]Entry, error) {
	files, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, f.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var m Marker
		if json.Unmarshal(data, &m) != nil || m.TagID == "" || f.Name() != FileName(m.TagID, m.LauncherPID) {
			continue
		}
		m.Path = path
		out = append(out, Entry{Marker: m, Alive: processAlive(m.LauncherPID)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started < out[j].Started })
	return out, nil
}

// Describe formats a marker for logs.
func (m Marker) Describe() string {
	return fmt.Sprintf("%s (%s, pid %d, since %s)", m.TagID, m.Agent, m.LauncherPID, m.Started)
}

// Now formats a time the way markers store it.
func Now(t time.Time) string { return t.UTC().Format(time.RFC3339) }
