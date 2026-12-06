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

	"github.com/petrhromadka/agent-tag/internal/proc"
)

// EnvDir overrides the marker directory.
const EnvDir = "AGENT_TAG_MARKER_DIR"

// Version is the marker format written by this launcher. Version 1 carried
// the full signed tag; version 2 drops it (it is a replayable credential)
// and adds launch metadata that can be checked against the live process.
const Version = 2

// Marker is the JSON content of a marker file. The file name is
// "<tag id>.<pid>.json", where pid is the launcher's for 'run' and 'wrap'
// and the agent's for 'attach' (the attach process exits at once; the agent
// is what lives).
type Marker struct {
	V        int      `json:"v"`
	TagID    string   `json:"tag_id"`
	KID      string   `json:"kid"`
	Owner    string   `json:"owner"`
	Agent    string   `json:"agent"`
	Kind     string   `json:"kind,omitempty"`
	Purpose  string   `json:"purpose,omitempty"`
	Hosts    []string `json:"hosts,omitempty"`
	LaunchID string   `json:"launch_id"`
	// Command is the base name of the launched command (no arguments, which
	// may hold secrets). ExePath and ExeSHA256 identify the executable image
	// the OS runs (what EDR records as the process image); for a script that
	// is its interpreter, and ScriptPath and ScriptSHA256 name the script.
	Command       string    `json:"command"`
	ExePath       string    `json:"exe_path"`
	ExeSHA256     string    `json:"exe_sha256"`
	ScriptPath    string    `json:"script_path,omitempty"`
	ScriptSHA256  string    `json:"script_sha256,omitempty"`
	Host          string    `json:"host"`
	User          proc.User `json:"user"`
	LauncherPID   int       `json:"launcher_pid"`
	LauncherStart string    `json:"launcher_start"`
	Started       string    `json:"started"`
	Expires       string    `json:"expires"`
	// Launch is how the tag was applied: "run", "wrap" or "attach:<kind>".
	// Markers of launchers before version 6 have none and are "run".
	Launch string `json:"launch,omitempty"`
	// AgentPID and AgentStart identify the agent an attach marker belongs
	// to; SessionID is the agent's own session id from the hook input.
	AgentPID   int    `json:"agent_pid,omitempty"`
	AgentStart string `json:"agent_start,omitempty"`
	SessionID  string `json:"session_id,omitempty"`
	// Receipt, Chain, ChainDepth, SubAgent and Receipts say that the launch
	// runs under a delegation receipt: the id of the last receipt, the chain
	// hash, the number of receipts, the sub-agent's name and the ids of the
	// receipts, root to leaf.
	Receipt    string   `json:"receipt,omitempty"`
	Chain      string   `json:"chain,omitempty"`
	ChainDepth int      `json:"chain_depth,omitempty"`
	SubAgent   string   `json:"sub_agent,omitempty"`
	Receipts   []string `json:"receipts,omitempty"`

	Path string `json:"-"`
}

// Launch modes as markers and launch log records name them.
const (
	LaunchRun  = "run"
	LaunchWrap = "wrap"
	// LaunchAttach is the prefix of "attach:<kind>".
	LaunchAttach = "attach"
)

// IsAttach reports whether a launch mode is an attach.
func IsAttach(launch string) bool {
	return launch == LaunchAttach || strings.HasPrefix(launch, LaunchAttach+":")
}

// KeyPID is the process whose life the marker follows: the agent of an
// attach, otherwise the launcher.
func (m Marker) KeyPID() int {
	if IsAttach(m.Launch) {
		return m.AgentPID
	}
	return m.LauncherPID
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

// Write creates the marker file in dir and returns its path. The file is
// readable only by its owner (mode 0600 on Unix; %LOCALAPPDATA% is already
// per-user on Windows), and a new directory is created with mode 0700.
func Write(dir string, m Marker) (string, error) {
	m.V = Version
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, FileName(m.TagID, m.KeyPID()))
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	// WriteFile keeps the mode of a file that already existed (a stale
	// marker from a reused pid).
	if err := os.Chmod(path, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// Remove deletes a marker file. A missing file is not an error.
func Remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Entry is a marker found on disk together with the liveness of the process
// whose life it follows (KeyPID). Alive says nothing about whether that
// process really is the one the marker describes: anything can write a
// marker file. Callers check that with proc.StartTime and proc.ExeSHA256.
type Entry struct {
	Marker
	Alive bool
}

// Scan reads all markers in dir, ordered by start time. Unreadable or foreign
// files are skipped. A marker whose launcher process is gone is reported with
// Alive false (the launcher crashed or was killed before it could clean up).
// Version 1 markers are read too; they lack the launch metadata.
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
		if json.Unmarshal(data, &m) != nil || m.TagID == "" || f.Name() != FileName(m.TagID, m.KeyPID()) {
			continue
		}
		m.Path = path
		out = append(out, Entry{Marker: m, Alive: proc.Alive(m.KeyPID())})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started < out[j].Started })
	return out, nil
}

// Describe formats a marker for logs.
func (m Marker) Describe() string {
	return fmt.Sprintf("%s (%s, pid %d, since %s)", m.TagID, m.Agent, m.KeyPID(), m.Started)
}

// Now formats a time the way markers store it.
func Now(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Precise formats a process creation time with sub-second precision, so it
// can be joined with the creation time an EDR records for the same process.
func Precise(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
