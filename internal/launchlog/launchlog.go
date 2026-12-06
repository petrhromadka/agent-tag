// Package launchlog appends one JSON line per launch event (start, stop,
// refused) to a local file. Log shippers (Elastic Agent, Wazuh, Azure
// Monitor Agent, Splunk, Fluent Bit) can collect it, and the records carry
// the process facts an EDR records too, so the two can be joined.
package launchlog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/petrhromadka/agent-tag/internal/proc"
)

// EnvPath overrides the launch log file.
const EnvPath = "AGENT_TAG_LAUNCH_LOG"

// Version is the record format version.
const Version = 1

// maxSize is the size at which the log is rotated to "<path>.1".
const maxSize = 10 << 20

// LaunchRun is the launch mode of records that name none (written before
// version 6, when 'run' was the only one).
const LaunchRun = "run"

// Event types. An attach record says that 'agent-tag attach' bound a tag to
// an agent that was already running; it has no stop record.
const (
	Start   = "start"
	Stop    = "stop"
	Refused = "refused"
	Attach  = "attach"
)

// Event types written by 'agent-tag watch', which verifies the agents that
// run on the machine: an agent process appeared (with its verdict), its
// verdict changed while it ran, or it is gone. They are observations of a
// tracker, not launches, and claim no tag.
const (
	AgentStart  = "agent-start"
	AgentChange = "agent-change"
	AgentStop   = "agent-stop"
)

// Enforced is the event type of 'agent-tag watch --enforce' and 'agent-tag
// enforce': a running agent's tag no longer holds (Reason says why), and the
// record says what was done about it (Action and Outcome). Like the agent-*
// records it is an observation of a tracker, not a launch, and claims no tag.
const Enforced = "enforced"

// Actions of an enforced record: what the enforcer was set to do.
const (
	ActionReport = "report" // log and alert only
	ActionStop   = "stop"   // end the agent's process tree
)

// Outcomes of an enforced record: what happened to the agent.
const (
	OutcomeReported   = "reported"   // report mode: nothing was signalled
	OutcomeTerminated = "terminated" // the process tree exited after the request to exit
	OutcomeKilled     = "killed"     // part of the tree had to be killed (Windows: always)
	OutcomeDenied     = "denied"     // the account may not signal the agent (another user's), nothing was ended
	OutcomeFailed     = "failed"     // signalled, and processes still run
	OutcomeGone       = "gone"       // the agent exited before it was signalled
	OutcomeSkipped    = "skipped"    // not signalled: this agent-tag process runs inside it
)

// AgentVerdict is the event of a verdict record that 'scan --jsonl' and
// 'reconcile --jsonl' write: the verdict of one agent in one scan or one
// reconcile run, not a change (see Source). They go to a file a log shipper
// reads, not into the launch log.
const AgentVerdict = "agent-verdict"

// Sources of an agent-verdict record.
const (
	SourceScan      = "scan"
	SourceReconcile = "reconcile"
)

// Path returns $AGENT_TAG_LAUNCH_LOG, or launches.jsonl next to the marker
// directory (".../agent-tag/launches.jsonl" for the default directories).
func Path(markerDir string) string {
	if v := os.Getenv(EnvPath); v != "" {
		return v
	}
	return filepath.Join(filepath.Dir(markerDir), "launches.jsonl")
}

// Record is one line of the launch log. Times are RFC 3339 UTC; process
// start times have sub-second precision.
type Record struct {
	V             int        `json:"v"`
	Event         string     `json:"event"`
	Time          string     `json:"time"`
	LaunchID      string     `json:"launch_id,omitempty"`
	TagID         string     `json:"tag_id,omitempty"`
	KID           string     `json:"kid,omitempty"`
	Owner         string     `json:"owner,omitempty"`
	Agent         string     `json:"agent,omitempty"`
	Kind          string     `json:"kind,omitempty"`
	Host          string     `json:"host,omitempty"`
	User          *proc.User `json:"user,omitempty"`
	LauncherPID   int        `json:"launcher_pid,omitempty"`
	LauncherStart string     `json:"launcher_start,omitempty"`
	ChildPID      int        `json:"child_pid,omitempty"`
	ChildStart    string     `json:"child_start,omitempty"`
	Command       string     `json:"command,omitempty"`
	ExePath       string     `json:"exe_path,omitempty"`
	ExeSHA256     string     `json:"exe_sha256,omitempty"`
	ExeSigner     string     `json:"exe_signer,omitempty"`
	ScriptPath    string     `json:"script_path,omitempty"`
	ScriptSHA256  string     `json:"script_sha256,omitempty"`
	ExitCode      *int       `json:"exit_code,omitempty"`
	Reason        string     `json:"reason,omitempty"`
	// Launch is "run", "wrap" or "attach:<kind>"; records of launchers
	// before version 6 have none and are "run".
	Launch string `json:"launch,omitempty"`
	// Gateway is the gateway URL (without query) of a start record of
	// 'run --proxy' or 'wrap --proxy': where the launch says it sends its
	// model API requests. It is self-reported; the reconciler uses it to
	// find launches that sent nothing through the gateway.
	Gateway string `json:"gateway,omitempty"`
	// AgentPID and AgentStart name the agent of an attach record (the
	// launcher members then describe the attach process, which is the
	// agent's descendant, not its parent); SessionID is the agent's own
	// session id from the hook input.
	AgentPID   int    `json:"agent_pid,omitempty"`
	AgentStart string `json:"agent_start,omitempty"`
	SessionID  string `json:"session_id,omitempty"`

	// Verdict, Reason, Detail and Mine are the verdict of 'agent-tag watch'
	// for the agent AgentPID and AgentStart (Reason is also why a refused
	// launch was refused); Purpose is the tag's, and CatalogAgent names the
	// agent product the catalog recognizes in the process.
	Verdict      string `json:"verdict,omitempty"`
	Detail       string `json:"detail,omitempty"`
	Mine         bool   `json:"mine,omitempty"`
	Purpose      string `json:"purpose,omitempty"`
	CatalogAgent string `json:"catalog_agent,omitempty"`

	// Action, Outcome and Pids belong to an enforced record (Reason is the
	// reason the tag no longer holds): what the enforcer was set to do, what
	// came of it, and the process ids of the agent's tree, the agent first.
	Action  string `json:"action,omitempty"`
	Outcome string `json:"outcome,omitempty"`
	Pids    []int  `json:"pids,omitempty"`

	// Source is the command that made an agent-verdict record: "scan" or
	// "reconcile".
	Source string `json:"source,omitempty"`
}

// Append writes r as one line. The file is created with mode 0600 (and its
// directory with 0700) and rotated once it exceeds 10 MiB.
func Append(path string, r Record) error {
	r.V = Version
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() >= maxSize {
		if err := os.Rename(path, path+".1"); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	// One write per record keeps concurrent launchers from interleaving lines.
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
