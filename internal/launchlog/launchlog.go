// Package launchlog appends one JSON line per launch event (start, stop,
// refused) to a local file. Log shippers (Elastic Agent, Wazuh, Azure
// Monitor Agent, Splunk, Fluent Bit) can collect it, and the records carry
// the process facts an EDR records too, so the two can be joined.
package launchlog

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/petrhromadka/agent-tag/internal/chain"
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

// ConfigFindings is the event type of the pre-launch configuration gate in
// report mode (docs/inventory.md, "The launch gate"): the launch went ahead,
// and this record names the artifacts of the agent's configuration that no
// trusted allow-list approved, under the launch id of the start or attach
// record that follows. With the gate set to refuse the same facts are on the
// refused record instead.
const ConfigFindings = "config-findings"

// ConfigFinding is the finding of the gate that a launch log record carries.
const ConfigFinding = "config-unapproved-at-launch"

// Values of Record.Gate: what the gate was set to do.
const (
	GateReport = "report"
	GateRefuse = "refuse"
)

// ReasonConfig starts the Reason of a launch the gate refused ("config: ..."),
// which top and the dashboard show as "refused: config".
const ReasonConfig = "config"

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

// EnforceSuspended is the event type of the circuit breaker of --enforce=stop
// (docs/enforce.md): a pass stopped less than it found. Reason says why
// (clock-jump: most verified agents turned expired in one pass, so nothing
// was stopped; max-stops: more agents fail than --max-stops lets one pass
// stop, so the rest wait for the next pass), Action is stop, Outcome says
// what was done about the agents that were held back, and Detail has the
// numbers. It names no agent: the agents that were held get an enforced
// record when they are stopped.
const EnforceSuspended = "enforce-suspended"

// Outcomes of an enforce-suspended record.
const (
	OutcomeSuspended = "suspended" // nothing was stopped in the pass
	OutcomeLimited   = "limited"   // the pass stopped as many as --max-stops allows, and the rest wait
)

// Events of the Shared Signals side (docs/shared-signals.md). An ssf-emit
// record says that a Security Event Token was handed to a receiver (Outcome:
// delivered, queued, written or failed; Reason the event, Action the delivery
// and Receiver and JTI name the receiver and the token). An ssf-receive record
// says what became of a token that arrived (Outcome: accepted, ignored or
// rejected; Reason the event or the rejection code, Issuer and JTI name the
// transmitter and the token). They observe the signal traffic, not an agent.
const (
	SSFEmit    = "ssf-emit"
	SSFReceive = "ssf-receive"
)

// Outcomes of an ssf-receive record.
const (
	SSFAccepted = "accepted" // verified, and it revokes: kept as a revocation input
	SSFIgnored  = "ignored"  // verified, and says nothing agent-tag acts on
	SSFRejected = "rejected" // refused: Reason is the rejection code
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
	// Receipt, Chain, ChainDepth, SubAgent and Receipts say that the launch
	// ran under a delegation receipt (spec section 17): the id of the last
	// receipt, the chain hash that the launch certificate carries too, the
	// number of receipts, the sub-agent's name and the ids of the receipts,
	// root to leaf.
	Receipt    string   `json:"receipt,omitempty"`
	Chain      string   `json:"chain,omitempty"`
	ChainDepth int      `json:"chain_depth,omitempty"`
	SubAgent   string   `json:"sub_agent,omitempty"`
	Receipts   []string `json:"receipts,omitempty"`
	// Gateway is the gateway URL (without query) of a start record of
	// 'run --proxy' or 'wrap --proxy': where the launch says it sends its
	// model API requests. It is self-reported; the reconciler uses it to
	// find launches that sent nothing through the gateway.
	Gateway string `json:"gateway,omitempty"`
	// Link is the state of the tag's identity link as the launcher checked
	// it (spec section 15.2): "verified" when the identity token of
	// --identity-token verified offline and says what the tag's spiffe_id or
	// entra_agent_id link says, "mismatch" when it says something else, and
	// "claimed" when no token was checked or it was not accepted (LinkProblem
	// is then the reason code). LinkID is the identity the token proved and
	// LinkProfile its kind. All are the launcher's own words, like the rest of
	// the record: the reconciler shows them as verified at launch, and EDR
	// telemetry cannot confirm them.
	Link        string `json:"link,omitempty"`
	LinkID      string `json:"link_id,omitempty"`
	LinkProfile string `json:"link_profile,omitempty"`
	LinkProblem string `json:"link_problem,omitempty"`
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
	// Findings name the findings of the agent's verdict row ("unsafe-mode",
	// "lifecycle-ancestor"); Mode is the loosest permission mode its command
	// line asked for when that was not the default.
	Findings []string `json:"findings,omitempty"`
	Mode     string   `json:"mode,omitempty"`

	// Action, Outcome and Pids belong to an enforced record (Reason is the
	// reason the tag no longer holds): what the enforcer was set to do, what
	// came of it, and the process ids of the agent's tree, the agent first.
	Action  string `json:"action,omitempty"`
	Outcome string `json:"outcome,omitempty"`
	Pids    []int  `json:"pids,omitempty"`

	// Receiver, Issuer and JTI belong to the ssf-emit and ssf-receive records:
	// the receiver a token was sent to, the issuer it came from and its jti.
	Receiver string `json:"receiver,omitempty"`
	Issuer   string `json:"issuer,omitempty"`
	JTI      string `json:"jti,omitempty"`

	// Gate is what the configuration gate was set to do (GateReport or
	// GateRefuse) and Config the artifacts it found unapproved, on a
	// config-findings record and on a refused record whose Reason starts
	// with ReasonConfig. ConfigTotal counts all of them when Config holds
	// only the first ones.
	Gate        string           `json:"gate,omitempty"`
	Config      []ConfigArtifact `json:"config,omitempty"`
	ConfigTotal int              `json:"config_total,omitempty"`

	// Source is the command that made an agent-verdict record: "scan" or
	// "reconcile".
	Source string `json:"source,omitempty"`

	// Seq and Prev chain the record to the one before it (internal/chain):
	// its number in the log, and the SHA-256 of the previous line. Records
	// written before version 42 have neither.
	Seq  uint64 `json:"seq,omitempty"`
	Prev string `json:"prev,omitempty"`
}

// ConfigArtifact is one artifact of an agent's configuration that no trusted
// allow-list approved (inventory.Finding without the prose).
type ConfigArtifact struct {
	// Kind is "mcp", "skill", "hook" or "rules", Scope "user" or "project".
	Kind  string `json:"kind"`
	Agent string `json:"agent"`
	Scope string `json:"scope"`
	Name  string `json:"name"`
	// Source is the file or directory it comes from, as the inventory shows
	// it ("~/..." for a user's, relative to the project for a project's).
	Source string `json:"source"`
	// Hash is "sha256:<hex>" (inventory hashes, spec section 16.3).
	Hash string `json:"hash"`
}

// Append writes r as one line, the next link of the log's hash chain
// (internal/chain). The file is created with mode 0600 (and its directory with
// 0700) and rotated once it exceeds 10 MiB; the chain continues in the new
// file. Every 100 records, or after 5 minutes, a signed checkpoint follows
// (docs/audit.md); a machine without a key writes none.
func Append(path string, r Record) error {
	r.V = Version
	host, _ := os.Hostname()
	return chain.Append(path, chain.Options{Name: ChainName, Host: host, MaxSize: maxSize, Keep: 1}, func(l chain.Link) ([]byte, error) {
		r.Seq, r.Prev = l.Seq, l.Prev
		return json.Marshal(r)
	})
}

// ChainName is the name of the launch log in its checkpoints.
const ChainName = "launches"
