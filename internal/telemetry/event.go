// Package telemetry defines the normalized process event that every input
// adapter of 'agent-tag reconcile' produces, and reads it as NDJSON. The
// adapters for exported EDR data live in the subpackages; the schema is
// documented in docs/reconcile.md and docs/schema/process-event.schema.json.
package telemetry

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
)

// Version is the version of the normalized event schema.
const Version = 1

// Signature states.
const (
	SigValid    = "valid"    // signed, and the signature verifies
	SigInvalid  = "invalid"  // signed, but the signature does not verify or is not trusted
	SigUnsigned = "unsigned" // no signature
)

// ProcessEvent is one observation of a process: its creation, or a parent
// described inline by a child's event. Zero values mean "not recorded".
//
// Everything but the members marked self-reported is what an EDR records
// from the operating system. The self-reported members come only from the
// agent-tag launch log, which the launcher writes about itself: they are
// claims, used as join keys, never as proof.
type ProcessEvent struct {
	// Source names the adapter that produced the event, e.g. "defender".
	Source string `json:"source"`
	// Time is when the telemetry recorded the event.
	Time time.Time `json:"time,omitzero"`
	// Device is the host name as the telemetry records it.
	Device string `json:"device"`
	// DeviceID is the telemetry's own device id (Defender DeviceId, Falcon
	// aid, Elastic host.id), for information.
	DeviceID string `json:"device_id,omitempty"`

	PID   int       `json:"pid"`
	Start time.Time `json:"start,omitzero"` // process creation time
	// EntityID is the telemetry's unique id of the process (Sysmon
	// ProcessGuid, Elastic process.entity_id, Falcon TargetProcessId).
	EntityID string `json:"entity_id,omitempty"`

	PPID           int       `json:"ppid,omitempty"`
	ParentStart    time.Time `json:"parent_start,omitzero"`
	ParentEntityID string    `json:"parent_entity_id,omitempty"`

	// Image is the full path of the executable image the process runs.
	Image string `json:"image,omitempty"`
	// Name is the file name of the image; derived from Image when empty.
	Name string `json:"name,omitempty"`
	// OriginalName is the file name in the image's version resource (PE
	// OriginalFileName), which survives a rename.
	OriginalName string     `json:"original_name,omitempty"`
	SHA256       string     `json:"sha256,omitempty"`
	SHA1         string     `json:"sha1,omitempty"`
	Signature    *Signature `json:"signature,omitempty"` // nil: not recorded
	CommandLine  string     `json:"command_line,omitempty"`
	Account      *Account   `json:"account,omitempty"`

	// SelfReported marks an event whose facts the launcher reported about
	// itself (the launch log) rather than the operating system.
	SelfReported bool `json:"self_reported,omitempty"`
	// TagID, LaunchID, ScriptPath and ScriptSHA256 are self-reported: the
	// tag a launcher says it launched under, the launch id, and for a
	// script launch the script.
	TagID        string `json:"tag_id,omitempty"`
	LaunchID     string `json:"launch_id,omitempty"`
	ScriptPath   string `json:"script_path,omitempty"`
	ScriptSHA256 string `json:"script_sha256,omitempty"`
	// Launch is self-reported: how a launcher says it applied the tag,
	// "run", "wrap" or "attach:<kind>".
	Launch string `json:"launch,omitempty"`
	// AttachID is self-reported: the launch id of an attach that names
	// this process as the agent it attached the tag to.
	AttachID string `json:"attach_id,omitempty"`
	// Gateway is self-reported: the gateway URL (without query) a launcher
	// says it pointed the agent at (agent-tag run --proxy). The reconciler
	// uses it to report launches that sent nothing through the gateway.
	Gateway string `json:"gateway,omitempty"`
	// Receipt, Chain, ChainDepth, SubAgent and Receipts are self-reported:
	// that the launch runs under delegation receipts (spec section 17), the
	// id of the last, the chain hash, the number of receipts, the
	// sub-agent's name and the ids of the receipts, root to leaf.
	Receipt    string   `json:"receipt,omitempty"`
	Chain      string   `json:"chain,omitempty"`
	ChainDepth int      `json:"chain_depth,omitempty"`
	SubAgent   string   `json:"sub_agent,omitempty"`
	Receipts   []string `json:"receipts,omitempty"`
	// Link, LinkID, LinkProfile and LinkProblem are self-reported: how the
	// launcher checked the tag's identity link against an identity token
	// (agent-tag run --identity-token): "verified", "mismatch" or "claimed",
	// the identity the token proved, its kind, and the reason a token was
	// not accepted.
	Link        string `json:"link,omitempty"`
	LinkID      string `json:"link_id,omitempty"`
	LinkProfile string `json:"link_profile,omitempty"`
	LinkProblem string `json:"link_problem,omitempty"`
	// Config is self-reported: what the launcher's pre-launch configuration
	// gate found unapproved when it started or tagged the agent.
	Config *ConfigGate `json:"config,omitempty"`

	// Listens are the TCP sockets the process listens on, as a scan of the
	// machine read them from the operating system (an EDR export has none:
	// Sysmon records no bind, only connections). The addresses are as bound:
	// "0.0.0.0" and "::" accept connections on every interface.
	Listens []Listen `json:"listens,omitempty"`
	// Detached is set by a scan on a process that left its launch's process
	// tree (a daemon reparented to the service manager) and carries that
	// launch's marker in its environment: what the launch log says about the
	// launch. It attributes the process; it proves nothing, because anyone can
	// put the marker in an environment.
	Detached *Detached `json:"detached,omitempty"`
}

// Listen is one listening TCP socket of a process.
type Listen struct {
	// Addr is the bound address as an IP literal.
	Addr string `json:"addr"`
	Port int    `json:"port"`
}

// Detached is the launch a process left the tree of: the facts of the launch
// log record whose launch id the process carries in AGENT_TAG_LAUNCH_ID. The
// launch log is self-reported, so these are claims, like the rest of it.
type Detached struct {
	LaunchID string `json:"launch_id"`
	// Marker says where the launch id was read: "environment".
	Marker string `json:"marker"`
	TagID  string `json:"tag_id,omitempty"`
	Owner  string `json:"owner,omitempty"`
	Agent  string `json:"agent,omitempty"`
	// Launch is how the launch started the agent ("run", "wrap").
	Launch string `json:"launch,omitempty"`
	// Started is when the launch log says the launch started (RFC 3339).
	Started       string `json:"started,omitempty"`
	LauncherPID   int    `json:"launcher_pid,omitempty"`
	LauncherStart string `json:"launcher_start,omitempty"`
	ChildPID      int    `json:"child_pid,omitempty"`
}

// ConfigGate is the result of the pre-launch configuration gate that a
// launcher reports about itself (the config-findings record of the launch
// log): the mode it ran in, how many artifacts of the agent's configuration no
// trusted allow-list approved and the first of them.
type ConfigGate struct {
	// Mode is "report" or "refuse".
	Mode      string           `json:"mode,omitempty"`
	Total     int              `json:"total"`
	Artifacts []ConfigArtifact `json:"artifacts,omitempty"`
}

// ConfigArtifact is one artifact of an agent's configuration (a hook, MCP
// server, skill or rules file) that no trusted allow-list approved.
type ConfigArtifact struct {
	Kind   string `json:"kind"`
	Agent  string `json:"agent,omitempty"`
	Scope  string `json:"scope"`
	Name   string `json:"name"`
	Source string `json:"source"`
	Hash   string `json:"hash"`
}

// Signature is the code signature of an image as the telemetry records it.
type Signature struct {
	Status    string `json:"status"` // SigValid, SigInvalid or SigUnsigned
	Publisher string `json:"publisher,omitempty"`
	TeamID    string `json:"team_id,omitempty"` // Apple team identifier
}

// Account is the account a process runs as.
type Account struct {
	// ID is the numeric uid on Unix, the SID on Windows.
	ID string `json:"id,omitempty"`
	// Name is the account name; on Windows DOMAIN\name when the domain is
	// known.
	Name string `json:"name,omitempty"`
	// UPN is the user principal name of a Windows domain or Entra account.
	UPN string `json:"upn,omitempty"`
}

// Reader reads one exported telemetry file and calls emit for every process
// event in it. It returns the first error from emit, or an error for input
// it cannot read at all. Records that are not process creations are skipped.
type Reader func(r io.Reader, emit func(ProcessEvent) error) error

// BaseName returns the last element of a Windows or Unix path.
func BaseName(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}

// Normalize fills derived members and trims what adapters commonly leave
// untidy. It does not invent facts.
func (e *ProcessEvent) Normalize() {
	e.Device = strings.TrimSpace(e.Device)
	e.Image = strings.TrimSpace(e.Image)
	if e.Name == "" && e.Image != "" {
		e.Name = BaseName(e.Image)
	}
	e.SHA256 = strings.ToLower(strings.TrimSpace(e.SHA256))
	e.SHA1 = strings.ToLower(strings.TrimSpace(e.SHA1))
	e.ScriptSHA256 = strings.ToLower(strings.TrimSpace(e.ScriptSHA256))
	if e.Account != nil && *e.Account == (Account{}) {
		e.Account = nil
	}
	e.Listens = cleanListens(e.Listens)
	if d := e.Detached; d != nil {
		d.LaunchID = clip(d.LaunchID, maxDetachedText)
		d.Marker = clip(d.Marker, maxDetachedText)
		d.TagID = clip(d.TagID, maxDetachedText)
		d.Owner = clip(d.Owner, maxDetachedText)
		d.Agent = clip(d.Agent, maxDetachedText)
		d.Launch = clip(d.Launch, maxDetachedText)
		d.Started = clip(d.Started, maxDetachedText)
		d.LauncherStart = clip(d.LauncherStart, maxDetachedText)
		if d.LaunchID == "" {
			e.Detached = nil
		}
	}
}

// Limits on what an event may carry about listening sockets and a detached
// launch, so that a hostile export cannot grow a report.
const (
	maxListens      = 64
	maxDetachedText = 256
)

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// cleanListens keeps the listening sockets with an IP literal and a port, at
// most maxListens of them.
func cleanListens(in []Listen) []Listen {
	if len(in) == 0 {
		return nil
	}
	out := in[:0:0]
	for _, l := range in {
		if _, err := netip.ParseAddr(l.Addr); err != nil || l.Port < 1 || l.Port > 65535 {
			continue
		}
		if out = append(out, l); len(out) == maxListens {
			break
		}
	}
	return out
}

// Validate reports an event that cannot be placed in a process tree.
func (e *ProcessEvent) Validate() error {
	switch {
	case e.Device == "":
		return errors.New("no device")
	case e.PID <= 0 && e.EntityID == "":
		return errors.New("no process id")
	case e.Start.IsZero() && e.EntityID == "":
		return errors.New("no process start time")
	}
	return nil
}

// ReadEvents reads normalized events, one JSON object per line (the
// "events" input format). Blank lines are skipped.
func ReadEvents(r io.Reader, emit func(ProcessEvent) error) error {
	return EachLine(r, func(n int, line []byte) error {
		var e ProcessEvent
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if e.Source == "" {
			e.Source = "events"
		}
		return emit(e)
	})
}

// maxLine caps one line of a line-oriented input.
const maxLine = 16 << 20

// EachLine calls fn for every non-blank line of r, numbered from 1. A UTF-8
// byte order mark and a trailing carriage return are removed.
func EachLine(r io.Reader, fn func(n int, line []byte) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Bytes()
		if n == 1 {
			line = trimBOM(line)
		}
		line = trimSpace(line)
		if len(line) == 0 {
			continue
		}
		if err := fn(n, line); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("line %d: %w", n+1, err)
	}
	return nil
}

func trimBOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf {
		return b[3:]
	}
	return b
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\r' || b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}
