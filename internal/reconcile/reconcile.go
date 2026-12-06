// Package reconcile is the offline verifier: it joins process telemetry an
// EDR recorded with the owners' signed tags and decides, for every agent
// process, whether its claim to a tag holds. EDR query languages cannot
// verify signatures; this is where that happens, off the endpoint, against
// facts the process could not forge: its image hash and signer, its parent,
// its account, its device and its start time. See docs/reconcile.md.
package reconcile

import (
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/bom"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/identity"
	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/managed"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// SchemaVersion is the version of the JSON and CSV outputs.
const SchemaVersion = 1

// Verdicts.
const (
	Verified     = "verified"      // a valid claim to a tag of a key in the caller's set (or any, without one)
	OtherOwner   = "other-owner"   // a valid claim to a tag of a trusted key outside the caller's set
	ClaimInvalid = "claim-invalid" // a claim that fails; Reason says why
	Untagged     = "untagged"      // a catalog agent with no launcher among its ancestors
)

// AllVerdicts lists the verdicts, so that a test can check that every
// renderer (internal/ui) has a color and a glyph for each of them.
var AllVerdicts = []string{Verified, OtherOwner, ClaimInvalid, Untagged}

// Reasons of a claim-invalid verdict.
const (
	ReasonLauncher     = "launcher-not-genuine"
	ReasonUnknownTag   = "unknown-tag"
	ReasonBadSignature = "bad-signature"
	ReasonExpired      = "expired"
	ReasonNotYetValid  = "not-yet-valid"
	ReasonRevoked      = "revoked"
	ReasonBinding      = "binding-mismatch:" // + host, user, exe, launch or mode
)

// Roles of a process in its group.
const (
	RoleLauncher   = "launcher"   // the process that claims the tag: run, wrap or attach
	RoleAgent      = "agent"      // the launched or attached process, or an untagged agent
	RoleDescendant = "descendant" // a process the agent started, directly or not
)

// Config is what claims are verified against.
type Config struct {
	// Trust holds the owner keys whose tags verify.
	Trust tag.TrustSet
	// Tag resolves a tag id to the signed tag and names where it came from.
	Tag func(id string) (token, source string, ok bool)
	// Tags lists every signed tag the reconciler may judge a cloud agent by
	// (the store's and the registries'): a cloud agent's session names no tag
	// id, so the tags that name its identity are looked for among them.
	Tags func() []TagSource
	// Revocations are the verified revocation lists, the newest per key.
	Revocations tag.Revocations
	// Statuses are the verified Token Status Lists (RFC-to-be 10100). A tag
	// with a status claim that a list marks not valid counts as revoked, as
	// of the time the list was signed, unless a revocation list says when.
	Statuses statuslist.Source
	// Launchers says which launcher images are genuine agent-tag builds.
	Launchers Launchers
	// HashAliases maps a SHA-1 to the SHA-256 of the same file, for
	// telemetry that records only SHA-1 (Defender, usually).
	HashAliases map[string]string
	// Me holds the key ids (fingerprints or short ids) whose valid tags are
	// "verified"; valid tags of other trusted keys are "other-owner". Empty:
	// every valid tag is "verified".
	Me []string
	// Catalog recognizes agent processes; nil means catalog.Default().
	Catalog *catalog.Catalog
	// Tolerance is how far two records of one process's start time may
	// differ; zero means proc.StartTolerance (2 seconds).
	Tolerance time.Duration
	// Now is the current time, for notes about tags that expired after a
	// launch; zero means time.Now().
	Now time.Time
	// Endpoints is the catalog of AI endpoints that network telemetry is
	// joined with; nil means the one of Catalog (endpoints.json).
	Endpoints *catalog.Endpoints
	// DNSWindow is how long a DNS answer names the address it holds for a later
	// connection of the same client; zero means DefaultDNSWindow.
	DNSWindow time.Duration
}

// Launchers are the genuine agent-tag launcher builds.
type Launchers struct {
	// SHA256 hashes of launchers accepted for every key (the machine
	// policy's launcher_hashes, --launcher).
	SHA256 map[string]bool
	// SHA1 of launcher files given to reconcile, for SHA-1-only telemetry.
	SHA1 map[string]bool
	// ByKey holds, per short key id, the launcher_hashes of that key's
	// verified registry: an owner vouches for launchers of its own tags.
	ByKey map[string]map[string]bool
	// Signers are publishers whose valid code signature makes a launcher
	// genuine (for signed release builds).
	Signers []string
}

// Input describes one input of a run, for the report.
type Input struct {
	Format string `json:"format"`
	File   string `json:"file"`
	Events int    `json:"events"`
	// Skipped counts the lines of the input that were not valid records, and
	// SkippedWhy is the commonest reason without its value ("unknown
	// verdict"). The list of problems is capped, so only this count is exact.
	Skipped    int    `json:"skipped,omitempty"`
	SkippedWhy string `json:"skipped_why,omitempty"`
}

// Report is the result of a reconciliation.
type Report struct {
	V         int      `json:"v"`
	Inputs    []Input  `json:"inputs"`
	Counts    Counts   `json:"counts"`
	Processes []Row    `json:"processes"`
	Problems  []string `json:"problems,omitempty"`
	// LLM is the correlation of gateway logs with the launches; present when
	// gateway logs were given.
	LLM *LLM `json:"llm,omitempty"`
	// Actions is the correlation of action logs ('agent-tag hook') with the
	// launches; present when action logs were given.
	Actions *Actions `json:"actions,omitempty"`
	// Inventory is the join of an EDR's inventory of local AI agents with
	// the verdicts; present when an inventory was given.
	Inventory *Inventory `json:"inventory,omitempty"`
	// Configuration is the configuration of the scanned machine's agents (MCP
	// servers, skills, hooks, rules files), set by 'agent-tag scan --inventory';
	// reconcile itself reads no configuration.
	Configuration *inventory.Summary `json:"configuration,omitempty"`
	// BOM is the state of the agent BOMs ('agent-tag bom') of the scanned
	// machine against the configuration just read, set by 'agent-tag scan
	// --inventory'; absent when the machine has no BOM.
	BOM *bom.Summary `json:"bom,omitempty"`
	// Managed is the state of the administrator-owned settings files of the
	// agents found on the scanned machine ('agent-tag managed verify'), set
	// by 'agent-tag scan --inventory'; absent when no agent with such a
	// file is there.
	Managed *managed.Report `json:"managed,omitempty"`
	// Cloud is the verdicts of the cloud agents (agents that run on a vendor's
	// servers), read from a GitHub audit log export and from commits; present
	// when one of them was given.
	Cloud *Cloud `json:"cloud,omitempty"`
	// Egress is the join of network telemetry (connections and DNS queries) with
	// the verdicts and the AI endpoint catalog; present when network telemetry
	// was given.
	Egress *Egress `json:"egress,omitempty"`
	// Files is the join of file telemetry (file creations and opens) with the
	// process tree and the sensitive path classifier: secret-access and
	// agent-config-written; present when file telemetry was given.
	Files *Files `json:"files,omitempty"`
	// Snapshot says when and where the report was taken; 'agent-tag
	// snapshot' sets it, other writers leave it out.
	Snapshot  *SnapshotInfo `json:"snapshot,omitempty"`
	agents    []*Row        // agent rows, for the summary
	launchers []*Row        // launcher rows without a recorded agent
}

// SnapshotInfo is the provenance of a report written by 'agent-tag snapshot':
// when the process table was read, on which host, and the host's stable id.
// A fleet directory is ordered by it.
type SnapshotInfo struct {
	// Time is when the process table was read (RFC 3339, UTC).
	Time string `json:"time"`
	// Host is the host name as the machine reports it.
	Host string `json:"host"`
	// DeviceID is the stable id of the host, "" when none could be read;
	// DeviceIDSource says where it came from (machine-id, flag, env, ...).
	DeviceID       string `json:"device_id,omitempty"`
	DeviceIDSource string `json:"device_id_source,omitempty"`
	// Version is the agent-tag that wrote the snapshot.
	Version string `json:"version,omitempty"`
}

// Counts summarizes the agents found. Descendants and launchers are not
// counted, so each launched or untagged agent counts once.
type Counts struct {
	Events       int `json:"events"`
	Processes    int `json:"processes"`
	Devices      int `json:"devices"`
	Agents       int `json:"agents"`
	Verified     int `json:"verified"`
	Mine         int `json:"mine"`
	OtherOwner   int `json:"other_owner"`
	ClaimInvalid int `json:"claim_invalid"`
	Untagged     int `json:"untagged"`
	// LaunchersWithoutAgent counts launchers whose launched process is not
	// in the telemetry.
	LaunchersWithoutAgent int `json:"launchers_without_agent,omitempty"`
	// UnsafeMode counts the agents with an unsafe-mode finding, and
	// LifecycleAncestor those with a lifecycle-ancestor finding and
	// ConfigUnapproved those with a config-unapproved-at-launch finding.
	UnsafeMode        int `json:"unsafe_mode,omitempty"`
	LifecycleAncestor int `json:"lifecycle_ancestor,omitempty"`
	ConfigUnapproved  int `json:"config_unapproved,omitempty"`
	// ExposedListener counts the agents with an exposed-listener finding,
	// RunnerUntagged the runners with a runner-untagged finding and
	// DetachedAgent those with a detached-agent finding.
	ExposedListener int `json:"exposed_listener,omitempty"`
	RunnerUntagged  int `json:"runner_untagged,omitempty"`
	DetachedAgent   int `json:"detached_agent,omitempty"`
}

// Row is the verdict for one process.
type Row struct {
	Device string `json:"device"`
	// DeviceID is the telemetry's own stable id of the device (Defender
	// DeviceId, Falcon aid, Elastic host.id, an agent-tag snapshot's host
	// id), when the input has one. Unlike Device it survives a rename, so
	// a fleet view counts a renamed host once.
	DeviceID string `json:"device_id,omitempty"`
	PID      int    `json:"pid"`
	Start    string `json:"start"`
	Role     string `json:"role"`
	Verdict  string `json:"verdict"`
	Reason   string `json:"reason,omitempty"`
	Detail   string `json:"detail,omitempty"`
	// Lapse is set on an agent whose claim held when it started and no
	// longer holds now: "revoked" (the tag was revoked after the launch) or
	// "expired" (it ran past its expiry). The verdict stays verified, as of
	// the launch; LapseAt is when the tag was revoked or expired. A watch
	// with --enforce acts on it.
	Lapse   string `json:"lapse,omitempty"`
	LapseAt string `json:"lapse_at,omitempty"`

	// Launch is how the tag was claimed: "run", "wrap" or "attach:<kind>"
	// (for an attach, the kind of the agent it attached to). Untagged
	// agents have none.
	Launch string `json:"launch,omitempty"`
	// Receipt, Chain, ChainDepth and SubAgent say that the launch claims to
	// run under delegation receipts: the id of the last, the chain hash that
	// the gateway's launch certificate carries too, the number of receipts and
	// the sub-agent's name. They are the launch log's words; what the
	// reconciler checks of them is that no receipt of the chain was revoked.
	Receipt    string `json:"receipt,omitempty"`
	Chain      string `json:"chain,omitempty"`
	ChainDepth int    `json:"chain_depth,omitempty"`
	SubAgent   string `json:"sub_agent,omitempty"`
	// Link, LinkID, LinkProfile and LinkProblem are the launch log's words
	// about the tag's identity link: the launcher verified an identity token
	// offline ("verified": the token says what the tag's spiffe_id or
	// entra_agent_id says; "mismatch": it says something else) or it did not
	// ("claimed"; LinkProblem is why a token was not accepted). Nothing here
	// checked the token again: an EDR sees a process, not a token.
	Link        string `json:"link,omitempty"`
	LinkID      string `json:"link_id,omitempty"`
	LinkProfile string `json:"link_profile,omitempty"`
	LinkProblem string `json:"link_problem,omitempty"`
	TagID       string `json:"tag_id,omitempty"`
	KID         string `json:"kid,omitempty"`
	Owner       string `json:"owner,omitempty"`
	Agent       string `json:"agent,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Purpose     string `json:"purpose,omitempty"`
	Mine        bool   `json:"mine"`
	// ClaimsMyKey is set when the claimed tag id names a key in the
	// caller's set, whether or not the claim holds: an invalid claim to one
	// of your keys is someone posing as your agent.
	ClaimsMyKey bool              `json:"claims_my_key,omitempty"`
	TagSource   string            `json:"tag_source,omitempty"`
	Links       map[string]string `json:"links,omitempty"`

	Name         string             `json:"name,omitempty"`
	Image        string             `json:"image,omitempty"`
	SHA256       string             `json:"sha256,omitempty"`
	Signer       string             `json:"signer,omitempty"`
	Account      *telemetry.Account `json:"account,omitempty"`
	CatalogAgent string             `json:"catalog_agent,omitempty"`
	LaunchID     string             `json:"launch_id,omitempty"`
	Launcher     *ProcRef           `json:"launcher,omitempty"`
	AgentProcess *ProcRef           `json:"agent_process,omitempty"`
	Sources      []string           `json:"sources"`
	Notes        []string           `json:"notes,omitempty"`
	// Findings say something about how an agent was started that the
	// verdict does not: an unsafe permission mode, a package manager's
	// install script as an ancestor (see RowFinding).
	Findings []RowFinding `json:"findings,omitempty"`
	// Listens are the TCP sockets the agent process listens on, as a scan read
	// them (absent for telemetry that records none), Detached the launch a
	// scan joined the process to by the marker in its environment after the
	// process left the launch's tree.
	Listens  []RowListen  `json:"listens,omitempty"`
	Detached *RowDetached `json:"detached,omitempty"`
	// Frameworks are the threat framework ids (MITRE ATLAS, OWASP Agentic,
	// LLM and NHI Top 10) of the row's verdict reason, of a lapse and of its
	// findings; absent for a verified agent with none of them. The mapping is
	// rules/frameworks.json and docs/threat-model.md says what it means.
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
	// ToolScope is the tool scope the tag signs (what the agent may do, see
	// docs/approvals.md), once its signature verified; absent for a tag
	// without one.
	ToolScope *tag.ToolScope `json:"tool_scope,omitempty"`
}

// RowListen is one listening socket of an agent process.
type RowListen struct {
	Addr string `json:"addr"`
	Port int    `json:"port"`
	// Exposed is set when the address is not a loopback address.
	Exposed bool `json:"exposed,omitempty"`
}

// RowDetached says which launch a process that left its tree is attributed to.
// It is attribution, not verification: the launch log is self-reported and
// anyone can set the marker, so the row's verdict does not use it.
type RowDetached struct {
	LaunchID string   `json:"launch_id"`
	TagID    string   `json:"tag_id,omitempty"`
	Owner    string   `json:"owner,omitempty"`
	Agent    string   `json:"agent,omitempty"`
	Launch   string   `json:"launch,omitempty"`
	Started  string   `json:"started,omitempty"`
	Launcher *ProcRef `json:"launcher,omitempty"`
}

// Identities returns the SPIFFE and Microsoft Entra ids the agent's tag
// links, for a verified agent only: the links of a claim that does not hold
// are the claimer's words, so they are not shown as the agent's identity.
// Each carries its state: claimed, unless the launch log says that the
// launcher verified an identity token offline against the link (verified) or
// found that the token says something else (mismatch).
func (r *Row) Identities() []identity.Link {
	if r.Role != RoleAgent || (r.Verdict != Verified && r.Verdict != OtherOwner) {
		return nil
	}
	var out []identity.Link
	for _, l := range identity.FromLinks(r.Links) {
		if l.Name == identity.LinkSPIFFE || l.Name == identity.LinkEntraAgent {
			l.State = linkState(l, r.Link, r.LinkID, r.LinkProfile)
			out = append(out, l)
		}
	}
	return out
}

// ProcRef names another process of the same device.
type ProcRef struct {
	PID   int    `json:"pid"`
	Start string `json:"start,omitempty"`
	Name  string `json:"name,omitempty"`
}

// Reconciler collects events and decides verdicts.
type Reconciler struct {
	cfg      Config
	cat      *catalog.Catalog
	tree     *tree
	inputs   []Input
	problems []string
	events   int
	me       map[string]bool
	revoked  map[string]int64
	tags     map[string]*resolved
	attaches []*node // attach processes, in assignment order
	gw       gatewayState
	act      actionState
	inv      invState
	cloud    cloudState
	net      egressState
	files    filesState
}

// New returns a Reconciler for cfg.
func New(cfg Config) *Reconciler {
	if cfg.Tolerance == 0 {
		cfg.Tolerance = proc.StartTolerance
	}
	r := &Reconciler{cfg: cfg, cat: cfg.Catalog, tree: newTree(cfg.Tolerance), me: map[string]bool{},
		revoked: map[string]int64{}, tags: map[string]*resolved{}}
	if r.cat == nil {
		r.cat = catalog.Default()
	}
	for _, k := range cfg.Me {
		r.me[tag.ShortKeyID(strings.ToLower(k))] = true
	}
	for _, l := range cfg.Revocations {
		for _, e := range append(append([]tag.Revocation(nil), l.Revoked...), l.Receipts...) {
			if at, ok := r.revoked[e.ID]; !ok || e.At < at {
				r.revoked[e.ID] = e.At
			}
		}
	}
	return r
}

// AddInput registers an input and returns the function that adds its
// events. device is the device of events that do not name one. Events that
// cannot be placed in a process tree are listed as problems, not errors.
func (r *Reconciler) AddInput(format, file, device string) func(telemetry.ProcessEvent) error {
	r.inputs = append(r.inputs, Input{Format: format, File: file})
	idx := len(r.inputs) - 1
	return func(e telemetry.ProcessEvent) error {
		if e.Device == "" {
			e.Device = device
		}
		e.Normalize()
		if err := e.Validate(); err != nil {
			r.Problem("%s %s: skipped an event (pid %d): %v", format, file, e.PID, err)
			return nil
		}
		r.inputs[idx].Events++
		r.events++
		r.tree.add(&e, idx)
		return nil
	}
}

// maxProblems caps the problems a report lists.
const maxProblems = 1000

// Problem records something the report should mention.
func (r *Reconciler) Problem(format string, args ...any) {
	if len(r.problems) < maxProblems {
		r.problems = append(r.problems, sprintf(format, args...))
	} else if len(r.problems) == maxProblems {
		r.problems = append(r.problems, "more problems were not listed")
	}
}

// Finish builds the process trees and decides every verdict.
func (r *Reconciler) Finish() *Report {
	r.tree.unifyDevices()
	nodes := r.tree.link()
	for _, n := range nodes {
		r.assign(n)
	}
	r.placeAttaches(nodes)
	// Deciding can move processes between the attach claims of one agent,
	// so every group is decided before any row is written.
	for _, n := range nodes {
		if n.group != nil {
			r.decide(n.group)
		}
	}
	rep := &Report{V: SchemaVersion, Inputs: r.inputs, Problems: r.problems}
	rep.Counts.Events = r.events
	rep.Counts.Processes = len(nodes)
	rep.Counts.Devices = len(r.tree.devices)
	// nodes are ordered by device, start time and process id.
	var tags []*tag.Tag // the verified tag of each row, for the inventory
	for _, n := range nodes {
		if n.group == nil {
			continue
		}
		rep.Processes = append(rep.Processes, r.row(n))
		tags = append(tags, n.group.verdict.tag)
	}
	for i := range rep.Processes {
		row := &rep.Processes[i]
		switch {
		case row.Role == RoleAgent:
			rep.agents = append(rep.agents, row)
			rep.Counts.Agents++
			switch row.Verdict {
			case Verified:
				rep.Counts.Verified++
				if row.Mine {
					rep.Counts.Mine++
				}
			case OtherOwner:
				rep.Counts.OtherOwner++
			case ClaimInvalid:
				rep.Counts.ClaimInvalid++
			case Untagged:
				rep.Counts.Untagged++
			}
			for _, f := range row.Findings {
				switch f.Finding {
				case FindingUnsafeMode:
					rep.Counts.UnsafeMode++
				case FindingLifecycleAncestor:
					rep.Counts.LifecycleAncestor++
				case FindingConfigUnapproved:
					rep.Counts.ConfigUnapproved++
				case FindingExposedListener:
					rep.Counts.ExposedListener++
				case FindingRunnerUntagged:
					rep.Counts.RunnerUntagged++
				case FindingDetachedAgent:
					rep.Counts.DetachedAgent++
				}
			}
		case row.Role == RoleLauncher && row.AgentProcess == nil:
			rep.launchers = append(rep.launchers, row)
			rep.Counts.LaunchersWithoutAgent++
		}
	}
	if r.gw.given {
		rep.LLM = r.llm(nodes)
	}
	if r.act.given {
		rep.Actions = r.actions(nodes)
	}
	if r.inv.given {
		rep.Inventory = r.joinInventory(rep, tags)
	}
	if r.cloud.given {
		rep.Cloud = r.cloudReport()
	}
	if r.net.given {
		rep.Egress = r.egress(nodes)
	}
	if r.files.given {
		rep.Files = r.fileFindings()
	}
	rep.annotateFrameworks()
	return rep
}

func formatStart(n *node) string { return telemetry.FormatTime(n.start) }

func refOf(n *node) *ProcRef {
	if n == nil {
		return nil
	}
	return &ProcRef{PID: n.pid, Start: formatStart(n), Name: n.name()}
}

func (n *node) name() string {
	if n.img.name != "" {
		return n.img.name
	}
	return n.selfImg.name
}

// row renders a node's verdict.
func (r *Reconciler) row(n *node) Row {
	g := n.group
	v := g.verdict
	row := Row{
		Device: n.device, DeviceID: n.deviceID, PID: n.pid, Start: formatStart(n), Role: n.role,
		Verdict: v.verdict, Reason: v.reason, Detail: v.detail, Lapse: v.lapse,
		TagID: v.tagID, Mine: v.mine, ClaimsMyKey: v.claimsMine, TagSource: v.source,
		Receipt: v.receipt, Chain: v.chain, ChainDepth: v.chainDepth, SubAgent: v.subAgent,
		Link: v.link.state, LinkID: v.link.id, LinkProfile: v.link.profile, LinkProblem: v.link.problem,
		Name: n.name(), Sources: n.sources, LaunchID: n.launchID,
	}
	if v.tag != nil {
		t := v.tag
		row.KID, row.Owner, row.Agent, row.Kind, row.Purpose, row.Links = t.KID, t.Owner, t.Agent, t.Kind, t.Purpose, t.Links
		if !t.ToolScope.Empty() {
			row.ToolScope = t.ToolScope
		}
	} else if v.tagID != "" {
		row.KID, _ = tag.KeyIDFromTagID(v.tagID)
	}
	im := n.img
	if !n.observed {
		im = n.selfImg
	}
	if v.lapse != "" {
		row.LapseAt = fmtUnix(v.lapseAt)
	}
	row.Image, row.SHA256 = im.path, im.sha256
	if row.SHA256 == "" && im.sha1 != "" {
		row.SHA256 = r.cfg.HashAliases[im.sha1]
	}
	if im.sig != nil && im.sig.Status == telemetry.SigValid {
		row.Signer = im.sig.Publisher
	}
	if n.account != (telemetry.Account{}) {
		acc := n.account
		row.Account = &acc
	}
	if a, _ := r.cat.Match(im.name, im.original, im.cmdline); a != nil {
		row.CatalogAgent = a.Name
	}
	if g.launcher != nil {
		row.Launch = g.claim.launchMode(r.agentKind(g.agent, g.claim))
	}
	if g.launcher != nil && n != g.launcher {
		row.Launcher = refOf(g.launcher)
	}
	if g.agent != nil && n != g.agent {
		row.AgentProcess = refOf(g.agent)
	}
	if n.role == RoleAgent || n.role == RoleLauncher {
		row.Notes = v.notes
	}
	if n.role == RoleAgent {
		row.Findings = r.findings(n)
		row.Listens = rowListens(n)
		row.Detached = rowDetached(n)
		if row.LaunchID == "" && row.Detached != nil {
			row.LaunchID = row.Detached.LaunchID
		}
	}
	if row.LaunchID == "" && g.launcher != nil {
		row.LaunchID = g.launcher.launchID
	}
	row.Frameworks = FrameworksOf(&row)
	return row
}

// FrameworksOf returns the framework ids of a row: those of its verdict (of
// its reason for a claim that fails), of a lapse and of each finding, or nil.
// A verified agent without a lapse or a finding has none. It also sets the ids
// of each finding of the row. The report uses it for rows of a reconcile.json
// that an older agent-tag wrote.
func FrameworksOf(row *Row) *framework.Refs {
	d := framework.Default()
	refs := []framework.Refs{d.Verdict(row.Verdict, row.Reason)}
	if row.Lapse != "" {
		refs = append(refs, d.Reason(row.Lapse))
	}
	for i := range row.Findings {
		f := d.Finding(row.Findings[i].Finding)
		refs = append(refs, f)
		if !f.IsZero() {
			row.Findings[i].Frameworks = &f
		}
	}
	u := framework.Union(refs...)
	if u.IsZero() {
		return nil
	}
	return &u
}

// annotateFrameworks sets the framework ids of every finding of the gateway,
// action and inventory correlations.
func (rep *Report) annotateFrameworks() {
	d := framework.Default()
	of := func(name string) *framework.Refs {
		r := d.Finding(name)
		if r.IsZero() {
			return nil
		}
		return &r
	}
	if rep.LLM != nil {
		for i := range rep.LLM.Findings {
			rep.LLM.Findings[i].Frameworks = of(rep.LLM.Findings[i].Finding)
		}
	}
	if rep.Actions != nil {
		for i := range rep.Actions.Findings {
			rep.Actions.Findings[i].Frameworks = of(rep.Actions.Findings[i].Finding)
		}
	}
	if rep.Inventory != nil {
		for i := range rep.Inventory.Findings {
			f := &rep.Inventory.Findings[i]
			refs := []framework.Refs{d.Finding(f.Finding)}
			if f.Reason != "" {
				// the reason is a reason code, or the verdict of the agent's processes
				refs = append(refs, d.Reason(f.Reason), d.Verdict(f.Reason, ""))
			}
			if u := framework.Union(refs...); !u.IsZero() {
				f.Frameworks = &u
			}
		}
	}
}
