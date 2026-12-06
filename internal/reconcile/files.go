package reconcile

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/files"
)

// Findings of the file telemetry join (docs/reconcile.md, "Secret access and
// agent configuration writes").
const (
	// FindingConfigWritten: a process that is not the agent wrote a
	// configuration file of an agent (its hooks, MCP servers, skills or rules
	// files): the Tensorlake worm writes .claude/settings.json below an npm
	// install script. The finding names the writer, the file, and whether the
	// writer descends from a package manager that runs install scripts.
	FindingConfigWritten = "agent-config-written"
	// FindingFileSecretAccess: a process that is an agent, below an agent or
	// below a package manager running install scripts opened a credential file
	// (an SSH key, cloud credentials, .npmrc, the login of another AI tool).
	// It is the same finding id as the action log's secret-access; this one
	// comes from the EDR and names the process, that one from the agent's own
	// hook and names the call.
	FindingFileSecretAccess = "secret-access"
)

// Reasons of a file finding: how the writer or the reader relates to an agent
// or a package manager.
const (
	// ReasonLifecycleAncestor: the process descends from a package manager that
	// runs the install scripts of packages (npm install, pnpm add, ...).
	ReasonLifecycleAncestor = "lifecycle-ancestor"
	// ReasonAgentSelf: the process is an agent (reads a credential that is not
	// its own; writes the configuration of another agent).
	ReasonAgentSelf = "agent"
	// ReasonAgentDescendant: the process is below an agent: a shell, a script or
	// a tool the agent started.
	ReasonAgentDescendant = "agent-descendant"
	// ReasonOtherProcess: agent-config-written by a process that is neither of
	// the above (or whose ancestry the telemetry does not show).
	ReasonOtherProcess = "other-process"
)

// Files is the join of file telemetry with the process tree and the sensitive
// path classifier. It is present when file telemetry was given.
type Files struct {
	Counts FilesCounts `json:"counts"`
	// Findings are ordered by finding, device, process and path.
	Findings []FileFinding `json:"findings,omitempty"`
}

// FilesCounts summarizes the file events.
type FilesCounts struct {
	Events int `json:"events"`
	Reads  int `json:"reads"`
	Writes int `json:"writes"`
	// Sensitive counts the events on a path of the classifier (a credential
	// read, an agent configuration write); Ignored the part of them that is
	// the agent's own, or a trusted writer's (an editor, git, agent-tag).
	Sensitive int `json:"sensitive"`
	Ignored   int `json:"ignored,omitempty"`
	// Unjoined counts the reads of a credential by a process that is not in the
	// process telemetry: its ancestry is unknown, so no finding is made.
	Unjoined int `json:"unjoined,omitempty"`
	// SecretAccess and ConfigWritten count findings, not events.
	SecretAccess  int `json:"secret_access"`
	ConfigWritten int `json:"agent_config_written"`
}

// FileFinding is one process touching one sensitive file.
type FileFinding struct {
	Finding string `json:"finding"`
	Reason  string `json:"reason"`
	Device  string `json:"device"`
	// PID, Start and Process say which process touched the file; Image is its
	// executable as the telemetry recorded it.
	PID     int    `json:"pid,omitempty"`
	Start   string `json:"start,omitempty"`
	Process string `json:"process,omitempty"`
	Image   string `json:"image,omitempty"`
	Account string `json:"account,omitempty"`
	// Path is the file, Class the sensitive path class ("ssh-private-key",
	// "agent-config/hooks"), Config the configuration kind (hooks, mcp, skills,
	// rules) and ConfigAgent the catalog agents the file belongs to, for an
	// agent-config-written.
	Path        string   `json:"path"`
	Class       string   `json:"class"`
	Config      string   `json:"config,omitempty"`
	ConfigAgent []string `json:"config_agent,omitempty"`
	// Ancestor says what the reason is about: the agent the process is or is
	// below, or the package manager above it; PackageManager names the
	// package manager and its verb ("npm install") for lifecycle-ancestor.
	Ancestor       *ProcRef `json:"ancestor,omitempty"`
	PackageManager string   `json:"package_manager,omitempty"`
	// Verdict is the verdict of that agent, TagID its tag.
	Verdict string `json:"verdict,omitempty"`
	TagID   string `json:"tag_id,omitempty"`
	Events  int    `json:"events"`
	First   string `json:"first,omitempty"`
	Last    string `json:"last,omitempty"`
	// Sources are the readers the events came from ("sysmon-file").
	Sources []string `json:"sources,omitempty"`
	Detail  string   `json:"detail"`
	// Frameworks are the threat framework ids of the finding (rules/frameworks.json).
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

// filesState collects the file events of a run.
type filesState struct {
	given  bool
	events []files.Event
}

// AddFiles registers a file telemetry input, like AddInput does for process
// telemetry. device is the device of events that name none (an eslogger or an
// osqueryi export of one machine, say). Events that are not valid are skipped
// as problems.
func (r *Reconciler) AddFiles(format, file, device string) func(files.Event) error {
	r.files.given = true
	r.inputs = append(r.inputs, Input{Format: format, File: file})
	idx := len(r.inputs) - 1
	return func(e files.Event) error {
		if e.Device == "" {
			e.Device = device
		}
		e.Normalize()
		if err := e.Validate(); err != nil {
			r.Problem("%s %s: skipped a file event: %v", format, file, err)
			return nil
		}
		if e.Device == "" {
			r.Problem("%s %s: skipped a file event that names no device (use --device)", format, file)
			return nil
		}
		r.inputs[idx].Events++
		r.files.events = append(r.files.events, e)
		return nil
	}
}

type fileKey struct {
	finding, reason, device, path string
	pid                           int
	start, entity                 string
}

// fileFindings joins the file events with the process tree and the sensitive
// path classifier, once the verdicts are decided.
func (r *Reconciler) fileFindings() *Files {
	out := &Files{}
	sens := r.cat.Sensitive
	events := r.files.events
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
	findings := map[fileKey]*FileFinding{}
	var order []fileKey
	note := func(k fileKey, f FileFinding, e *files.Event) {
		if old := findings[k]; old != nil {
			old.Events++
			old.Sources = addSorted(old.Sources, e.Source)
			if e.Time.Before(timeOf(old.First)) {
				old.First = telemetry.FormatTime(e.Time)
			}
			if e.Time.After(timeOf(old.Last)) {
				old.Last = telemetry.FormatTime(e.Time)
			}
			return
		}
		f.Events, f.First, f.Last = 1, telemetry.FormatTime(e.Time), telemetry.FormatTime(e.Time)
		f.Sources = []string{e.Source}
		findings[k] = &f
		order = append(order, k)
	}
	out.Counts.Events = len(events)
	for i := range events {
		e := &events[i]
		if e.Op == files.OpRead {
			out.Counts.Reads++
		} else {
			out.Counts.Writes++
		}
		if sens == nil {
			continue
		}
		hits := sens.Match(e.Path, "")
		var n *node
		if e.ProcessKnown() {
			if d := r.tree.deviceByName(e.Device); d != nil {
				n = d.lookup(r.tree, e.PID, e.Start, e.EntityID, e.Time)
			}
		}
		switch e.Op {
		case files.OpWrite:
			cfg := catalog.Hits(hits, catalog.SensitiveAgentConfig)
			if len(cfg) == 0 {
				continue
			}
			out.Counts.Sensitive++
			r.configWritten(e, n, cfg, &out.Counts, note)
		case files.OpRead:
			cred := catalog.Hits(hits, catalog.SensitiveCredential)
			if len(cred) == 0 {
				continue
			}
			out.Counts.Sensitive++
			r.secretRead(e, n, cred, &out.Counts, note)
		}
	}
	for _, k := range order {
		out.Findings = append(out.Findings, *findings[k])
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		a, b := &out.Findings[i], &out.Findings[j]
		if a.Finding != b.Finding {
			return a.Finding < b.Finding
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		if a.PID != b.PID {
			return a.PID < b.PID
		}
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		return a.Path < b.Path
	})
	for _, f := range out.Findings {
		switch f.Finding {
		case FindingConfigWritten:
			out.Counts.ConfigWritten++
		case FindingFileSecretAccess:
			out.Counts.SecretAccess++
		}
	}
	d := framework.Default()
	for i := range out.Findings {
		if refs := d.Finding(out.Findings[i].Finding); !refs.IsZero() {
			out.Findings[i].Frameworks = &refs
		}
	}
	return out
}

// agentAbove returns the agent process a process is or is below, and whether
// it is the agent itself. nil when no agent is above it.
func agentAbove(n *node) (agent *node, self bool) {
	for m, depth := n, 0; m != nil && depth < lifecycleDepth; m, depth = m.parent, depth+1 {
		if m.role == RoleAgent && m.group != nil {
			return m, m == n
		}
	}
	return nil, false
}

// catalogKind is the catalog kind of an agent process: the agent its image or
// command line matches, else the kind of its verified tag.
func (r *Reconciler) catalogKind(a *node) string {
	if a == nil || a.group == nil {
		return ""
	}
	if a.group.catalog != nil {
		return a.group.catalog.Kind
	}
	if t := a.group.verdict.tag; t != nil {
		return t.Kind
	}
	im := a.img
	if !a.observed {
		im = a.selfImg
	}
	if ag, _ := r.cat.Match(im.name, im.original, im.cmdline); ag != nil {
		return ag.Kind
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// trustedWriter says whether an image is one that routinely writes agent
// configuration: an editor or a browser of the catalog, git (a checkout
// writes the files a repository holds) and agent-tag itself ('integrate'
// writes the hook configuration), by image name.
func (r *Reconciler) trustedWriter(name string) bool {
	if name == "" {
		return false
	}
	for _, list := range [][]string{r.cat.Browsers, r.cat.Editors, r.cat.Sensitive.TrustedWriterNames()} {
		if containsFold(list, name) {
			return true
		}
	}
	return false
}

// processName is the image name of an event's process: the node's, else the
// event's.
func processName(n *node, e *files.Event) string {
	if n != nil && n.name() != "" {
		return n.name()
	}
	return telemetry.BaseName(e.Image)
}

func (r *Reconciler) base(f *FileFinding, e *files.Event, n *node, h catalog.SensitiveHit) {
	f.Device, f.Path, f.Class, f.Process, f.Image = e.Device, e.Path, h.Class, processName(n, e), e.Image
	f.Account = e.User
	if n != nil {
		f.Device, f.PID, f.Start = n.device, n.pid, formatStart(n)
		if n.account.Name != "" {
			f.Account = n.account.Name
		}
		if im := n.img; n.observed && im.path != "" {
			f.Image = im.path
		}
	} else {
		f.PID = e.PID
		if !e.Start.IsZero() {
			f.Start = telemetry.FormatTime(e.Start)
		}
	}
}

func (r *Reconciler) configWritten(e *files.Event, n *node, hits []catalog.SensitiveHit, c *FilesCounts, note func(fileKey, FileFinding, *files.Event)) {
	h := hits[0]
	var owners []string
	for _, x := range hits {
		for _, a := range x.Agents {
			if !contains(owners, a) {
				owners = append(owners, a)
			}
		}
	}
	name := processName(n, e)
	if r.trustedWriter(name) {
		c.Ignored++
		return
	}
	f := FileFinding{Finding: FindingConfigWritten, Reason: ReasonOtherProcess, Config: h.Kind, ConfigAgent: owners}
	r.base(&f, e, n, h)
	var how string
	switch {
	case n != nil:
		agent, self := agentAbove(n)
		kind := r.catalogKind(agent)
		switch {
		case agent != nil && self && contains(owners, kind):
			c.Ignored++ // the agent writing its own configuration
			return
		case agent != nil && self:
			f.Reason, f.Ancestor = ReasonAgentSelf, refOf(agent)
			how = sprintf("%s, an agent (%s), is not the agent this file belongs to", name, nz(kind, "unknown kind"))
		case agent != nil:
			f.Reason, f.Ancestor = ReasonAgentDescendant, refOf(agent)
			how = sprintf("%s was started below the agent %s (pid %d)", name, agent.name(), agent.pid)
		}
		if lc := r.lifecycleOf(n); lc != nil {
			f.Reason, f.Ancestor, f.PackageManager = ReasonLifecycleAncestor, refOf(lc.manager), lc.label
			how = sprintf("%s was started below %s (pid %d), which runs the install scripts of packages%s, and", name, lc.label, lc.manager.pid, lc.via)
		}
		if g := agentGroup(agent); g != nil {
			f.Verdict, f.TagID = g.verdict.verdict, g.verdict.tagID
		}
	default:
		// the process is not in the telemetry: only the file event describes it
		if ag, _ := r.cat.Match(name, "", ""); ag != nil && contains(owners, ag.Kind) {
			c.Ignored++ // an event of a Sysmon file filter names the image and nothing above it
			return
		}
		how = sprintf("%s (pid %d), which is not in the process telemetry, so its ancestry is not known", nz(name, "a process"), e.PID)
	}
	f.Detail = sprintf("%s wrote %s (%s of %s)", nz(how, name), e.Path, h.Title, strings.Join(owners, ", "))
	note(fileKey{finding: f.Finding, reason: f.Reason, device: f.Device, path: strings.ToLower(e.Path), pid: f.PID, start: f.Start, entity: e.EntityID}, f, e)
}

func (r *Reconciler) secretRead(e *files.Event, n *node, hits []catalog.SensitiveHit, c *FilesCounts, note func(fileKey, FileFinding, *files.Event)) {
	if n == nil {
		c.Unjoined++
		return
	}
	agent, self := agentAbove(n)
	kind := r.catalogKind(agent)
	f := FileFinding{Finding: FindingFileSecretAccess}
	var why string
	switch {
	case agent != nil && self:
		f.Reason, f.Ancestor = ReasonAgentSelf, refOf(agent)
		why = sprintf("%s, an agent,", n.name())
	case agent != nil:
		f.Reason, f.Ancestor = ReasonAgentDescendant, refOf(agent)
		why = sprintf("%s, started below the agent %s (pid %d),", n.name(), agent.name(), agent.pid)
	default:
		lc := r.lifecycleOf(n)
		if lc == nil {
			c.Unjoined++ // a process that has nothing to do with an agent: ordinary use of the credential
			return
		}
		f.Reason, f.Ancestor, f.PackageManager = ReasonLifecycleAncestor, refOf(lc.manager), lc.label
		why = sprintf("%s, started below %s (pid %d), which runs the install scripts of packages%s,", n.name(), lc.label, lc.manager.pid, lc.via)
	}
	// the agent's own credentials are not a finding for it or for its children
	var use []catalog.SensitiveHit
	for _, h := range hits {
		if kind != "" && contains(h.Agents, kind) {
			continue
		}
		use = append(use, h)
	}
	if len(use) == 0 {
		c.Ignored++
		return
	}
	h := use[0]
	r.base(&f, e, n, h)
	if g := agentGroup(agent); g != nil {
		f.Verdict, f.TagID = g.verdict.verdict, g.verdict.tagID
	}
	f.Detail = sprintf("%s opened %s (%s)", why, e.Path, h.Title)
	note(fileKey{finding: f.Finding, reason: f.Reason, device: f.Device, path: strings.ToLower(e.Path), pid: f.PID, start: f.Start, entity: e.EntityID}, f, e)
}

func agentGroup(a *node) *group {
	if a == nil {
		return nil
	}
	return a.group
}

// MergeFiles joins the file sections of several reports into one, for the
// fleet view. The counts are summed, and a finding that two reports both
// have (same finding, reason, device, process and path) is listed once, with
// the events of both.
func MergeFiles(in ...*Files) *Files {
	var all []*Files
	for _, f := range in {
		if f != nil {
			all = append(all, f)
		}
	}
	switch len(all) {
	case 0:
		return nil
	case 1:
		return all[0]
	}
	out := &Files{}
	idx := map[string]int{}
	for _, f := range all {
		c := &out.Counts
		c.Events += f.Counts.Events
		c.Reads += f.Counts.Reads
		c.Writes += f.Counts.Writes
		c.Sensitive += f.Counts.Sensitive
		c.Ignored += f.Counts.Ignored
		c.Unjoined += f.Counts.Unjoined
		for _, x := range f.Findings {
			key := strings.Join([]string{x.Finding, x.Reason, x.Device, strconv.Itoa(x.PID), x.Start, strings.ToLower(x.Path)}, "\x00")
			if i, ok := idx[key]; ok {
				o := &out.Findings[i]
				o.Events += x.Events
				for _, s := range x.Sources {
					o.Sources = addSorted(o.Sources, s)
				}
				if x.First != "" && (o.First == "" || x.First < o.First) {
					o.First = x.First
				}
				if x.Last > o.Last {
					o.Last = x.Last
				}
				continue
			}
			idx[key] = len(out.Findings)
			out.Findings = append(out.Findings, x)
		}
	}
	for _, x := range out.Findings {
		switch x.Finding {
		case FindingConfigWritten:
			out.Counts.ConfigWritten++
		case FindingFileSecretAccess:
			out.Counts.SecretAccess++
		}
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		a, b := &out.Findings[i], &out.Findings[j]
		if a.Finding != b.Finding {
			return a.Finding < b.Finding
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		if a.PID != b.PID {
			return a.PID < b.PID
		}
		return a.Path < b.Path
	})
	return out
}

// writeMarkdown writes the "Secret access and agent configuration" section of
// the reconcile summary.
func (f *Files) writeMarkdown(b *strings.Builder) {
	c := f.Counts
	b.WriteString("\n## Secret access and agent configuration\n\n")
	fmt.Fprintf(b, "%d file events (%d reads, %d writes), %d of them on a sensitive path (%d the agent's own or a trusted writer's, left alone; %d reads by a process that is not in the process telemetry or has nothing to do with an agent). **%d secret-access, %d agent-config-written.**\n\n",
		c.Events, c.Reads, c.Writes, c.Sensitive, c.Ignored, c.Unjoined, c.SecretAccess, c.ConfigWritten)
	b.WriteString("`secret-access`: a process that is an agent, is below an agent or is below a package manager running install scripts opened a credential file of `catalog/sensitive-paths.json` that is not its own agent's. `agent-config-written`: a process that is not the agent wrote a hooks, MCP, skills or rules file of an agent; `lifecycle-ancestor` marks a writer below an install script (the Tensorlake shape). The events come from the EDR, not from the agent: they show which process touched which file, not what was done with it.\n\n")
	if len(f.Findings) == 0 {
		return
	}
	b.WriteString("| Finding | Reason | Device | PID | Started | Process | Verdict | Class | Path | Events | Frameworks | Detail |\n| --- | --- | --- | ---: | --- | --- | --- | --- | --- | ---: | --- | --- |\n")
	for _, x := range f.Findings {
		pid := ""
		if x.PID > 0 {
			pid = strconv.Itoa(x.PID)
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %d | %s | %s |\n", x.Finding, x.Reason, cell(x.Device), pid, x.Start, cell(x.Process), cell(x.Verdict), x.Class, cell(x.Path), x.Events, frameworksCell(x.Frameworks), cell(x.Detail))
	}
}
