package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/halt"
	"github.com/petrhromadka/agent-tag/internal/identity"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/scan"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// tracker verifies the agents that run on this machine: a snapshot of the
// process table and the launch log records of the processes in it, through
// the reconciler, against this machine's trusted keys, pulled registries
// and revocation lists. This agent-tag binary is a genuine launcher, as for
// 'list', besides the builds the machine policy and the owners' registries
// vouch for and those given with --launcher.
type tracker struct {
	a        *App
	store    *store.Store
	cat      *catalog.Catalog
	me       []string
	builds   map[string]bool // --launcher
	self     string          // SHA-256 of this binary, "" when unreadable
	selfNote string
	device   string
	files    *scan.Files
	obs      *scan.Observer
	log      *scan.LaunchLog
	// gateways are gateway log files 'top' joins with the launches
	// (reconcile --gateway-log), read again on every scan.
	gateways []string
	// enforced is the newest enforced record of each agent process that
	// still runs, for 'top' and the dashboard.
	enforced map[watchKey]launchlog.Record
}

// trackerFlags are the flags scan and watch share.
type trackerFlags struct {
	home      *string
	me        multi
	launchers multi
	catalog   *string
}

func addTrackerFlags(fs *flag.FlagSet, home *string) *trackerFlags {
	f := &trackerFlags{home: home}
	fs.Var(&f.me, "me", "count tags of this key as mine: a fingerprint or short key id (repeatable; default: the owner keys in your store)")
	fs.Var(&f.launchers, "launcher", "also accept this agent-tag build as a genuine launcher: a file or sha256:<hex> (repeatable)")
	f.catalog = fs.String("catalog", "", "agent catalog file (default: the built-in catalog, catalog/agents.json)")
	return f
}

// newTracker checks the flags and opens what a scan needs. It returns
// ok=false with an exit code after reporting the problem.
func (a *App) newTracker(f *trackerFlags) (*tracker, int, bool) {
	t := &tracker{a: a, cat: catalog.Default(), builds: map[string]bool{}, files: &scan.Files{Signatures: runtime.GOOS != "linux"}, obs: &scan.Observer{}}
	if *f.catalog != "" {
		var err error
		if t.cat, err = catalog.Load(*f.catalog); err != nil {
			a.errorf("%v", err)
			return nil, exitInvalid, false
		}
	}
	for _, k := range f.me {
		k = strings.ToLower(k)
		if !isHex(k, 12) && !isHex(k, 32) {
			a.errorf("--me %s: want a key fingerprint (32 hex) or short key id (12 hex)", k)
			return nil, exitUsage, false
		}
		t.me = append(t.me, k)
	}
	for _, l := range f.launchers {
		if h, ok := strings.CutPrefix(l, "sha256:"); ok {
			h = strings.ToLower(h)
			if !isHex(h, 64) {
				a.errorf("--launcher %s: want sha256:<64 hex>", l)
				return nil, exitUsage, false
			}
			t.builds[h] = true
			continue
		}
		h, err := proc.FileSHA256(l)
		if err != nil {
			a.errorf("--launcher: %v", err)
			return nil, exitUsage, false
		}
		t.builds[h] = true
	}
	var err error
	if t.self, err = proc.ExeSHA256(os.Getpid()); err != nil {
		t.selfNote = fmt.Sprintf("cannot hash this agent-tag binary (%v): launches of this build count as genuine only through --launcher, the machine policy or a registry", err)
	}
	if t.device, err = os.Hostname(); err != nil {
		a.errorf("cannot read the host name: %v", err)
		return nil, exitInvalid, false
	}
	var ok bool
	if t.store, ok = a.open(*f.home); !ok {
		return nil, exitInvalid, false
	}
	dir, err := marker.Dir()
	if err != nil {
		a.errorf("%v", err)
		return nil, exitInvalid, false
	}
	t.log = &scan.LaunchLog{Path: launchlog.Path(dir)}
	return t, exitOK, true
}

// scanResult is one verification of the running agents.
type scanResult struct {
	rep    *reconcile.Report
	snap   *scan.Snapshot
	events []telemetry.ProcessEvent // the snapshot's, without the launch log's
	notes  []string
	// recs are the launch log records read since the previous scan (all of
	// them on the first).
	recs []launchlog.Record
	// enforced is the newest enforced record of each agent process of the
	// snapshot that has one.
	enforced map[watchKey]launchlog.Record
}

func (t *tracker) scan(now time.Time) (*scanResult, error) {
	// The launch log first: a record read before the snapshot names
	// processes that started before it.
	recs, err := t.log.Update()
	if err != nil {
		return nil, fmt.Errorf("launch log %s: %w", t.log.Path, err)
	}
	snap, err := scan.Take(t.device)
	if err != nil {
		return nil, err
	}
	t.noteEnforced(recs, snap)
	logEvents, named := t.log.Live(snap)
	ob := t.obs.Observe(snap, t.cat, named, t.log)
	events := snap.Events(t.files, t.cat, named, ob)

	cfg, notes, err := t.a.reconcileConfig(t.store, nil, nil, nil, now)
	if err != nil {
		return nil, err
	}
	notes = append(notes, ob.Notes...)
	cfg.Catalog, cfg.Now = t.cat, now
	if t.self != "" {
		cfg.Launchers.SHA256[t.self] = true
	} else {
		notes = append(notes, t.selfNote)
	}
	for h := range t.builds {
		cfg.Launchers.SHA256[h] = true
	}
	if len(t.me) > 0 {
		cfg.Me = t.me
	}
	r := reconcile.New(cfg)
	add := r.AddInput(scan.Source, "process table of "+t.device, t.device)
	for _, e := range events {
		_ = add(e)
	}
	if len(logEvents) > 0 {
		add := r.AddInput("launchlog", t.log.Path, t.device)
		for _, e := range logEvents {
			_ = add(e)
		}
	}
	for _, p := range t.log.Problems {
		r.Problem("%s", p)
	}
	for _, g := range t.gateways {
		if err := readGatewayFile(r, g); err != nil {
			r.Problem("gateway log %s: %v", g, err)
		}
	}
	if snap.Unreadable > 0 {
		r.Problem("scan: %d processes could not be read (protected processes, or other accounts' processes without administrator rights) and are not in the scan", snap.Unreadable)
	}
	if n := len(snap.Unhashed); n > 0 {
		r.Problem("scan: the executable image of %d agent or launcher processes (pids %s) could not be read, so they cannot be verified: they run as another account; scan as root or administrator to verify them", n, pidList(snap.Unhashed))
	}
	res := &scanResult{rep: r.Finish(), snap: snap, events: events, notes: notes, recs: recs}
	if len(t.enforced) > 0 {
		res.enforced = make(map[watchKey]launchlog.Record, len(t.enforced))
		for k, v := range t.enforced {
			res.enforced[k] = v
		}
	}
	return res, nil
}

// noteEnforced keeps the newest enforced record of each agent process that
// runs in the snapshot, and forgets the records of processes that are gone.
func (t *tracker) noteEnforced(recs []launchlog.Record, snap *scan.Snapshot) {
	for _, r := range recs {
		if r.Event != launchlog.Enforced || r.Host != t.device {
			continue
		}
		start, ok := parseStart(r.AgentStart)
		if !ok {
			continue
		}
		if t.enforced == nil {
			t.enforced = map[watchKey]launchlog.Record{}
		}
		t.enforced[watchKey{r.AgentPID, start}] = r
	}
	for k := range t.enforced {
		if !snap.Live(k.pid, k.start) {
			delete(t.enforced, k)
		}
	}
}

// readGatewayFile adds the records of a gateway log to the reconciler.
func readGatewayFile(r *reconcile.Reconciler, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return r.ReadGatewayLog(f, filepath.Base(path))
}

func pidList(pids []int) string {
	parts := make([]string, 0, len(pids))
	for i, p := range pids {
		if i == 10 {
			parts = append(parts, "...")
			break
		}
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ", ")
}

func (a *App) scan(args []string) int {
	fs, home := a.flags("scan")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag scan [--json] [flags]\n\n"+
			"Verifies the agents that run on this machine now, from the operating system's process table,\n"+
			"without an EDR: which run under a valid tag of yours or of another trusted owner, which claim a\n"+
			"tag they have no right to, and which known agents run untagged, each with the processes it\n"+
			"started. Run it as root or administrator to see other accounts' agents.\n\nFlags:\n")
		a.endUsage(fs)
	}
	asJSON := a.jsonFlag(fs)
	withInv := fs.Bool("inventory", false, "also read the agents' MCP servers, skills, hooks and rules files and flag what no trusted allow-list approves ('agent-tag inventory')")
	invf := addInventoryFlags(fs, false, false)
	eventsOut := fs.String("events", "", "also write the process snapshot as normalized events to this file, for 'reconcile --input events:<file>' (it holds every process's command line)")
	jsonl := fs.String("jsonl", "", "append one agent-verdict record per agent (JSON lines, the format of the launch log) to this file, for a log shipper such as the Wazuh agent; '-' prints them on stdout instead of the report")
	siem := fs.String("format", "", "print one SIEM event per agent and per finding instead of the report: "+siemfmt.Formats+" (docs/siem-formats.md)")
	tf := addTrackerFlags(fs, home)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	if *jsonl == "-" && *asJSON {
		a.failf("drop --json, or write the records to a file with --jsonl <file>", "--json and --jsonl - both print on stdout")
		return exitUsage
	}
	var siemFormat siemfmt.Format
	if *siem != "" {
		f, err := siemfmt.ParseFormat(*siem)
		switch {
		case err != nil:
			a.errorf("--format: %v", err)
			return exitUsage
		case *asJSON || *jsonl == "-":
			a.failf("drop --json and --jsonl -", "--format %s and --json both print on stdout", *siem)
			return exitUsage
		}
		siemFormat = f
	}
	t, code, ok := a.newTracker(tf)
	if !ok {
		return code
	}
	res, err := t.scan(time.Now())
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	for _, n := range res.notes {
		a.errorf("note: %s", n)
	}
	if *withInv {
		invf.cat = t.cat
		run, ok := a.runInventory(t.store, invf, res.snap.Time)
		if !ok {
			return exitInvalid
		}
		res.rep.Configuration = run.summary
		if res.rep.BOM, err = a.bomSummary(t.store, run.inv); err != nil {
			a.errorf("note: the agent BOMs were not checked: %v", err)
		}
		res.rep.Managed = a.scanManaged(t, res.rep, run.inv.Agents)
	} else if invFlagsSet(fs) {
		a.failf("add --inventory", "--project, --all-users, --agent, --path and --allow-list only apply with --inventory")
		return exitUsage
	}
	if *eventsOut != "" {
		if err := writeEvents(*eventsOut, res.events); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	if *jsonl != "" {
		if err := a.writeVerdictRecords(*jsonl, res.rep, launchlog.SourceScan, t.device, res.snap.Time); err != nil {
			a.errorf("--jsonl: %v", err)
			return exitInvalid
		}
		if *jsonl == "-" {
			return exitOK
		}
	}
	if siemFormat != "" {
		if err := res.rep.WriteSIEM(a.Stdout, siemFormat, res.snap.Time, a.Version); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		return exitOK
	}
	if *asJSON {
		if err := res.rep.WriteJSON(a.Stdout); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		return exitOK
	}
	writeScanText(a.Stdout, a.outStyle(), res, t.device)
	if res.rep.Configuration != nil {
		writeScanInventory(a.Stdout, a.outStyle(), res.rep.Configuration)
	}
	if res.rep.BOM != nil {
		writeScanBOM(a.Stdout, a.outStyle(), res.rep.BOM)
	}
	if res.rep.Managed != nil {
		writeScanManaged(a.Stdout, a.outStyle(), res.rep.Managed)
	}
	for _, p := range res.rep.Problems {
		a.errorf("note: %s", p)
	}
	return exitOK
}

// listenText lists listening sockets as "127.0.0.1:11434, 0.0.0.0:8080 (exposed)".
func listenText(ls []reconcile.RowListen) string {
	parts := make([]string, 0, len(ls))
	for _, l := range ls {
		p := net.JoinHostPort(oneLine(l.Addr), strconv.Itoa(l.Port))
		if l.Exposed {
			p += " (exposed)"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, ", ")
}

// invFlagsSet reports whether a flag that only the inventory reads was given.
func invFlagsSet(fs *flag.FlagSet) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "project", "all-users", "agent", "path", "allow-list":
			set = true
		}
	})
	return set
}

// writeEvents writes normalized events, one JSON object per line, readable
// only by the owner: they hold command lines.
func writeEvents(path string, events []telemetry.ProcessEvent) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, e := range events {
		line, err := json.Marshal(e)
		if err != nil {
			f.Close()
			return err
		}
		_, _ = w.Write(line) // a bufio.Writer keeps its first error and Flush returns it
		_ = w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// scanSections are the verdict groups scan prints, in order.
var scanSections = []struct {
	title string
	match func(*reconcile.Row) bool
}{
	{"Mine", func(r *reconcile.Row) bool { return r.Verdict == reconcile.Verified && r.Mine }},
	{"Verified", func(r *reconcile.Row) bool { return r.Verdict == reconcile.Verified && !r.Mine }},
	{"Other owner", func(r *reconcile.Row) bool { return r.Verdict == reconcile.OtherOwner }},
	{"Claim invalid", func(r *reconcile.Row) bool { return r.Verdict == reconcile.ClaimInvalid }},
	{"Untagged", func(r *reconcile.Row) bool { return r.Verdict == reconcile.Untagged }},
}

// writeScanText prints the agents by verdict, each with the processes below
// it as a tree.
func writeScanText(w io.Writer, st style, res *scanResult, device string) {
	rep := res.rep
	c := rep.Counts
	fmt.Fprintf(w, "%d agents on %s at %s: %d verified (%d mine), %d other owner, %d claim invalid, %d untagged\n",
		c.Agents, device, res.snap.Time.UTC().Format(time.RFC3339), c.Verified, c.Mine, c.OtherOwner, c.ClaimInvalid, c.Untagged)
	if c.UnsafeMode > 0 || c.LifecycleAncestor > 0 || c.ConfigUnapproved > 0 {
		fmt.Fprintf(w, "findings: %d in an unsafe permission mode, %d started below a package manager's install script, %d launched with configuration on no allow-list\n", c.UnsafeMode, c.LifecycleAncestor, c.ConfigUnapproved)
	}
	if c.ExposedListener > 0 || c.RunnerUntagged > 0 || c.DetachedAgent > 0 {
		fmt.Fprintf(w, "servers: %d listen on a non-loopback address, %d local model runners run untagged, %d agent daemons run detached with no launch\n", c.ExposedListener, c.RunnerUntagged, c.DetachedAgent)
	}
	ppid := map[int]int{}
	for _, p := range res.snap.Procs {
		ppid[p.PID] = p.PPID
	}
	for _, s := range scanSections {
		var agents []*reconcile.Row
		for i := range rep.Processes {
			r := &rep.Processes[i]
			if r.Role == reconcile.RoleAgent && s.match(r) {
				agents = append(agents, r)
			}
		}
		if len(agents) == 0 {
			continue
		}
		paint := map[string]func(string) string{"Mine": st.green, "Verified": st.green, "Other owner": st.yellow, "Claim invalid": st.red, "Untagged": st.yellow}[s.title]
		fmt.Fprintf(w, "\n%s\n", st.bold(paint(s.title)))
		for _, r := range agents {
			writeScanAgent(w, rep, r, ppid)
		}
	}
}

func writeScanAgent(w io.Writer, rep *reconcile.Report, r *reconcile.Row, ppid map[int]int) {
	head := fmt.Sprintf("  %s  pid %d  started %s", oneLine(r.Name), r.PID, r.Start)
	if r.Launcher != nil {
		head += fmt.Sprintf("  %s by pid %d", r.Launch, r.Launcher.PID)
	}
	fmt.Fprintln(w, head)
	if r.Reason != "" {
		fmt.Fprintf(w, "    %s: %s\n", r.Reason, oneLine(r.Detail))
	} else if r.Verdict == reconcile.Untagged {
		fmt.Fprintf(w, "    %s\n", oneLine(r.Detail))
	}
	if r.TagID != "" {
		line := "    tag " + r.TagID
		if r.Owner != "" {
			line += ": " + oneLine(r.Owner)
			if r.Agent != "" {
				line += ", " + oneLine(r.Agent)
			}
			if r.Purpose != "" {
				line += " (" + oneLine(r.Purpose) + ")"
			}
		}
		if r.ClaimsMyKey && !r.Mine {
			line += " [claims your key]"
		}
		fmt.Fprintln(w, line)
	}
	for _, l := range r.Identities() {
		name := "spiffe"
		if l.Kind == identity.KindEntra {
			name = "entra "
		}
		fmt.Fprintf(w, "    %s %s\n", name, oneLine(l.Text()))
	}
	if r.Account != nil {
		fmt.Fprintf(w, "    account %s\n", oneLine(accountText(r.Account)))
	}
	if len(r.Listens) > 0 {
		fmt.Fprintf(w, "    listens %s\n", listenText(r.Listens))
	}
	if d := r.Detached; d != nil {
		line := "    detached from launch " + oneLine(d.LaunchID)
		if d.TagID != "" {
			line += " of tag " + oneLine(d.TagID)
		}
		if d.Owner != "" {
			line += ", " + oneLine(d.Owner)
		}
		fmt.Fprintln(w, line+" (attributed by the launch marker in its environment, not verified)")
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "    note: %s\n", oneLine(n))
	}
	for _, f := range r.Findings {
		fmt.Fprintf(w, "    finding %s: %s\n", f.Finding, oneLine(f.Detail))
	}
	// The processes below the agent, as a tree by parent process id.
	below := map[int][]*reconcile.Row{}
	for i := range rep.Processes {
		d := &rep.Processes[i]
		if d.Role != reconcile.RoleDescendant || d.AgentProcess == nil || d.AgentProcess.PID != r.PID || d.AgentProcess.Start != r.Start || d.Device != r.Device {
			continue
		}
		parent := ppid[d.PID]
		below[parent] = append(below[parent], d)
	}
	var walk func(pid, depth int)
	walk = func(pid, depth int) {
		kids := below[pid]
		sort.Slice(kids, func(i, j int) bool { return kids[i].PID < kids[j].PID })
		delete(below, pid)
		for _, d := range kids {
			fmt.Fprintf(w, "%s%s  pid %d\n", strings.Repeat("  ", depth+2), oneLine(d.Name), d.PID)
			if depth < 32 {
				walk(d.PID, depth+1)
			}
		}
	}
	walk(r.PID, 0)
	// Descendants whose parent is not known to the snapshot (an attach's
	// processes under a shell that exited) are listed flat.
	var rest []*reconcile.Row
	for _, ds := range below {
		rest = append(rest, ds...)
	}
	sort.Slice(rest, func(i, j int) bool { return rest[i].PID < rest[j].PID })
	for _, d := range rest {
		fmt.Fprintf(w, "    %s  pid %d\n", oneLine(d.Name), d.PID)
	}
}

func accountText(acc *telemetry.Account) string {
	switch {
	case acc.Name != "" && acc.ID != "":
		return acc.Name + " (" + acc.ID + ")"
	case acc.Name != "":
		return acc.Name
	}
	return acc.ID
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// tryLock takes the lock that keeps a second watch from writing the same
// launch log.
func tryLock(path string) (func(), error) {
	unlock, err := safefile.TryLock(path, 0o600)
	if errors.Is(err, safefile.ErrLocked) {
		return nil, fmt.Errorf("another 'agent-tag watch' already writes this launch log (lock %s)", path)
	}
	return unlock, err
}

// watchSignals returns a channel that receives when watch is asked to stop.
func watchSignals() <-chan os.Signal {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	return c
}

// watchKey identifies an agent process across scans.
type watchKey struct {
	pid   int
	start time.Time
}

// watchState is what watch last recorded about an agent process.
type watchState struct {
	key watchKey
	rec launchlog.Record
}

func (a *App) watch(args []string) int {
	fs, home := a.flags("watch")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag watch [--interval 10s] [flags]\n\n"+
			"Scans the running agents (as 'agent-tag scan') every interval until stopped, and appends a record\n"+
			"to the launch log when an agent appears (agent-start), when its verdict changes (agent-change)\n"+
			"and when it is gone (agent-stop), so log shippers, osquery and Wazuh get the verdicts as events.\n"+
			"It also prints each record on stdout, as one JSON object per line with --json.\n\n"+
			"With --enforce it also checks every running agent against the revocations and expiry each interval\n"+
			"(run 'agent-tag pull' on a schedule to keep them current): an agent whose tag was revoked, expired,\n"+
			"is not yet valid or fails a binding gets an 'enforced' record and, with --alert-exec or --notify, an\n"+
			"alert. --enforce=stop also ends it and its processes (SIGTERM, then SIGKILL after --grace). The\n"+
			"machine policy can set enforce: stop; a command line cannot lower it. A pass of stop ends at most\n"+
			"--max-stops agents and none when most of the verified agents turned expired at once (a clock\n"+
			"jump); an enforce-suspended record says so.\n\nFlags:\n")
		a.endUsage(fs)
	}
	interval := fs.Duration("interval", 10*time.Second, "time between scans (at least 1s)")
	a.jsonFlag(fs)
	ef := addEnforceFlags(fs, false)
	tf := addTrackerFlags(fs, home)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	if *interval < time.Second {
		a.errorf("--interval must be at least 1s")
		return exitUsage
	}
	enf, code, ok := a.newEnforcer(ef.mode.mode, ef, true)
	if !ok {
		return code
	}
	t, code, ok := a.newTracker(tf)
	if !ok {
		return code
	}
	if enf != nil {
		enf.halted = func() halt.State { return haltState(t.store) }
		enf.signals = ssfState(t.store)
	}
	sw := a.newSSFWatch(t.store)
	unlock, err := tryLock(t.log.Path + ".watch-lock")
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	defer unlock()
	stop := watchSignals()
	mw := a.newManagedWatch(t.cat)
	var state []watchState
	first := true
	lastErr, lastNotes := "", ""
	for {
		now := time.Now()
		res, err := t.scan(now)
		switch {
		case err != nil:
			if msg := err.Error(); msg != lastErr {
				a.errorf("%v", err)
				lastErr = msg
			}
		default:
			lastErr = ""
			if notes := strings.Join(res.notes, "\n"); notes != lastNotes {
				for _, n := range res.notes {
					a.errorf("note: %s", n)
				}
				lastNotes = notes
			}
			if first {
				state = replayWatch(res.recs, t.device)
				if enf != nil {
					enf.seed(res.recs, t.device)
				}
				first = false
			}
			mw.check(res.rep.Processes)
			var recs, enforced []launchlog.Record
			sw.remember(state)
			state, recs = diffWatch(state, res.rep, t.device, now)
			a.writeWatch(t.log.Path, recs)
			if enf != nil {
				enforced = enf.apply(res, t.device)
				a.writeWatch(t.log.Path, enforced)
				enf.alerts(enforced)
			}
			sw.emit(res, recs, enforced)
		}
		select {
		case <-stop:
			return exitOK
		case <-time.After(*interval):
		}
	}
}

// writeWatch appends records to the launch log and prints them on stdout.
func (a *App) writeWatch(path string, recs []launchlog.Record) {
	for _, r := range recs {
		if err := launchlog.Append(path, r); err != nil {
			a.errorf("cannot write launch log %s: %v", path, err)
		}
		if a.jsonMode() {
			line, _ := json.Marshal(r)
			fmt.Fprintln(a.Stdout, string(line))
			continue
		}
		fmt.Fprintln(a.Stdout, describeWatch(r))
	}
}

// replayWatch rebuilds what an earlier watch last recorded about the agents
// it did not see stop, from the launch log, so that a restarted watch does
// not record a running agent twice and records the stop of one that exited
// in between.
func replayWatch(recs []launchlog.Record, device string) []watchState {
	var state []watchState
	for _, r := range recs {
		if r.Host != device || r.AgentPID <= 0 {
			continue
		}
		start, err := telemetry.ParseTime(r.AgentStart)
		if err != nil {
			continue
		}
		k := watchKey{r.AgentPID, start}
		switch r.Event {
		case launchlog.AgentStart, launchlog.AgentChange:
			state = setWatch(state, watchState{k, r})
		case launchlog.AgentStop:
			state = dropWatch(state, k)
		}
	}
	return state
}

func findWatch(state []watchState, k watchKey) int {
	for i, s := range state {
		if s.key.pid == k.pid && proc.SameStart(s.key.start, k.start) {
			return i
		}
	}
	return -1
}

func setWatch(state []watchState, s watchState) []watchState {
	if i := findWatch(state, s.key); i >= 0 {
		state[i] = s
		return state
	}
	return append(state, s)
}

func dropWatch(state []watchState, k watchKey) []watchState {
	if i := findWatch(state, k); i >= 0 {
		return append(state[:i], state[i+1:]...)
	}
	return state
}

// diffWatch compares the agents of a scan with what was last recorded and
// returns the new state and the records to append: agent-start for an agent
// not recorded yet, agent-change when its verdict or tag changed, and
// agent-stop, with the last recorded verdict, for one that is gone.
func diffWatch(state []watchState, rep *reconcile.Report, device string, now time.Time) ([]watchState, []launchlog.Record) {
	var out []launchlog.Record
	seen := map[int]bool{}
	for i := range rep.Processes {
		row := &rep.Processes[i]
		if row.Role != reconcile.RoleAgent {
			continue
		}
		start, err := telemetry.ParseTime(row.Start)
		if err != nil {
			continue
		}
		k := watchKey{row.PID, start}
		rec := watchRecord(row, device, now)
		j := findWatch(state, k)
		switch {
		case j < 0:
			rec.Event = launchlog.AgentStart
			state = append(state, watchState{k, rec})
			j = len(state) - 1
			out = append(out, rec)
		case changed(state[j].rec, rec):
			rec.Event = launchlog.AgentChange
			state[j] = watchState{k, rec}
			out = append(out, rec)
		}
		seen[j] = true
	}
	kept := state[:0]
	for i, s := range state {
		if seen[i] {
			kept = append(kept, s)
			continue
		}
		r := s.rec
		r.Event, r.Time = launchlog.AgentStop, marker.Precise(now)
		out = append(out, r)
	}
	return kept, out
}

// changed reports whether a verdict differs from the recorded one in
// anything a log consumer acts on.
func changed(old, cur launchlog.Record) bool {
	return old.Verdict != cur.Verdict || old.Reason != cur.Reason || old.TagID != cur.TagID || old.Mine != cur.Mine || old.Launch != cur.Launch
}

// watchRecord describes an agent's verdict as a launch log record.
func watchRecord(row *reconcile.Row, device string, now time.Time) launchlog.Record {
	rec := launchlog.Record{
		Time: marker.Precise(now), Host: device, LaunchID: row.LaunchID,
		TagID: row.TagID, KID: row.KID, Owner: row.Owner, Agent: row.Agent, Kind: row.Kind, Purpose: row.Purpose,
		Launch: row.Launch, AgentPID: row.PID, AgentStart: row.Start, ExePath: row.Image, ExeSHA256: row.SHA256,
		Verdict: row.Verdict, Reason: row.Reason, Detail: row.Detail, Mine: row.Mine, CatalogAgent: row.CatalogAgent,
	}
	if row.Account != nil {
		rec.User = &proc.User{ID: row.Account.ID, Name: row.Account.Name, UPN: row.Account.UPN}
	}
	if row.Launcher != nil {
		rec.LauncherPID, rec.LauncherStart = row.Launcher.PID, row.Launcher.Start
	}
	for _, f := range row.Findings {
		rec.Findings = append(rec.Findings, f.Finding)
		if f.Finding == reconcile.FindingUnsafeMode {
			rec.Mode = f.Mode
		}
	}
	return rec
}

// describeWatch is the line watch prints for a record, for example
// "2026-12-04T10:00:05Z agent-start claude (pid 4243): verified, mine, tag
// agt2_... of Platform team".
func describeWatch(r launchlog.Record) string {
	if r.Event == launchlog.Enforced || r.Event == launchlog.EnforceSuspended {
		return describeEnforced(r)
	}
	when := r.Time
	if t, err := time.Parse(time.RFC3339Nano, r.Time); err == nil {
		when = t.UTC().Format(time.RFC3339)
	}
	name := filepath.Base(strings.ReplaceAll(r.ExePath, `\`, "/"))
	if r.ExePath == "" {
		name = "agent"
	}
	s := fmt.Sprintf("%s %s %s (pid %d): %s", when, r.Event, name, r.AgentPID, r.Verdict)
	if r.Reason != "" {
		s += " " + r.Reason
	}
	if r.Mine {
		s += ", mine"
	}
	switch {
	case r.TagID != "" && r.Owner != "":
		s += ", tag " + r.TagID + " of " + oneLine(r.Owner)
	case r.TagID != "":
		s += ", tag " + r.TagID
	case r.CatalogAgent != "":
		s += " (" + r.CatalogAgent + ")"
	}
	if r.Mode != "" {
		s += ", " + r.Mode + " mode"
	}
	var others []string
	for _, f := range r.Findings {
		if f != reconcile.FindingUnsafeMode {
			others = append(others, f)
		}
	}
	if len(others) > 0 {
		s += ", " + strings.Join(others, ", ")
	}
	return s
}
