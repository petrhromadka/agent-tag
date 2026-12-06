package cli

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/registry"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

type listedTag struct {
	tagInfo
	Status string `json:"status"`
	// Source is "store" for tags in the store, otherwise the source of the
	// pulled registry that publishes the tag.
	Source string `json:"source"`
}

// Marker states reported by list. Only "running" means the marker was
// written by a live agent-tag launcher. "attached" means the agent process
// an attach marker names is alive and is the process it names; the attach
// process that wrote the marker has exited, so who wrote it is not checked
// (reconcile checks it against EDR telemetry). The owner and agent of the
// others are whatever the file claims.
const (
	stateRunning    = "running"
	stateAttached   = "attached"
	stateStale      = "stale"
	stateUnverified = "unverified"
)

type listedAgent struct {
	TagID       string `json:"tag_id"`
	KID         string `json:"kid"`
	Owner       string `json:"owner"`
	Agent       string `json:"agent"`
	Command     string `json:"command"`
	LaunchID    string `json:"launch_id,omitempty"`
	Launch      string `json:"launch"`
	LauncherPID int    `json:"launcher_pid"`
	AgentPID    int    `json:"agent_pid,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
	Started     string `json:"started"`
	State       string `json:"state"`
	Reason      string `json:"reason,omitempty"`
	Marker      string `json:"marker"`
}

func (a *App) list(args []string) int {
	fs, home := a.flags("list")
	tags := fs.Bool("tags", false, "list issued tags and their status instead of running agents")
	revoked := fs.Bool("revoked", false, "list the revoked tag ids of every verified revocation list (yours, pulled, the machine policy's) instead of running agents")
	cdb := fs.Bool("cdb", false, "with --revoked: print the ids as a Wazuh CDB list (one '<tag id>:revoked' line each)")
	format := fs.String("format", "", "with --revoked: text (the default), json, cdb, csv (Defender externaldata and SIEM lookups: tag_id,kid,revoked_at,reason), falcon (command line regexes for a Falcon Custom IOA rule, one per line) or elastic (bulk request lines for the agent-tag-revoked indicator index)")
	maxPattern := fs.Int("max-pattern", defaultFalconPattern, "with --format falcon: the longest regex to print, in characters; more ids make more lines")
	asJSON := a.jsonFlag(fs)
	prune := fs.Bool("prune", false, "remove stale markers left by launchers that died")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("list takes no arguments")
		return exitUsage
	}
	maxPatternSet := false
	fs.Visit(func(f *flag.Flag) { maxPatternSet = maxPatternSet || f.Name == "max-pattern" })
	switch {
	case maxPatternSet && (!*revoked || *format != "falcon"):
		a.errorf("--max-pattern needs --revoked --format falcon")
		return exitUsage
	case *tags && *revoked:
		a.errorf("--tags and --revoked cannot be combined")
		return exitUsage
	case *cdb && (!*revoked || *asJSON):
		a.errorf("--cdb needs --revoked and excludes --json")
		return exitUsage
	case *format != "" && (!*revoked || *asJSON || *cdb):
		a.errorf("--format needs --revoked and excludes --json and --cdb")
		return exitUsage
	case *revoked:
		f := *format
		switch {
		case *asJSON:
			f = "json"
		case *cdb:
			f = "cdb"
		case f == "":
			f = "text"
		}
		if !revokedFormats[f] {
			a.errorf("unknown --format %q (want text, json, cdb, csv, falcon or elastic)", f)
			return exitUsage
		}
		if f == "falcon" && *maxPattern < minFalconPattern {
			a.errorf("--max-pattern must be at least %d", minFalconPattern)
			return exitUsage
		}
		return a.listRevoked(*home, f, *maxPattern)
	case *tags:
		return a.listTags(*home, *asJSON)
	}
	dir, err := marker.Dir()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	entries, err := marker.Scan(dir)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	self, selfErr := proc.ExeSHA256(os.Getpid())
	launchers := map[string]bool{}
	if selfErr == nil {
		launchers[self] = true
	}
	vouched := a.launcherHashes(*home, launchers)
	out := []listedAgent{}
	for _, e := range entries {
		var state, reason string
		if marker.IsAttach(e.Launch) {
			state, reason = checkAttached(e)
		} else {
			state, reason = checkLauncher(e, launchers, vouched[tag.ShortKeyID(e.KID)], selfErr)
		}
		if state == stateStale && *prune {
			_ = marker.Remove(e.Path)
			continue
		}
		launch := e.Launch
		if launch == "" {
			launch = marker.LaunchRun
		}
		out = append(out, listedAgent{
			TagID: e.TagID, KID: e.KID, Owner: e.Owner, Agent: e.Agent, Command: e.Command, LaunchID: e.LaunchID,
			Launch: launch, LauncherPID: e.LauncherPID, AgentPID: e.AgentPID, SessionID: e.SessionID,
			Started: e.Started, State: state, Reason: reason, Marker: e.Path,
		})
	}
	if *asJSON {
		return a.printJSON(out)
	}
	if len(out) == 0 {
		fmt.Fprintf(a.Stderr, "no tagged agents running (marker directory: %s)\nStart one with 'agent-tag run --tag <id> -- <agent>', or find agents that run untagged with 'agent-tag scan'.\n", dir)
		return exitOK
	}
	st := a.outStyle()
	rows := make([][]string, 0, len(out))
	for _, e := range out {
		rows = append(rows, []string{e.TagID, e.Owner, e.Agent, e.Command, e.Launch, strconv.Itoa(e.pid()), e.Started, st.state(e.State)})
	}
	writeTable(a.Stdout, st, []column{{"TAG ID", false}, {"OWNER", false}, {"AGENT", false}, {"COMMAND", false}, {"LAUNCH", false}, {"PID", true}, {"STARTED", false}, {"STATE", false}}, rows)
	for _, e := range out {
		if e.Reason != "" {
			fmt.Fprintf(a.Stdout, "%s (pid %d) is %s: %s\n", e.TagID, e.pid(), e.State, e.Reason)
		}
	}
	return exitOK
}

// pid is the process the entry follows: the agent of an attach, otherwise
// the launcher.
func (e listedAgent) pid() int {
	if marker.IsAttach(e.Launch) {
		return e.AgentPID
	}
	return e.LauncherPID
}

// checkAttached decides whether the agent an attach marker names is alive
// and is the process the marker describes: same creation time and, when the
// attach recorded it, the same executable image.
func checkAttached(e marker.Entry) (state, reason string) {
	if !e.Alive {
		return stateStale, "the agent process has exited"
	}
	recorded, err := time.Parse(time.RFC3339Nano, e.AgentStart)
	if err != nil {
		return stateUnverified, "the marker's agent_start is not a valid time"
	}
	started, err := proc.StartTime(e.AgentPID)
	if err != nil {
		return stateUnverified, fmt.Sprintf("cannot read the start time of process %d: %v", e.AgentPID, err)
	}
	if !proc.SameStart(started, recorded) {
		return stateStale, fmt.Sprintf("process %d started at %s, not at %s: the attached agent has exited and its pid was reused",
			e.AgentPID, marker.Precise(started), e.AgentStart)
	}
	if e.ExeSHA256 != "" {
		h, err := proc.ExeSHA256(e.AgentPID)
		if err != nil {
			return stateUnverified, fmt.Sprintf("cannot read the executable of process %d: %v", e.AgentPID, err)
		}
		if h != e.ExeSHA256 {
			return stateUnverified, fmt.Sprintf("process %d does not run the executable the marker names", e.AgentPID)
		}
	}
	return stateAttached, ""
}

// launcherHashes adds the machine policy's launcher_hashes to launchers and
// returns, per short key id, the launcher_hashes of that key's pulled
// registry. Problems only produce notes: list shows markers regardless.
func (a *App) launcherHashes(home string, launchers map[string]bool) map[string]map[string]bool {
	vouched := map[string]map[string]bool{}
	s, err := store.Open(home)
	if err != nil {
		return vouched
	}
	roots, err := loadRoots(s, nil)
	if err != nil {
		a.errorf("note: %v", err)
		return vouched
	}
	if roots.policy != nil {
		for _, h := range roots.policy.LauncherHashes {
			launchers[h] = true
		}
	}
	now := time.Now()
	regs, err := registry.Load(roots.caches(), registry.LoadOptions{Base: roots.base, Orgs: roots.orgs, Now: now, Lenient: true})
	if err != nil {
		a.errorf("note: %v", err)
		return vouched
	}
	a.printProblems(regs)
	for short, r := range regs.Indexes {
		if r.Expired(now) {
			continue // an owner that stopped publishing no longer vouches
		}
		for _, h := range r.Index.LauncherHashes {
			if vouched[short] == nil {
				vouched[short] = map[string]bool{}
			}
			vouched[short][h] = true
		}
	}
	return vouched
}

// checkLauncher decides whether the process a marker names is the agent-tag
// launcher that wrote it: alive, started when the marker says, and running
// the same agent-tag binary as this command, one whose SHA-256 the machine
// policy lists in launcher_hashes, or one that the pulled registry of the
// marker's own key vouches for (vouched): an owner can vouch for launchers of
// its own tags only. Anything can write a marker file, so a marker that fails
// these checks is reported as unverified and its owner is only a claim.
func checkLauncher(e marker.Entry, launchers, vouched map[string]bool, selfErr error) (state, reason string) {
	if !e.Alive {
		return stateStale, "the launcher process has exited"
	}
	if e.LauncherStart == "" {
		return stateUnverified, "the marker has no launch metadata (written by an older or a foreign launcher)"
	}
	recorded, err := time.Parse(time.RFC3339Nano, e.LauncherStart)
	if err != nil {
		return stateUnverified, "the marker's launcher_start is not a valid time"
	}
	started, err := proc.StartTime(e.LauncherPID)
	if err != nil {
		return stateUnverified, fmt.Sprintf("cannot read the start time of process %d: %v", e.LauncherPID, err)
	}
	if !proc.SameStart(started, recorded) {
		return stateUnverified, fmt.Sprintf("process %d started at %s, not at %s: it is not the launcher that wrote this marker (pid reused?)",
			e.LauncherPID, marker.Precise(started), e.LauncherStart)
	}
	if len(launchers) == 0 && len(vouched) == 0 {
		return stateUnverified, fmt.Sprintf("cannot hash this agent-tag binary: %v", selfErr)
	}
	h, err := proc.ExeSHA256(e.LauncherPID)
	if err != nil {
		return stateUnverified, fmt.Sprintf("cannot read the executable of process %d: %v", e.LauncherPID, err)
	}
	if !launchers[h] && !vouched[h] {
		return stateUnverified, fmt.Sprintf("process %d is not running this agent-tag binary or one that the machine policy or the registry of key %s accepts",
			e.LauncherPID, tag.ShortKeyID(e.KID))
	}
	return stateRunning, ""
}

func (a *App) listTags(home string, asJSON bool) int {
	s, ok := a.open(home)
	if !ok {
		return exitInvalid
	}
	v, err := a.loadVerifier(s, nil, nil)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	out, err := collectTags(s, v, time.Now())
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if asJSON {
		return a.printJSON(out)
	}
	if len(out) == 0 {
		fmt.Fprintf(a.Stderr, "no tags in %s and no pulled registries\nCreate one with 'agent-tag issue --owner <you> --agent <name>', or fetch a registry with 'agent-tag pull <registry>'.\n", s.Root)
		return exitOK
	}
	st := a.outStyle()
	rows := make([][]string, 0, len(out))
	for _, t := range out {
		rows = append(rows, []string{t.ID, t.Owner, t.Agent, t.Expires, st.state(t.Status), t.Source})
	}
	writeTable(a.Stdout, st, []column{{"TAG ID", false}, {"OWNER", false}, {"AGENT", false}, {"EXPIRES", false}, {"STATUS", false}, {"SOURCE", false}}, rows)
	return exitOK
}

// collectTags lists the tags of the store, then those of the pulled
// registries, each with its status for this host at now.
func collectTags(s *store.Store, v *verifier, now time.Time) ([]listedTag, error) {
	tags, err := s.Tags()
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	out := []listedTag{}
	listed := map[string]bool{}
	add := func(t *tag.Tag, source string) {
		if listed[t.ID] {
			return
		}
		listed[t.ID] = true
		status := "valid"
		if _, err := v.verify(t.Token, host, now); err != nil {
			status = statusOf(err)
		}
		out = append(out, listedTag{tagInfo: *infoOf(t), Status: status, Source: source})
	}
	for _, t := range tags {
		add(t, "store")
	}
	shorts := make([]string, 0, len(v.regs.Indexes))
	for short := range v.regs.Indexes {
		shorts = append(shorts, short)
	}
	sort.Strings(shorts)
	for _, short := range shorts {
		r := v.regs.Indexes[short]
		var pulled []*tag.Tag
		for _, tok := range r.Tags() {
			if t, err := tag.Parse(tok); err == nil {
				pulled = append(pulled, t)
			}
		}
		sort.SliceStable(pulled, func(i, j int) bool { return pulled[i].IssuedAt < pulled[j].IssuedAt })
		for _, t := range pulled {
			add(t, r.Source)
		}
	}
	return out, nil
}

type revokedTag struct {
	ID        string `json:"id"`
	KID       string `json:"kid"`
	RevokedAt string `json:"revoked_at"`
	Reason    string `json:"reason,omitempty"`
}

var revokedFormats = map[string]bool{"text": true, "json": true, "cdb": true, "csv": true, "falcon": true, "elastic": true}

const (
	// defaultFalconPattern is the longest regex --format falcon prints by
	// default. CrowdStrike publishes no limit for the pattern of a Custom
	// IOA field (its regex guidelines are behind the console login), so the
	// default is conservative; raise it with --max-pattern once you know
	// your tenant accepts more.
	defaultFalconPattern = 2000
	minFalconPattern     = 200

	// elasticRevokedIndex is the index that --format elastic writes
	// documents for. rules/elastic reads the same name.
	elasticRevokedIndex = "agent-tag-revoked"
)

// collectRevoked returns the revoked tag ids of the verified revocation
// lists, each once with its earliest revocation, ordered by id.
func collectRevoked(v *verifier) []revokedTag {
	byID := map[string]*revokedTag{}
	at := map[string]int64{}
	for _, l := range v.revs {
		for _, e := range l.Revoked {
			if prev, ok := at[e.ID]; ok && prev <= e.At {
				continue
			}
			at[e.ID] = e.At
			byID[e.ID] = &revokedTag{ID: e.ID, KID: l.KID, RevokedAt: time.Unix(e.At, 0).UTC().Format(time.RFC3339), Reason: e.Reason}
		}
	}
	out := make([]revokedTag, 0, len(byID))
	for _, r := range byID {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// listRevoked prints the revoked tag ids of the revocation lists this
// machine verifies tags against: as a table, as JSON, as a Wazuh CDB list
// for the rule that flags launch log records of revoked tags, as CSV for a
// Defender externaldata or SIEM lookup, as command line regexes for a
// Falcon Custom IOA rule, or as bulk request lines for the Elastic
// indicator index.
func (a *App) listRevoked(home, format string, maxPattern int) int {
	s, ok := a.open(home)
	if !ok {
		return exitInvalid
	}
	v, err := a.loadVerifier(s, nil, nil)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	out := collectRevoked(v)
	switch format {
	case "json":
		return a.printJSON(out)
	case "cdb":
		// Tag ids hold no ':', so they need no quoting as CDB keys.
		for _, r := range out {
			fmt.Fprintf(a.Stdout, "%s:revoked\n", r.ID)
		}
		return exitOK
	case "csv":
		w := csv.NewWriter(a.Stdout)
		_ = w.Write([]string{"tag_id", "kid", "revoked_at", "reason"})
		for _, r := range out {
			_ = w.Write([]string{r.ID, r.KID, r.RevokedAt, oneLine(r.Reason)})
		}
		w.Flush()
		if err := w.Error(); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		return exitOK
	case "falcon":
		ids := make([]string, len(out))
		for i, r := range out {
			ids[i] = r.ID
		}
		pats := falconPatterns(ids, maxPattern)
		if len(pats) == 0 {
			// An empty alternation would match every command line, so
			// print nothing at all.
			fmt.Fprintln(a.Stderr, "no revoked tags in the revocation lists this machine has: no regex to print")
			return exitOK
		}
		for _, p := range pats {
			fmt.Fprintln(a.Stdout, p)
		}
		return exitOK
	case "elastic":
		return a.printElastic(out)
	}
	if len(out) == 0 {
		fmt.Fprintln(a.Stderr, "no revoked tags in the revocation lists this machine has")
		return exitOK
	}
	rows := make([][]string, 0, len(out))
	for _, r := range out {
		rows = append(rows, []string{r.ID, tag.ShortKeyID(r.KID), r.RevokedAt, oneLine(r.Reason)})
	}
	writeTable(a.Stdout, a.outStyle(), []column{{"TAG ID", false}, {"KEY", false}, {"REVOKED", false}, {"REASON", false}}, rows)
	return exitOK
}

// falconPatterns returns regexes for a Falcon Custom IOA command line field,
// each matching a command line that contains any of the tag ids. Custom IOA
// field regexes must match the whole value, so each regex is wrapped in
// ".*" on both sides. The regexes use only literals, groups and alternation,
// which RE2 (Go), PCRE and Lucene all read the same way. Ids that share a
// prefix up to the last '_' (the same key) are grouped as prefix(a|b), which
// keeps the regex short. A regex is at most limit characters long, unless one
// id alone needs more; ids are never split. ids must be sorted.
func falconPatterns(ids []string, limit int) []string {
	var out []string
	var cur []string
	for _, id := range ids {
		next := append(cur[:len(cur):len(cur)], id)
		if len(cur) > 0 && len(falconRegex(next)) > limit {
			out = append(out, falconRegex(cur))
			next = []string{id}
		}
		cur = next
	}
	if len(cur) > 0 {
		out = append(out, falconRegex(cur))
	}
	return out
}

func falconRegex(ids []string) string {
	var order []string
	tails := map[string][]string{}
	for _, id := range ids {
		prefix, tail := "", id
		if i := strings.LastIndex(id, "_"); i >= 0 {
			prefix, tail = id[:i+1], id[i+1:]
		}
		if _, ok := tails[prefix]; !ok {
			order = append(order, prefix)
		}
		tails[prefix] = append(tails[prefix], regexp.QuoteMeta(tail))
	}
	alts := make([]string, 0, len(order))
	for _, p := range order {
		t := tails[p]
		if len(t) == 1 {
			alts = append(alts, regexp.QuoteMeta(p)+t[0])
		} else {
			alts = append(alts, regexp.QuoteMeta(p)+"("+strings.Join(t, "|")+")")
		}
	}
	return ".*(" + strings.Join(alts, "|") + ").*"
}

// printElastic writes the bulk request lines for the indicator index that
// the indicator match rule in rules/elastic reads: an action line and a
// document per revoked tag id, with the tag id as the document id, so
// running it again overwrites instead of duplicating. Send it to
// POST _bulk with Content-Type application/x-ndjson. The documents are ECS
// threat indicators; agent_tag.tag_id and agent_tag.tag_arg are what the
// rule compares process.args with.
func (a *App) printElastic(out []revokedTag) int {
	if len(out) == 0 {
		fmt.Fprintln(a.Stderr, "no revoked tags in the revocation lists this machine has: no documents to print")
		return exitOK
	}
	enc := json.NewEncoder(a.Stdout)
	enc.SetEscapeHTML(false)
	for _, r := range out {
		action := map[string]any{"index": map[string]any{"_index": elasticRevokedIndex, "_id": r.ID}}
		at := map[string]any{
			"tag_id":     r.ID,
			"tag_arg":    "--tag=" + r.ID,
			"kid":        r.KID,
			"revoked_at": r.RevokedAt,
		}
		indicator := map[string]any{
			"type":       "process",
			"name":       r.ID,
			"provider":   "agent-tag",
			"first_seen": r.RevokedAt,
		}
		if reason := oneLine(r.Reason); reason != "" {
			at["reason"] = reason
			indicator["description"] = reason
		}
		doc := map[string]any{
			"@timestamp": r.RevokedAt,
			"event":      map[string]any{"kind": "enrichment", "category": []string{"threat"}, "type": []string{"indicator"}, "dataset": "agent_tag.revoked"},
			"threat":     map[string]any{"indicator": indicator},
			"agent_tag":  at,
		}
		for _, line := range []any{action, doc} {
			if err := enc.Encode(line); err != nil {
				a.errorf("%v", err)
				return exitInvalid
			}
		}
	}
	return exitOK
}

func statusOf(err error) string {
	switch {
	case errors.Is(err, tag.ErrExpired):
		return "expired"
	case errors.Is(err, tag.ErrRevoked):
		return "revoked"
	case errors.Is(err, tag.ErrUntrustedKey):
		return "untrusted"
	case errors.Is(err, tag.ErrHostNotAllow):
		return "other-host"
	case errors.Is(err, tag.ErrNotYetValid):
		return "not-yet-valid"
	case errors.Is(err, tag.ErrOldVersion):
		return "old-format"
	case errors.Is(err, ErrRevocationsRequired):
		return "no-current-revocations"
	default:
		return "invalid"
	}
}
