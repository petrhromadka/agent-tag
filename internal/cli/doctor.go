package cli

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/integrate"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/managed"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Check results of 'agent-tag doctor'.
const (
	checkPass = "pass"
	checkWarn = "warn"
	checkFail = "fail"
)

// doctorCheck is one line of the doctor checklist.
type doctorCheck struct {
	Section string `json:"section"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
	Fix     string `json:"fix,omitempty"`
}

// doctorReport is the --json output of doctor.
type doctorReport struct {
	Version   string         `json:"version"`
	Platform  string         `json:"platform"`
	Home      string         `json:"home"`
	CheckedAt string         `json:"checked_at"`
	OK        bool           `json:"ok"`
	Summary   map[string]int `json:"summary"`
	Checks    []doctorCheck  `json:"checks"`
}

// doctorRun collects the checks. The clock, the user's home directory and the
// program lookup are fields so tests can fix them.
type doctorRun struct {
	a        *App
	s        *store.Store
	now      time.Time
	userHome string
	lookPath func(string) (string, error)
	section  string
	checks   []doctorCheck
	// offline leaves the event sinks alone: no probe of their endpoints.
	offline bool
	// gatewayLogs are the gateway logs named with --gateway-log.
	gatewayLogs []string
	// hooked are the agents whose attach hook doctor found, by kind.
	hooked map[string]bool
	// evidence are times the machine has recorded that the clock must not
	// be earlier than: signing times of lists and indexes, the launch log's
	// last write.
	evidence []evidenceTime
}

type evidenceTime struct {
	what string
	at   time.Time
}

func (r *doctorRun) add(status, name, detail, fix string) {
	r.checks = append(r.checks, doctorCheck{Section: r.section, Name: name, Status: status, Detail: detail, Fix: fix})
}

func (r *doctorRun) pass(name, format string, args ...any) {
	r.add(checkPass, name, fmt.Sprintf(format, args...), "")
}
func (r *doctorRun) warn(name, fix, format string, args ...any) {
	r.add(checkWarn, name, fmt.Sprintf(format, args...), fix)
}
func (r *doctorRun) fail(name, fix, format string, args ...any) {
	r.add(checkFail, name, fmt.Sprintf(format, args...), fix)
}

// doctor checks the local setup and prints a pass/warn/fail checklist with a
// fix for everything that is not a pass. It changes nothing: it reads the
// state directory, the machine policy and the agents' configuration, and only
// probes that directories are writable by creating and removing a temporary
// file.
func (a *App) doctor(args []string) int {
	fs, home := a.flags("doctor")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag doctor [--json] [--strict] [--offline] [--gateway-log <file>]... [--home <dir>]\n\n"+
			"Checks this machine's agent-tag setup and prints a checklist: your keys and their permissions,\n"+
			"the trust bundle and machine policy, how fresh the pulled registries and revocation lists are,\n"+
			"whether the attach hooks are installed for the agents found here, whether their managed settings\n"+
			"files are deployed and as strong as 'agent-tag managed generate' writes them, whether the launch log can be\n"+
			"written (and, on a machine with a Wazuh agent, collected by it), for each event target of 'agent-tag forward' whether it answers,\n"+
			"when it last accepted events and how far behind it is, and whether the clock is sane. Every warning and failure comes with a fix.\n"+
			"Exit status 1 when a check fails (with --strict, also when one warns).\n\nFlags:\n")
		a.endUsage(fs)
	}
	asJSON := a.jsonFlag(fs)
	strict := fs.Bool("strict", false, "exit with status 1 on warnings too")
	offline := fs.Bool("offline", false, "do not contact the event sinks of 'agent-tag forward' (their cursors are still read)")
	var gwLogs multi
	fs.Var(&gwLogs, "gateway-log", "also check the hash chain of this gateway log (the file 'agent-tag gateway --log' writes; repeatable)")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("doctor takes no arguments")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	r := &doctorRun{a: a, s: s, now: time.Now(), lookPath: exec.LookPath, offline: *offline, gatewayLogs: gwLogs}
	if a.doctorNow != nil {
		r.now = a.doctorNow()
	}
	if a.doctorLookPath != nil {
		r.lookPath = a.doctorLookPath
	}
	if a.doctorHome != "" {
		r.userHome = a.doctorHome
	} else {
		r.userHome, _ = os.UserHomeDir()
	}
	r.run()

	sum := map[string]int{checkPass: 0, checkWarn: 0, checkFail: 0}
	for _, c := range r.checks {
		sum[c.Status]++
	}
	okAll := sum[checkFail] == 0 && (!*strict || sum[checkWarn] <= 0)
	rep := doctorReport{
		Version: a.Version, Platform: runtime.GOOS + "/" + runtime.GOARCH, Home: s.Root,
		CheckedAt: r.now.UTC().Format(time.RFC3339), OK: okAll, Summary: sum, Checks: r.checks,
	}
	if *asJSON {
		a.printJSON(rep)
	} else {
		a.writeDoctor(rep)
	}
	if !okAll {
		return exitInvalid
	}
	return exitOK
}

func (r *doctorRun) run() {
	r.section = "Keys"
	if r.stateDir() {
		r.keys()
	}
	r.section = "Trust"
	v := r.trust()
	r.section = "Registries and revocations"
	r.registries(v)
	r.section = "Attach hooks"
	r.hooks()
	r.section = "Managed settings"
	r.managedSettings()
	r.section = "Launch log"
	r.launchLog()
	r.logChains()
	r.section = "Wazuh"
	r.wazuh()
	r.forwarding()
	r.section = "Clock"
	r.clock()
	r.halted()
}

// halted warns while an emergency halt order is in force: the agents refuse to work, and a
// machine that is set up well and cannot run an agent is what a person looks at doctor for. Nothing
// is added when no order is there.
func (r *doctorRun) halted() {
	st := haltState(r.s)
	if len(st) == 0 {
		return
	}
	r.section = "Emergency halt"
	for _, row := range haltRows(st) {
		who := "every agent"
		if row.Owner != "" {
			who = "the agents of owner key " + row.Owner
		}
		detail := row.Reason
		if row.Invalid != "" {
			detail = "the file cannot be used (" + row.Invalid + "), which halts every agent"
		}
		if detail == "" {
			detail = "no reason given"
		}
		r.warn("halt "+row.ID, "when the cause is dealt with, a person clears it: 'agent-tag halt --clear' ('agent-tag halt --status' shows it)", "%s halted in %s (%s): %s", who, row.Path, row.Source, detail)
	}
}

// privateMode reports whether m gives no access to group and others.
func privateMode(m os.FileMode) bool { return m.Perm()&0o077 == 0 }

// stateDir checks the state directory and reports whether it exists.
func (r *doctorRun) stateDir() bool {
	root := r.s.Root
	fi, err := os.Stat(root)
	switch {
	case os.IsNotExist(err):
		r.warn("state directory", "run 'agent-tag keygen' to create it with your first key, or set AGENT_TAG_HOME (or --home) to the directory you use", "%s does not exist yet: no keys, tags or trust", root)
		return false
	case err != nil:
		r.fail("state directory", "make the directory readable, or set AGENT_TAG_HOME (or --home) to one you own", "%s: %v", root, err)
		return false
	case !fi.IsDir():
		r.fail("state directory", "set AGENT_TAG_HOME (or --home) to a directory", "%s is not a directory", root)
		return false
	}
	if err := probeWritable(root); err != nil {
		r.fail("state directory", fmt.Sprintf("make %s writable for this account (issue, keygen and pull write there), or point AGENT_TAG_HOME elsewhere", root), "%s is not writable: %v", root, err)
		return false
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
		r.warn("state directory", fmt.Sprintf("chmod go-w %s so other accounts cannot replace your keys and trust files", root), "%s is writable by other accounts (mode %04o)", root, fi.Mode().Perm())
		return true
	}
	r.pass("state directory", "%s, writable", root)
	return true
}

// probeWritable creates and removes a temporary file in dir.
func probeWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".doctor-*")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

func (r *doctorRun) keys() {
	dir := filepath.Join(r.s.Root, "keys")
	entries, err := os.ReadDir(dir)
	var files []string
	if err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".key") && !e.IsDir() {
				files = append(files, filepath.Join(dir, e.Name()))
			}
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		r.warn("owner keys", "create your owner key with 'agent-tag keygen' (not needed on a machine that only verifies and launches other owners' tags)", "no owner key in %s", dir)
	}
	for _, f := range files {
		r.privateKey("owner key", f, func(k ed25519.PrivateKey) string { return tag.KeyID(k.Public().(ed25519.PublicKey)) })
	}
	if _, err := os.Stat(r.s.DevicePath(false)); err == nil {
		r.privateKey("device key", r.s.DevicePath(false), func(k ed25519.PrivateKey) string { return tag.KeyID(k.Public().(ed25519.PublicKey)) })
	}
}

// privateKey checks one private key file: it parses and no other account can
// read it.
func (r *doctorRun) privateKey(label, path string, id func(ed25519.PrivateKey) string) {
	fi, err := os.Stat(path)
	if err != nil {
		r.fail(label, "restore the key from your backup, or create a new one with 'agent-tag keygen'", "%s: %v", path, err)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		r.fail(label, fmt.Sprintf("make %s readable for this account", path), "%s: %v", path, err)
		return
	}
	k, err := tag.ParsePrivateKey(string(data))
	if err != nil {
		r.fail(label, "restore the key from your backup, or create a new one with 'agent-tag keygen'", "%s does not hold a valid key: %v", path, err)
		return
	}
	name := label + " " + id(k)
	switch {
	case runtime.GOOS != "windows" && !privateMode(fi.Mode()):
		r.fail(name, fmt.Sprintf("chmod 600 %s; if other accounts could read it, treat the key as leaked: create a new one with 'agent-tag keygen' and revoke what it signed", path),
			"private key is readable by other accounts (mode %04o)", fi.Mode().Perm())
	case runtime.GOOS == "windows":
		r.pass(name, "valid (file permissions are not checked on Windows: keep %s inside your profile)", filepath.Dir(path))
	default:
		r.pass(name, "valid, mode %04o", fi.Mode().Perm())
	}
}

// trust checks the machine policy and the trusted keys, and returns the
// verifier the registry checks use, or nil when trust cannot be loaded.
func (r *doctorRun) trust() *verifier {
	pol, err := policy.Load()
	if err != nil {
		r.fail("machine policy", r.a.fixFor(err.Error()), "%v", err)
		return nil
	}
	if pol == nil {
		dir, _ := policy.Dir()
		r.pass("machine policy", "none (no policy.json in %s): trust is per user", dir)
	} else {
		var rules []string
		if pol.MinVersion > 0 {
			rules = append(rules, fmt.Sprintf("min_version %d", pol.MinVersion))
		}
		if pol.RequireRevocations != nil {
			rules = append(rules, "revocation lists at most "+pol.RequireRevocations.MaxAge.String()+" old")
		}
		if len(pol.Registries) > 0 {
			rules = append(rules, fmt.Sprintf("%d registries", len(pol.Registries)))
		}
		if len(rules) == 0 {
			rules = append(rules, "no extra rules")
		}
		r.pass("machine policy", "%s: %s", pol.Dir, strings.Join(rules, ", "))
	}
	v, err := r.a.loadVerifier(r.s, nil, nil)
	if err != nil {
		r.fail("trusted keys", r.a.fixFor(err.Error()), "cannot load trust: %v", err)
		return nil
	}
	switch n := len(v.trust); n {
	case 0:
		r.warn("trusted keys", "run 'agent-tag keygen' for your own key (it trusts it), or 'agent-tag trust <owner.pub>' for another owner's", "none: every tag is refused as not trusted")
	default:
		r.pass("trusted keys", "%d", n)
	}
	for _, b := range v.regs.Bundles {
		name := "trust bundle"
		if b.Bundle.Name != "" {
			name += " " + b.Bundle.Name
		}
		exp := time.Unix(b.Bundle.ExpiresAt, 0).UTC()
		if b.Expired(r.now) {
			r.fail(name, "pull a current bundle with 'agent-tag pull "+b.Source+"'; until then the owner keys it listed are not trusted", "expired at %s (seq %d, %s)", exp.Format(time.RFC3339), b.Bundle.Seq, b.Source)
			continue
		}
		r.pass(name, "seq %d, %d owner keys, valid until %s (%s)", b.Bundle.Seq, len(b.Bundle.OwnerKeys()), exp.Format(time.RFC3339), b.Source)
	}
	if v.orgs > 0 && len(v.regs.Bundles) == 0 {
		r.warn("trust bundle", "pull the org's bundle with 'agent-tag pull <bundle URL or file>'", "an org key is trusted but no trust bundle has been pulled")
	}
	return v
}

func (r *doctorRun) registries(v *verifier) {
	if v == nil {
		r.warn("registries", "fix the trust problem above first", "not checked: trust could not be loaded")
		return
	}
	shorts := make([]string, 0, len(v.regs.Indexes))
	for short := range v.regs.Indexes {
		shorts = append(shorts, short)
	}
	sort.Strings(shorts)
	if len(shorts) == 0 {
		r.pass("registry cache", "no registry pulled (only needed to trust other owners' tags)")
	}
	for _, short := range shorts {
		reg := v.regs.Indexes[short]
		name := "registry " + short
		issued := time.Unix(reg.Index.IssuedAt, 0).UTC()
		r.evidence = append(r.evidence, evidenceTime{"registry " + short + " signed", issued})
		next := time.Unix(reg.Index.NextUpdate, 0).UTC()
		exp := time.Unix(reg.Index.ExpiresAt, 0).UTC()
		pullFix := "run 'agent-tag pull " + reg.Source + "'"
		switch {
		case reg.Expired(r.now):
			r.fail(name, pullFix+" (if it stays expired, the owner has to run 'agent-tag publish')", "expired at %s: tags it published are not found (%s)", exp.Format(time.RFC3339), reg.Source)
		case reg.Stale(r.now):
			r.warn(name, pullFix, "past its next update (%s), expires %s (%s)", next.Format(time.RFC3339), exp.Format(time.RFC3339), reg.Source)
		default:
			r.pass(name, "signed %s ago, next update in %s, seq %d (%s)", ago(r.now.Sub(issued)), ago(next.Sub(r.now)), reg.Index.Seq, reg.Source)
		}
	}
	for _, p := range v.regs.Problems {
		r.warn("registry cache", "pull that registry again, or delete the cache file named above", "skipped %s", p)
	}
	r.revocations(v)
	r.statusLists(v)
}

// statusLists reports the Token Status Lists (RFC-to-be 10100) this machine
// holds: how many entries are revoked and how current the list is. A list is
// current as of its signing or of the registry index that vouches for it, as
// the machine policy's freshness rule reads it.
func (r *doctorRun) statusLists(v *verifier) {
	lists := append([]*statuslist.Token(nil), v.status...)
	sort.Slice(lists, func(i, j int) bool { return lists[i].KID < lists[j].KID })
	pol := v.policy
	for _, l := range lists {
		name := "status list " + tag.ShortKeyID(l.KID)
		current := l.SignedAt()
		if at, ok := v.regs.VouchedStatus(l.KID, l.Seq(), r.now); ok && at.After(current) {
			current = at
		}
		r.evidence = append(r.evidence, evidenceTime{"status list " + tag.ShortKeyID(l.KID) + " signed", l.SignedAt()})
		age := r.now.Sub(current)
		when := ago(age) + " ago"
		if age < 0 {
			when = ago(-age) + " in the future"
		}
		detail := fmt.Sprintf("seq %d, %d of %d entries revoked, signed %s (%s)", l.Seq(), l.List().Count(), l.List().Len(), when, l.Sub)
		fix := "run 'agent-tag pull' to fetch the owner's current list; the owner re-signs it with 'agent-tag revoke --refresh' or publishes again"
		switch {
		case l.Expired(r.now):
			r.fail(name, fix, "expired at %s: tags that point at it are refused (%s)", time.Unix(l.Exp, 0).UTC().Format(time.RFC3339), l.Sub)
		case pol != nil && pol.RequireRevocations != nil && age > pol.RequireRevocations.MaxAge:
			r.fail(name, fix, "%s: older than the %s the machine policy allows, so launches of tags that point at it are refused", detail, pol.RequireRevocations.MaxAge)
		case pol != nil && pol.RequireRevocations != nil && age > pol.RequireRevocations.MaxAge*3/4:
			r.warn(name, fix, "%s: close to the %s the machine policy allows", detail, pol.RequireRevocations.MaxAge)
		default:
			r.pass(name, "%s", detail)
		}
	}
}

// revocationWarnAge is how old a revocation list may get, without a machine
// policy that sets the limit, before doctor warns.
const revocationWarnAge = 30 * 24 * time.Hour

func (r *doctorRun) revocations(v *verifier) {
	pol := v.policy
	if len(v.revs) == 0 {
		if pol != nil && pol.RequireRevocations != nil {
			r.fail("revocation lists", "pull the owners' registries with 'agent-tag pull', or put their lists in "+filepath.Join(pol.Dir, "revocations"), "none available, but the machine policy requires lists at most %s old: every launch is refused", pol.RequireRevocations.MaxAge)
			return
		}
		r.pass("revocation lists", "none yet (nothing is revoked)")
		return
	}
	lists := append([]*tag.RevocationList(nil), v.revs...)
	sort.Slice(lists, func(i, j int) bool { return lists[i].KID < lists[j].KID })
	for _, l := range lists {
		name := "revocations " + tag.ShortKeyID(l.KID)
		signed := l.SignedAt()
		r.evidence = append(r.evidence, evidenceTime{"revocation list " + tag.ShortKeyID(l.KID) + " signed", signed})
		age := r.now.Sub(signed)
		when := ago(age) + " ago"
		if age < 0 {
			when = ago(-age) + " in the future"
		}
		detail := fmt.Sprintf("seq %d, %d revoked, signed %s", l.Seq, len(l.Revoked)+len(l.Delegations)+len(l.Receipts), when)
		maxAge := revocationWarnAge
		fix := "run 'agent-tag pull' to fetch the owner's current list; the owner can re-sign an unchanged one with 'agent-tag revoke --refresh'"
		if pol != nil && pol.RequireRevocations != nil {
			maxAge = pol.RequireRevocations.MaxAge
			switch {
			case age > maxAge:
				r.fail(name, fix, "%s: older than the %s the machine policy allows, so launches under this key are refused", detail, maxAge)
				continue
			case age > maxAge*3/4:
				r.warn(name, fix, "%s: close to the %s the machine policy allows", detail, maxAge)
				continue
			}
		} else if age > maxAge {
			r.warn(name, fix, "%s: a list this old can miss recent revocations", detail)
			continue
		}
		r.pass(name, "%s", detail)
	}
}

// ago formats a duration coarsely: 3d, 5h, 12m.
func ago(d time.Duration) string {
	if d < 0 {
		return "-" + ago(-d)
	}
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return "under a minute"
}

// hookAgent describes how doctor finds an agent product and its hook.
type hookAgent struct {
	name string   // integrate agent name
	bins []string // program names that show the agent is installed
	dir  string   // its per-user directory, below the home directory
}

var hookAgents = []hookAgent{
	{integrate.ClaudeCode, []string{"claude"}, ".claude"},
	{integrate.Codex, []string{"codex"}, ".codex"},
	{integrate.GeminiCLI, []string{"gemini"}, ".gemini"},
	{integrate.CopilotCLI, []string{"copilot"}, ".copilot"},
	{integrate.Cursor, []string{"cursor-agent", "cursor"}, ".cursor"},
	{integrate.OpenCode, []string{"opencode"}, filepath.Join(".config", "opencode")},
}

// placeholderTag is a well-formed tag id used only to ask the integration
// generator where an agent's configuration files live.
const placeholderTag = "agt2_00000000000000000000000000000000_0000000000000000"

var winVar = regexp.MustCompile(`%([A-Za-z]+)%`)

// hookFiles returns the configuration files an agent reads hooks from, for
// the per-user and the machine-wide setup, as the integration generator
// places them.
func (r *doctorRun) hookFiles(agent string) []string { return hookFilesOf(r.userHome, agent) }

// hookFilesOf is hookFiles for a user's home directory.
func hookFilesOf(userHome, agent string) []string {
	var out []string
	for _, managed := range []bool{false, true} {
		plan, err := integrate.Generate(integrate.Options{Agent: agent, TagID: placeholderTag, Bin: "/usr/local/bin/agent-tag", OS: runtime.GOOS, Managed: managed})
		if err != nil {
			continue
		}
		for _, f := range plan.Files {
			if f.Exec {
				continue
			}
			dest := f.Dest
			if rest, ok := strings.CutPrefix(dest, "~/"); ok {
				dest = filepath.Join(userHome, filepath.FromSlash(rest))
			}
			dest = winVar.ReplaceAllStringFunc(dest, func(m string) string {
				name := strings.Trim(m, "%")
				if name == "USERPROFILE" {
					return userHome
				}
				return os.Getenv(name)
			})
			if filepath.IsAbs(dest) {
				out = append(out, dest)
			}
		}
	}
	return out
}

// attachHooked reports whether a configuration file of the agent holds an
// attach hook, and which one.
func attachHooked(userHome, agent string) (string, bool) {
	for _, f := range hookFilesOf(userHome, agent) {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if text := string(data); strings.Contains(text, "agent-tag") && strings.Contains(text, "attach") {
			return f, true
		}
	}
	return "", false
}

func (r *doctorRun) hooks() {
	found := 0
	for _, ag := range hookAgents {
		installed := ""
		for _, b := range ag.bins {
			if p, err := r.lookPath(b); err == nil {
				installed = p
				break
			}
		}
		if installed == "" && r.userHome != "" {
			if fi, err := os.Stat(filepath.Join(r.userHome, ag.dir)); err == nil && fi.IsDir() {
				installed = "~/" + filepath.ToSlash(ag.dir)
			}
		}
		if installed == "" {
			continue
		}
		found++
		name := ag.name
		var hooked []string
		files := r.hookFiles(ag.name)
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			if text := string(data); strings.Contains(text, "agent-tag") && strings.Contains(text, "attach") {
				hooked = append(hooked, f)
			}
		}
		if len(hooked) > 0 {
			if r.hooked == nil {
				r.hooked = map[string]bool{}
			}
			r.hooked[name] = true
			r.pass(name, "attach hook in %s (agent found at %s)", r.tilde(hooked[0]), installed)
			continue
		}
		where := "its settings"
		if len(files) > 0 {
			where = files[0]
		}
		r.warn(name, fmt.Sprintf("agent-tag integrate %s --tag <tag id>, and merge it into %s (add --managed for the whole machine)", ag.name, r.tilde(where)),
			"found at %s, but no attach hook: its sessions run untagged", installed)
	}
	if found == 0 {
		r.pass("agents", "no supported agent found (looked for %s)", agentList())
	}
}

// managedSettings reports the administrator-owned settings of the agents
// found here (Claude Code, Codex): whether the file that makes the hooks
// unremovable is deployed, still as strong as 'managed generate' writes it,
// and the file that was signed.
func (r *doctorRun) managedSettings() {
	rep := r.a.managedState(r.s, r.now, r.lookPath, r.userHome)
	if len(rep.Items) == 0 {
		r.pass("agents", "no agent with an administrator settings file found here (looked for %s)", strings.Join(managed.Agents(catalog.Default()), ", "))
		return
	}
	for _, it := range rep.Items {
		fix := fmt.Sprintf("agent-tag managed generate --agent %s --out <dir>, and deploy it with your MDM or configuration management (docs/managed.md)", it.Kind)
		switch it.Status {
		case managed.StatusOK:
			r.pass(it.Kind, "managed settings in %s: attach and tool hooks, no bypass mode, no user hooks (%s)", r.tilde(it.Path), it.Digest)
		case managed.StatusMissing:
			if r.hooked[it.Kind] {
				r.add(checkPass, it.Kind, "not managed: the attach hook is a user file that a user can remove; no managed settings file at "+r.tilde(it.Path), fix)
				continue
			}
			r.warn(it.Kind, fix, "no managed settings file at %s: nothing here keeps its hooks", r.tilde(it.Path))
		case managed.StatusWeaker:
			r.fail(it.Kind, "deploy the file 'agent-tag managed generate --agent "+it.Kind+"' writes, replacing "+r.tilde(it.Path), "%s is %s: %s", r.tilde(it.Path), it.Status, strings.Join(it.Problems, "; "))
		default:
			r.warn(it.Kind, "deploy the file 'agent-tag managed generate --agent "+it.Kind+"' writes, or sign the one you want with a new 'managed generate'", "%s is %s: %s", r.tilde(it.Path), it.Status, strings.Join(it.Problems, "; "))
		}
	}
}

// tilde shows a path below the user's home directory as ~/...
func (r *doctorRun) tilde(path string) string {
	if r.userHome != "" {
		if rest, ok := strings.CutPrefix(path, r.userHome+string(filepath.Separator)); ok {
			return "~/" + filepath.ToSlash(rest)
		}
	}
	return path
}

func agentList() string { return strings.Join(integrate.Agents(), ", ") }

func (r *doctorRun) launchLog() {
	dir, err := marker.Dir()
	if err != nil {
		r.fail("marker directory", "set "+marker.EnvDir+" to a directory you own (on Windows, LOCALAPPDATA must be set), so agent-tag can write its markers", "%v", err)
		return
	}
	path := launchlog.Path(dir)
	r.logWritable(path)
	r.markers(dir)
}

func (r *doctorRun) logWritable(path string) {
	fi, err := os.Stat(path)
	switch {
	case err == nil:
		f, werr := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if werr != nil {
			r.fail("launch log", fmt.Sprintf("make %s writable for this account, or set AGENT_TAG_LAUNCH_LOG to a file you can write", path), "%s is not writable: %v", path, werr)
			return
		}
		f.Close()
		r.evidence = append(r.evidence, evidenceTime{"the launch log was last written", fi.ModTime()})
		r.pass("launch log", "%s, writable, %s, last written %s ago", path, byteSize(fi.Size()), ago(r.now.Sub(fi.ModTime())))
	case os.IsNotExist(err):
		parent := filepath.Dir(path)
		for {
			if pfi, perr := os.Stat(parent); perr == nil {
				if !pfi.IsDir() {
					r.fail("launch log", "set AGENT_TAG_LAUNCH_LOG to a file in a directory you own", "%s exists but is not a directory", parent)
					return
				}
				break
			}
			next := filepath.Dir(parent)
			if next == parent {
				break
			}
			parent = next
		}
		if werr := probeWritable(parent); werr != nil {
			r.fail("launch log", fmt.Sprintf("make %s writable for this account, or set AGENT_TAG_LAUNCH_LOG to a file you can write", parent), "%s does not exist and %s is not writable: %v", path, parent, werr)
			return
		}
		r.pass("launch log", "%s, not written yet (the first launch creates it)", path)
	default:
		r.fail("launch log", "set AGENT_TAG_LAUNCH_LOG to a file you can write", "%s: %v", path, err)
	}
}

func (r *doctorRun) markers(dir string) {
	entries, err := marker.Scan(dir)
	if err != nil {
		r.warn("markers", "check the permissions of "+dir, "cannot read %s: %v", dir, err)
		return
	}
	stale := 0
	for _, e := range entries {
		if !e.Alive {
			stale++
		}
	}
	if stale > 0 {
		r.warn("markers", "run 'agent-tag list --prune' to remove them", "%d of %d markers in %s belong to launchers that are gone", stale, len(entries), dir)
		return
	}
	r.pass("markers", "%d in %s, none stale", len(entries), dir)
}

func byteSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

// clockFloor is a time before which no working clock can be: the year before
// agent-tag existed.
var clockFloor = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// clockSkew is how far into the future a recorded time may lie before the
// clock is called behind (signing machines and this one rarely agree to the
// second).
const clockSkew = 5 * time.Minute

func (r *doctorRun) clock() {
	stamp := r.now.UTC().Format(time.RFC3339)
	if r.now.Before(clockFloor) {
		r.fail("system clock", "set the clock (enable time sync: timedatectl set-ntp true, or Date & Time settings); until then every tag looks not yet valid", "%s is before %s: the clock is not set", stamp, clockFloor.Format("2006"))
		return
	}
	var worst *evidenceTime
	for i := range r.evidence {
		e := &r.evidence[i]
		if e.at.After(r.now.Add(clockSkew)) && (worst == nil || e.at.After(worst.at)) {
			worst = e
		}
	}
	if worst != nil {
		r.fail("system clock", "sync the clock (timedatectl set-ntp true, or Date & Time settings); with a clock behind, tags that are valid show as not yet valid",
			"%s, but %s at %s: the clock is behind by at least %s", stamp, worst.what, worst.at.UTC().Format(time.RFC3339), ago(worst.at.Sub(r.now)))
		return
	}
	r.pass("system clock", "%s; not before anything this machine recorded (no network time check is made)", stamp)
}

// writeDoctor prints the checklist.
func (a *App) writeDoctor(rep doctorReport) {
	st := a.outStyle()
	w := a.Stdout
	fmt.Fprintf(w, "%s  %s  %s\n", st.bold("agent-tag doctor"), rep.Version, st.dim(rep.Platform))
	fmt.Fprintf(w, "%s %s\n", st.dim("state directory:"), rep.Home)
	width := 0
	for _, c := range rep.Checks {
		width = max(width, visibleWidth(c.Name))
	}
	section := ""
	for _, c := range rep.Checks {
		if c.Section != section {
			section = c.Section
			fmt.Fprintf(w, "\n%s\n", st.bold(section))
		}
		word := map[string]string{checkPass: st.green("pass"), checkWarn: st.yellow("warn"), checkFail: st.red("FAIL")}[c.Status]
		fmt.Fprintf(w, "  %s  %s  %s\n", word, pad(c.Name, width, false), c.Detail)
		if c.Fix != "" {
			fmt.Fprintf(w, "        %s%s %s\n", strings.Repeat(" ", width+2), st.green("fix:"), c.Fix)
		}
	}
	fmt.Fprintln(w)
	n := rep.Summary
	verdict := st.green("all good")
	switch {
	case n[checkFail] > 0:
		verdict = st.red("needs attention")
	case n[checkWarn] > 0:
		verdict = st.yellow("works, with warnings")
	}
	fmt.Fprintf(w, "%s: %d passed, %d warnings, %d failed\n", verdict, n[checkPass], n[checkWarn], n[checkFail])
}
