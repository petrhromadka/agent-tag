package reconcile

import (
	"fmt"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/codesign"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

var sprintf = fmt.Sprintf

// maxClockSkew is how long before its iat a tag is accepted, as in
// verification at launch.
const maxClockSkew = 5 * time.Minute

// group is the processes one verdict covers: a launch (the launcher, the
// process it started and that process's descendants) or an untagged agent
// and its descendants.
type group struct {
	launcher *node
	agent    *node
	claim    claim
	catalog  *catalog.Agent
	via      string
	// detached is the launch a scan joined the agent to by the marker in its
	// environment, for an agent that left the launch's process tree.
	detached *telemetry.Detached
	verdict  verdict
	done     bool
	// alts are other attach claims to the same agent; the first valid one
	// decides the agent's verdict (see decideAttach).
	alts []*group
	// shadow is set on an attach to an agent that a run or wrap launch
	// started: that launch decides the agent's verdict, the attach only its
	// own process's.
	shadow bool
}

type verdict struct {
	verdict, reason, detail string
	tagID                   string
	tag                     *tag.Tag // set once the signature verified
	source                  string
	mine, claimsMine        bool
	notes                   []string
	// receipt, chain, chainDepth and subAgent are the delegation receipt
	// chain the launch claims (self-reported), receipts its ids.
	receipt, chain, subAgent string
	chainDepth               int
	// link is the launcher's check of the tag's identity link (self-reported).
	link linkFacts
	// lapse is why a launch that held when it started no longer holds now
	// (ReasonRevoked, ReasonExpired), lapseAt when that happened.
	lapse   string
	lapseAt int64
}

// assign places n in a group: a launcher starts a launch, the process a
// launcher starts is that launch's agent, a catalog agent outside any
// launch is an untagged agent, and every other process belongs to the group
// of its parent. The nearest launcher above a process wins.
func (r *Reconciler) assign(n *node) {
	var chain []*node
	for m := n; m != nil && m.state == 0; m = m.parent {
		m.state = 1
		chain = append(chain, m)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		r.assignOne(chain[i])
		chain[i].state = 2
	}
}

func (r *Reconciler) assignOne(m *node) {
	p := m.parent
	if p != nil && p.state != 2 {
		p = nil // a cycle in the recorded parents: cut it here
	}
	if c, ok := r.claimOf(m); ok {
		m.group, m.role = &group{launcher: m, claim: c}, RoleLauncher
		if c.mode == modeAttach {
			r.attaches = append(r.attaches, m)
		}
		return
	}
	if p != nil && p.group != nil {
		pg := p.group
		switch {
		case p.role == RoleLauncher && pg.claim.mode == modeAttach:
			m.group, m.role = pg, RoleDescendant // an attach starts no agent
		case p.role == RoleLauncher && pg.agent == nil:
			pg.agent, m.group, m.role = m, pg, RoleAgent
		case p.role == RoleLauncher:
			m.group, m.role = &group{launcher: p, agent: m, claim: pg.claim}, RoleAgent
		default:
			m.group, m.role = pg, RoleDescendant
		}
		return
	}
	if !m.observed {
		return
	}
	a, via := r.cat.Match(m.img.name, m.img.original, m.img.cmdline)
	if a == nil {
		if da, _ := r.cat.MatchDaemon(m.img.name, m.img.cmdline); da != nil {
			a, via = da, catalog.ViaDaemon
		}
	}
	switch {
	case a != nil:
		m.group, m.role = &group{agent: m, catalog: a, via: via, detached: m.detached}, RoleAgent
	case m.detached != nil:
		// Not an agent the catalog knows, but it carries the marker of a launch
		// it left the tree of: a daemon of that launch's agent.
		m.group, m.role = &group{agent: m, detached: m.detached}, RoleAgent
	}
}

// decide computes a group's verdict once.
func (r *Reconciler) decide(g *group) {
	if g.done {
		return
	}
	g.done = true
	if g.launcher == nil {
		g.verdict = r.untagged(g)
		return
	}
	g.verdict = r.verifyLaunch(g)
	if g.shadow {
		ag := g.agent.group
		g.verdict.notes = append(g.verdict.notes, sprintf("the agent was started by 'agent-tag %s' (pid %d), whose launch decides the agent's verdict", ag.claim.mode, ag.launcher.pid))
		// The agent's own row shows an attach below it that does not hold
		// or claims another tag: someone posing as its owner, or a second
		// owner's hook.
		r.decide(ag)
		if !valid(g.verdict) || g.verdict.tagID != ag.verdict.tagID {
			ag.verdict.notes = append(ag.verdict.notes, sprintf("an attach (pid %d) below the agent claims %s", g.launcher.pid, g.verdict.outcome()))
		}
	}
	if len(g.alts) > 0 {
		r.decideAttach(g)
	}
}

func (r *Reconciler) untagged(g *group) verdict {
	n := g.agent
	var detail string
	if g.catalog != nil {
		detail = sprintf("%s (by %s) with no agent-tag launcher among its recorded ancestors", g.catalog.Name, g.via)
	} else {
		detail = sprintf("%s with no agent-tag launcher among its recorded ancestors", n.name())
	}
	if n.parent == nil && (n.ppid > 0 || n.parentEnt != "") {
		detail += sprintf("; its parent process (pid %d) is not in the telemetry", n.ppid)
	}
	if d := g.detached; d != nil {
		detail += sprintf("; it carries the marker of launch %s (%s)%s, which it left the process tree of, and the launcher has exited, so the launch cannot be verified for it", d.LaunchID, orWord(d.Launch, "run"), tagOf(d))
	}
	return verdict{verdict: Untagged, detail: detail}
}

func tagOf(d *telemetry.Detached) string {
	switch {
	case d.TagID != "" && d.Owner != "":
		return sprintf(" of tag %s, owner %s", d.TagID, d.Owner)
	case d.TagID != "":
		return " of tag " + d.TagID
	}
	return ""
}

func invalid(v verdict, reason, format string, args ...any) verdict {
	v.verdict, v.reason, v.detail = ClaimInvalid, reason, sprintf(format, args...)
	return v
}

// verifyLaunch checks a launch claim in order: a genuine launcher, a known
// tag, its signature, its validity and revocation at the time the process
// started, then the tag's bindings against what the telemetry recorded.
// The first failure decides the reason.
func (r *Reconciler) verifyLaunch(g *group) verdict {
	L, C := g.launcher, g.agent
	c := g.claim
	v := verdict{tagID: c.id, notes: append([]string(nil), c.notes...),
		receipt: c.receipt, chain: c.chain, chainDepth: c.chainDepth, subAgent: c.subAgent, link: c.link}
	if c.mode == modeAttach && C == nil {
		v.notes = append(v.notes, "the telemetry records no agent process above the attach")
	}
	if kid := c.kid(); kid != "" && r.me[tag.ShortKeyID(kid)] {
		v.claimsMine = true
	}
	// The tag is looked up first, so that every verdict shows whose tag a
	// launch claims; the order of the checks below decides the reason.
	var res *resolved
	token, source := c.token, "command line"
	if token == "" && c.id != "" {
		var ok bool
		token, source, ok = r.resolve(c.id)
		if !ok {
			token = ""
		}
	}
	if token != "" {
		if res = r.check(token); res.tag != nil {
			v.tag, v.tagID, v.source = res.tag, res.tag.ID, source
		}
	}
	if ok, why := r.genuine(L, c); !ok {
		return invalid(v, ReasonLauncher, "%s", why)
	}
	switch {
	case c.id == "" && c.token == "" && c.ref == "":
		return invalid(v, ReasonUnknownTag, "the %s names no tag on its command line (a default tag) and no launch log record names the tag id", L.what(L, c))
	case c.id == "" && c.token == "":
		return invalid(v, ReasonUnknownTag, "the launcher names the tag file %q and no launch log record names the tag id", c.ref)
	case res == nil:
		return invalid(v, ReasonUnknownTag, "tag %s is in no trusted registry or store the reconciler read", c.id)
	case res.err != "":
		return invalid(v, res.reason, "%s", res.err)
	}
	t := res.tag
	// A launch is judged as of the start of the process it launched; an
	// attach as of the attach, since the agent may have started long before.
	at, atWhat := startOf(L, C)
	if c.mode == modeAttach {
		at, _ = startOf(L, nil)
		atWhat = "the attach"
	}
	if at.IsZero() {
		return invalid(v, ReasonExpired, "the telemetry records no start time for the launch, so the tag's validity cannot be checked")
	}
	if at.Unix() >= t.ExpiresAt {
		return invalid(v, ReasonExpired, "the tag expired at %s, before %s started at %s", fmtUnix(t.ExpiresAt), atWhat, telemetry.FormatTime(at))
	}
	if at.Add(maxClockSkew).Unix() < t.IssuedAt {
		return invalid(v, ReasonNotYetValid, "the tag was issued at %s, after %s started at %s", fmtUnix(t.IssuedAt), atWhat, telemetry.FormatTime(at))
	}
	revokedAt, ok := r.revoked[t.ID]
	if !ok {
		revokedAt, ok = r.statusRevokedAt(t)
	}
	if ok {
		if revokedAt <= at.Unix() {
			return invalid(v, ReasonRevoked, "the tag was revoked at %s, before %s started at %s", fmtUnix(revokedAt), atWhat, telemetry.FormatTime(at))
		}
		v.notes = append(v.notes, sprintf("the tag was revoked at %s, after this launch", fmtUnix(revokedAt)))
		v.lapse, v.lapseAt = ReasonRevoked, revokedAt
	}
	// A delegation receipt of the chain the launch says it runs under, revoked
	// like a tag: before the launch it refuses the claim, after it the launch
	// lapses (the agent held when it started). Only the revocation lists are
	// read; the receipts themselves are not in the telemetry.
	for _, id := range c.receipts {
		revokedAt, ok := r.revoked[id]
		switch {
		case !ok:
		case revokedAt <= at.Unix():
			return invalid(v, ReasonRevoked, "receipt %s of the chain was revoked at %s, before %s started at %s", id, fmtUnix(revokedAt), atWhat, telemetry.FormatTime(at))
		default:
			v.notes = append(v.notes, sprintf("receipt %s of the chain was revoked at %s, after this launch", id, fmtUnix(revokedAt)))
			if v.lapse == "" || revokedAt < v.lapseAt {
				v.lapse, v.lapseAt = ReasonRevoked, revokedAt
			}
		}
	}
	now := r.cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	if t.ExpiresAt <= now.Unix() {
		v.notes = append(v.notes, sprintf("the tag has expired since, at %s", fmtUnix(t.ExpiresAt)))
		if v.lapse == "" {
			v.lapse, v.lapseAt = ReasonExpired, t.ExpiresAt
		}
	}
	if kind, why := r.bindings(t, L, C, c); kind != "" {
		return invalid(v, ReasonBinding+kind, "%s", why)
	}
	if len(r.me) == 0 || r.me[tag.ShortKeyID(t.KID)] {
		v.verdict, v.mine = Verified, len(r.me) > 0
	} else {
		v.verdict = OtherOwner
	}
	if C != nil && t.Kind != "" {
		if a, _ := r.cat.Match(C.img.name, C.img.original, C.img.cmdline); a != nil && a.Kind != t.Kind {
			what := "launched"
			if c.mode == modeAttach {
				what = "attached"
			}
			v.notes = append(v.notes, sprintf("the tag is for kind %q, the %s process is %s (%s)", t.Kind, what, a.Name, a.Kind))
		}
	}
	return v
}

func fmtUnix(s int64) string { return time.Unix(s, 0).UTC().Format(time.RFC3339) }

// startOf returns when the launched process started, or the launcher when
// the launched process is not recorded.
func startOf(L, C *node) (time.Time, string) {
	for _, n := range []*node{C, L} {
		if n == nil {
			continue
		}
		what := "the launched process"
		if n == L {
			what = "the launcher"
		}
		if !n.start.IsZero() {
			return n.start, what
		}
		if !n.seen.IsZero() {
			return n.seen, what
		}
	}
	return time.Time{}, ""
}

// genuine decides whether the launcher process runs a genuine agent-tag
// build, from what the telemetry recorded about its image: its SHA-256 (or
// SHA-1) in the known launcher hashes, or a valid signature of an accepted
// publisher. What the launch log says about the launcher does not count.
func (r *Reconciler) genuine(L *node, c claim) (bool, string) {
	if !L.observed {
		if c.mode == modeAttach {
			return false, "no telemetry records the attach process; only the launch log claims it (an attach runs for a moment from the agent's hook, so only a sensor that records process starts, such as an EDR, can show it)"
		}
		return false, "no telemetry records the launcher process; only the launch log claims it"
	}
	im := L.img
	l := r.cfg.Launchers
	sha := im.sha256
	if sha == "" && im.sha1 != "" {
		sha = r.cfg.HashAliases[im.sha1]
	}
	if sha != "" && (l.SHA256[sha] || l.ByKey[tag.ShortKeyID(c.kid())][sha]) {
		return true, ""
	}
	if im.sha1 != "" && l.SHA1[im.sha1] {
		return true, ""
	}
	if im.sig != nil && im.sig.Status == telemetry.SigValid && im.sig.Publisher != "" {
		for _, s := range l.Signers {
			if strings.EqualFold(s, im.sig.Publisher) {
				return true, ""
			}
		}
	}
	name := im.path
	if name == "" {
		name = im.name
	}
	if name == "" {
		name = "(image not recorded)"
	}
	switch {
	case im.sha256 == "" && im.sha1 == "" && im.sig == nil:
		return false, sprintf("the telemetry records neither the image hash nor the code signature of the launcher %s, so it cannot be identified as an agent-tag build", name)
	case im.sha256 != "":
		return false, sprintf("the launcher %s (sha256 %s) is not a known agent-tag build", name, im.sha256)
	case im.sha1 != "":
		return false, sprintf("the launcher %s (sha1 %s) is not a known agent-tag build", name, im.sha1)
	}
	return false, sprintf("the launcher %s is signed by %q, which is not an accepted launcher publisher", name, im.sig.Publisher)
}

// resolve finds the signed tag for an id.
func (r *Reconciler) resolve(id string) (token, source string, ok bool) {
	if r.cfg.Tag == nil {
		return "", "", false
	}
	return r.cfg.Tag(id)
}

type resolved struct {
	tag    *tag.Tag
	reason string
	err    string
}

// check parses a signed tag and verifies its signature against the trusted
// keys, once per token.
func (r *Reconciler) check(token string) *resolved {
	if res := r.tags[token]; res != nil {
		return res
	}
	res := &resolved{}
	r.tags[token] = res
	t, err := tag.Parse(token)
	if err != nil {
		res.reason, res.err = ReasonBadSignature, sprintf("the signed tag is malformed: %v", err)
		return res
	}
	pub, ok := r.cfg.Trust.Lookup(t.KID)
	if !ok {
		res.reason, res.err = ReasonUnknownTag, sprintf("tag %s is signed by key %s, which the reconciler does not trust", t.ID, tag.ShortKeyID(t.KID))
		return res
	}
	if !t.VerifySignature(pub) {
		res.reason, res.err = ReasonBadSignature, sprintf("the signature of tag %s does not verify with key %s", t.ID, tag.ShortKeyID(t.KID))
		return res
	}
	res.tag = t
	return res
}

// bindings checks the tag's bindings against the facts the telemetry
// recorded and returns the kind of the first one not satisfied. A fact the
// telemetry does not record cannot satisfy a binding.
func (r *Reconciler) bindings(t *tag.Tag, L, C *node, c claim) (kind, why string) {
	if len(t.Hosts) > 0 && !hostAllowed(t.Hosts, L.device) {
		return "host", sprintf("the launch ran on %s; the tag allows %s", L.device, strings.Join(t.Hosts, "; "))
	}
	if len(t.Users) > 0 {
		acc, from := C.observedAccount(), C
		if acc == nil {
			acc, from = L.observedAccount(), L
		}
		if acc == nil {
			return "user", sprintf("the telemetry records no account for the launch; the tag allows %s", strings.Join(t.Users, "; "))
		}
		u := proc.User{ID: acc.ID, Name: acc.Name, UPN: acc.UPN}
		if !matchAny(t.Users, func(e string) bool { return binding.UserMatches(e, u) }) {
			return "user", sprintf("the %s runs as %s; the tag allows %s", from.what(L, c), describeAccount(acc), strings.Join(t.Users, "; "))
		}
	}
	switch {
	case len(t.Exe) == 0:
	case C == nil && c.mode == modeAttach:
		// The image of the process an attach vouches for is the claim.
		return "exe", "the telemetry records no agent process above the attach; the tag allows " + strings.Join(t.Exe, "; ")
	case C == nil:
		// A launch whose agent the telemetry missed: the launcher is
		// judged alone, as before attach existed.
	default:
		x, why := r.exeOf(C, C.what(L, c))
		if x == nil {
			return "exe", why + "; the tag allows " + strings.Join(t.Exe, "; ")
		}
		if !matchAny(t.Exe, func(e string) bool { return binding.ExeMatches(e, x) }) {
			return "exe", sprintf("the %s runs %s; the tag allows %s", C.what(L, c), describeExe(C, x), strings.Join(t.Exe, "; "))
		}
	}
	mode := c.launchMode(r.agentKind(C, c))
	if len(t.Launch) > 0 && !matchAny(t.Launch, func(e string) bool { return binding.LaunchMatches(e, mode) }) {
		how := sprintf("the process was started by 'agent-tag %s'", c.mode)
		if c.mode == modeAttach {
			how = sprintf("'agent-tag attach' attached the tag to the running process (launch mode %s)", mode)
		}
		return "launch", sprintf("%s; the tag allows %s", how, strings.Join(t.Launch, "; "))
	}
	if permMode, why := binding.ModeFacts(r.unsafeHits(C, t)); !catalog.ModeAllowed(t.Modes, permMode) {
		return "mode", binding.ModeMessage(t, permMode, why)
	}
	if t.Listen == tag.ListenLoopback {
		if ex := exposedAddrs(C); len(ex) > 0 {
			return "listen", binding.ListenMessage(t, ex)
		}
	}
	return "", ""
}

// what names a process of a claim in messages.
func (n *node) what(L *node, c claim) string {
	switch {
	case n == L && c.mode == modeAttach:
		return "attach process"
	case n == L:
		return "launcher"
	case c.mode == modeAttach:
		return "attached process"
	}
	return "launched process"
}

func matchAny(entries []string, f func(string) bool) bool {
	for _, e := range entries {
		if f(e) {
			return true
		}
	}
	return false
}

func (n *node) observedAccount() *telemetry.Account {
	if n == nil || n.accSelf || n.account == (telemetry.Account{}) {
		return nil
	}
	return &n.account
}

func describeAccount(a *telemetry.Account) string {
	parts := []string{}
	if a.Name != "" {
		parts = append(parts, a.Name)
	}
	if a.ID != "" {
		parts = append(parts, a.ID)
	}
	if a.UPN != "" {
		parts = append(parts, a.UPN)
	}
	return strings.Join(parts, " / ")
}

// exeOf turns the recorded image of the launched process into the facts an
// exe binding is checked against. The launch log's script hash counts only
// when the observed image hash equals the image hash the launch log
// recorded with it: EDR telemetry records the interpreter, never the script.
func (r *Reconciler) exeOf(C *node, what string) (*binding.Exe, string) {
	if !C.observed {
		return nil, sprintf("no telemetry records the %s, only the launch log", what)
	}
	im := C.img
	sha := im.sha256
	if sha == "" && im.sha1 != "" {
		sha = r.cfg.HashAliases[im.sha1]
	}
	if sha == "" && im.sig == nil {
		return nil, sprintf("the telemetry records neither the image hash nor the code signature of the %s %s", what, im.name)
	}
	x := &binding.Exe{Path: im.path, SHA256: sha, SignErr: binding.ErrSignatureNotRead}
	if im.sig != nil {
		x.SignErr = nil
		x.Sign = codesign.Info{
			Signed: im.sig.Status != telemetry.SigUnsigned, Valid: im.sig.Status == telemetry.SigValid,
			Signer: im.sig.Publisher, TeamID: im.sig.TeamID,
		}
	}
	if C.scriptSHA256 != "" && sha != "" && C.selfImg.sha256 == sha {
		x.ScriptPath, x.ScriptSHA256 = C.scriptPath, C.scriptSHA256
	}
	return x, ""
}

func describeExe(C *node, x *binding.Exe) string {
	name := C.img.path
	if name == "" {
		name = C.img.name
	}
	parts := []string{}
	if x.SHA256 != "" {
		parts = append(parts, "sha256:"+x.SHA256)
	}
	if x.ScriptSHA256 != "" {
		parts = append(parts, "script sha256:"+x.ScriptSHA256)
	}
	switch {
	case x.SignErr != nil:
		parts = append(parts, "signature not recorded")
	case !x.Sign.Signed:
		parts = append(parts, "unsigned")
	case !x.Sign.Valid:
		parts = append(parts, "invalid signature")
	default:
		if x.Sign.Signer != "" {
			parts = append(parts, "signer:"+x.Sign.Signer)
		}
		if x.Sign.TeamID != "" {
			parts = append(parts, "team:"+x.Sign.TeamID)
		}
	}
	return name + " (" + strings.Join(parts, "; ") + ")"
}

// hostAllowed matches the device the telemetry recorded against a tag's
// hosts. EDRs record either the short or the fully qualified name, and the
// launcher on Windows sees the short one, so a name without a dot on either
// side is compared with the first label of the other.
func hostAllowed(hosts []string, device string) bool {
	if device == "" {
		return false
	}
	if tag.HostAllowed(hosts, device) {
		return true
	}
	d := strings.ToLower(strings.TrimSuffix(device, "."))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if strings.HasPrefix(h, "*.") {
			continue
		}
		if !strings.Contains(d, ".") || !strings.Contains(h, ".") {
			if firstLabel(d) == firstLabel(h) {
				return true
			}
		}
	}
	return false
}

func firstLabel(s string) string {
	if i := strings.IndexByte(s, '.'); i >= 0 {
		return s[:i]
	}
	return s
}

// statusRevokedAt tells whether a status list marks the tag not valid, and
// since when. A status list records no time of its own: the time is when the
// list was signed, the latest the tag can have been revoked. Revocation lists,
// which record the time, are consulted first.
func (r *Reconciler) statusRevokedAt(t *tag.Tag) (int64, bool) {
	ref := t.StatusRef()
	if ref == nil || r.cfg.Statuses == nil {
		return 0, false
	}
	now := r.cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	res, err := r.cfg.Statuses.Lookup(t.KID, *ref, now)
	if err != nil || !res.Found || res.Value == statuslist.Valid {
		return 0, false
	}
	return res.Token.Iat, true
}
