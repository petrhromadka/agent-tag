package reconcile

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Input formats of the cloud agent inputs of --input.
const (
	// AuditFormat reads the audit log export of a GitHub enterprise or
	// organisation (internal/telemetry/github).
	AuditFormat = telemetry.SourceGitHubAudit
	// GitFormat reads the commits of a repository (internal/telemetry/git).
	GitFormat = telemetry.SourceGit
)

// Findings of the cloud agents.
const (
	// FindingCloudUntagged: a session or a commit of an agent no tag names.
	FindingCloudUntagged = "cloud-agent-untagged"
	// FindingCloudWorkflowWrite: an agent identity whose token scopes in the
	// audit log show it may write workflow files, so that it can change the
	// CI that is supposed to check its work.
	FindingCloudWorkflowWrite = "cloud-agent-workflow-write"
)

// Reasons of a claim-invalid cloud verdict besides the reasons of a tag that
// is not valid then (ReasonExpired, ReasonNotYetValid, ReasonRevoked) and the
// binding reasons ReasonBinding+"repo" and ReasonBinding+"requester".
const (
	// ReasonTrailerOnly: the commit names a tagged agent in a trailer only,
	// under an author that is not the agent. Anyone can write a trailer.
	ReasonTrailerOnly = "trailer-only"
)

// Evidence of a cloud verdict: what says that the agent did the work.
const (
	// EvidenceAudit: the platform's audit log flags the actor as an agent.
	EvidenceAudit = "audit-log"
	// EvidenceAuthor: the commit's author (or its committer) is the agent.
	// Git does not authenticate the address of an author.
	EvidenceAuthor = "commit-author"
	// EvidenceTrailer: a trailer of the commit names the agent while a person
	// is its author. A claim.
	EvidenceTrailer = "commit-trailer"
)

// Cloud is the verdicts of the cloud agents: the agents that run on a
// vendor's servers and leave their work in the records of the platform, read
// from a GitHub audit log export (--input github-audit:<file>) and from the
// commits of a repository (--input git:<path>). It is present when one of
// them was given.
type Cloud struct {
	Counts CloudCounts `json:"counts"`
	// Sessions are the agent sessions of the audit log and the sessions the
	// commits' trailers name, worst verdict first.
	Sessions []CloudSession `json:"sessions"`
	// Commits are the commits that an agent's identity or trailer is on, worst
	// verdict first, newest first.
	Commits []CloudCommit `json:"commits,omitempty"`
	// CommitsMore counts the commits left out of Commits (the counts are
	// exact).
	CommitsMore int `json:"commits_more,omitempty"`
	// Repos tell per repository what the agents did there.
	Repos []CloudRepo `json:"repos"`
	// Findings are what does not add up or what is dangerous.
	Findings []CloudFinding `json:"findings,omitempty"`
	// NoIdentity lists the catalog's cloud agents whose vendors document no
	// identity: nothing in an audit log or a commit tells their work from
	// their user's own.
	NoIdentity []string `json:"no_identity,omitempty"`
	// Notes say what the verdicts rest on.
	Notes []string `json:"notes,omitempty"`
}

// CloudCounts summarizes the cloud agents. The verdicts of sessions and of
// commits are counted apart.
type CloudCounts struct {
	// Events is how many audit log events about agents were read, Ignored how
	// many bot events that no tag and no catalog entry names an agent for.
	Events  int `json:"events"`
	Ignored int `json:"ignored,omitempty"`

	Sessions     int `json:"sessions"`
	Verified     int `json:"verified"`
	Mine         int `json:"mine"`
	OtherOwner   int `json:"other_owner"`
	ClaimInvalid int `json:"claim_invalid"`
	Untagged     int `json:"untagged"`

	// Commits counts the commits an agent is on, by verdict; Attributed those
	// that only name a local agent in a trailer (not judged).
	Commits         int `json:"commits"`
	CommitsVerified int `json:"commits_verified"`
	CommitsOther    int `json:"commits_other_owner"`
	CommitsInvalid  int `json:"commits_claim_invalid"`
	CommitsUntagged int `json:"commits_untagged"`
	Attributed      int `json:"attributed,omitempty"`

	Repos    int `json:"repos"`
	Findings int `json:"findings"`
}

// CloudSession is one agent session and its verdict.
type CloudSession struct {
	// Session is the session id, "" for the events of an agent that carry
	// none (grouped by actor, repository and requester).
	Session string `json:"session,omitempty"`
	// Sources are the inputs it shows in: github-audit, git.
	Sources  []string `json:"sources"`
	Verdict  string   `json:"verdict"`
	Reason   string   `json:"reason,omitempty"`
	Detail   string   `json:"detail,omitempty"`
	Evidence string   `json:"evidence"`
	// Actor is the actor as the records name it, Identity the identities
	// claim entries it can be named by.
	Actor    string   `json:"actor"`
	Identity []string `json:"identity,omitempty"`
	// CatalogAgent and Kind name the catalog agent whose documented identity
	// the actor has.
	CatalogAgent string `json:"catalog_agent,omitempty"`
	Kind         string `json:"kind,omitempty"`
	TagID        string `json:"tag_id,omitempty"`
	KID          string `json:"kid,omitempty"`
	Owner        string `json:"owner,omitempty"`
	Agent        string `json:"agent,omitempty"`
	Purpose      string `json:"purpose,omitempty"`
	Mine         bool   `json:"mine"`
	TagSource    string `json:"tag_source,omitempty"`
	// Repos and Requesters are what the session's records name.
	Repos      []string `json:"repos,omitempty"`
	Requesters []string `json:"requesters,omitempty"`
	Events     int      `json:"events"`
	Commits    int      `json:"commits,omitempty"`
	First      string   `json:"first,omitempty"`
	Last       string   `json:"last,omitempty"`
	// WorkflowWrite is set when the session's events show the token scope
	// that writes workflow files.
	WorkflowWrite bool     `json:"workflow_write,omitempty"`
	TokenScopes   string   `json:"token_scopes,omitempty"`
	Findings      []string `json:"findings,omitempty"`
	Notes         []string `json:"notes,omitempty"`
	// Frameworks are the threat framework ids of the verdict and the findings.
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

// CloudCommit is one commit an agent is on and its verdict. Verdict is empty
// for a commit that names a local agent (not a cloud one) in a trailer and no
// tag: it is attributed, not judged.
type CloudCommit struct {
	Commit string `json:"commit"`
	// Actor is the agent as the commit shows it: the author when the author is
	// the agent, else the catalog's name of the agent the trailer names.
	Actor     string `json:"actor"`
	Time      string `json:"time,omitempty"`
	Repo      string `json:"repo,omitempty"`
	Subject   string `json:"subject,omitempty"`
	Author    string `json:"author"`
	Committer string `json:"committer,omitempty"`
	Session   string `json:"session,omitempty"`
	Verdict   string `json:"verdict,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Evidence  string `json:"evidence"`
	// Identity are the identities the commit names the agent by.
	Identity     []string `json:"identity,omitempty"`
	CatalogAgent string   `json:"catalog_agent,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	Requester    string   `json:"requester,omitempty"`
	TagID        string   `json:"tag_id,omitempty"`
	Owner        string   `json:"owner,omitempty"`
	Mine         bool     `json:"mine,omitempty"`
	Findings     []string `json:"findings,omitempty"`
	// Frameworks are the threat framework ids of the verdict.
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

// CloudRepo is what the agents did in one repository.
type CloudRepo struct {
	Repo         string `json:"repo"`
	Sessions     int    `json:"sessions"`
	Commits      int    `json:"commits"`
	Verified     int    `json:"verified"`
	OtherOwner   int    `json:"other_owner"`
	ClaimInvalid int    `json:"claim_invalid"`
	Untagged     int    `json:"untagged"`
	// Agents are the actors that worked there.
	Agents []string `json:"agents"`
}

// CloudFinding is one finding about a session or a commit.
type CloudFinding struct {
	Finding string `json:"finding"`
	Session string `json:"session,omitempty"`
	Commit  string `json:"commit,omitempty"`
	Actor   string `json:"actor"`
	Repo    string `json:"repo,omitempty"`
	Verdict string `json:"verdict,omitempty"`
	Detail  string `json:"detail"`
	// Frameworks are the threat framework ids of the finding.
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

// TagSource is a signed tag and where it came from.
type TagSource struct {
	Token  string
	Source string
}

const (
	maxCloudSessions = 20000
	maxCloudCommits  = 5000
	maxCloudRepos    = 2000
)

// cloudState collects the cloud inputs of a run.
type cloudState struct {
	given  bool
	events []telemetry.CloudEvent
	// notes say what an input could not do, as a git read that stopped at its
	// limit.
	notes []string
}

// CloudInput is one registered cloud input.
type CloudInput struct {
	r   *Reconciler
	idx int
}

// AddCloud registers a cloud input (AuditFormat or GitFormat) like AddInput
// does for process telemetry. Add each event, then call Done with what the
// reader counted.
func (r *Reconciler) AddCloud(format, file string) *CloudInput {
	r.cloud.given = true
	r.inputs = append(r.inputs, Input{Format: format, File: file})
	return &CloudInput{r: r, idx: len(r.inputs) - 1}
}

// Add adds one event.
func (c *CloudInput) Add(e telemetry.CloudEvent) error {
	c.r.cloud.events = append(c.r.cloud.events, e)
	return nil
}

// Done records how many records the input had and how many it skipped, and
// a note when the input was cut short.
func (c *CloudInput) Done(st telemetry.CloudStats, note string) {
	in := &c.r.inputs[c.idx]
	in.Events, in.Skipped, in.SkippedWhy = st.Records, st.Skipped, st.SkippedWhy
	if note != "" {
		c.r.cloud.notes = append(c.r.cloud.notes, note)
	}
}

// cloudTag is a tag that binds cloud identities and whose signature holds.
type cloudTag struct {
	tag    *tag.Tag
	source string
}

// cloudTags returns the trusted tags with cloud claims, mine first, then by
// id.
func (r *Reconciler) cloudTags() []cloudTag {
	if r.cfg.Tags == nil {
		return nil
	}
	var out []cloudTag
	seen := map[string]bool{}
	for _, ts := range r.cfg.Tags() {
		res := r.check(ts.Token)
		if res.tag == nil || !res.tag.HasCloudClaims() || seen[res.tag.ID] {
			continue
		}
		seen[res.tag.ID] = true
		out = append(out, cloudTag{res.tag, ts.Source})
	}
	sort.SliceStable(out, func(i, j int) bool {
		mi, mj := r.isMine(out[i].tag), r.isMine(out[j].tag)
		if mi != mj {
			return mi
		}
		return out[i].tag.ID < out[j].tag.ID
	})
	return out
}

func (r *Reconciler) isMine(t *tag.Tag) bool { return len(r.me) > 0 && r.me[tag.ShortKeyID(t.KID)] }

// subject is what a verdict is decided on: the identities an actor can be
// named by and the repositories and requesters of its records.
type subject struct {
	identities []string
	repos      []string
	requesters []string
	// requesterKnown: the records say who asked the agent.
	requesterKnown bool
	at             time.Time
	// claimOnly: the identity is only named in a trailer of a commit that a
	// person authored.
	claimOnly bool
	// claimWho names the author of such a commit, for the detail.
	claimWho string
}

type cloudVerdict struct {
	verdict, reason, detail string
	tag                     *tag.Tag
	source                  string
	mine                    bool
	notes                   []string
}

// naming returns the cloud tags that name one of the identities.
func naming(tags []cloudTag, identities []string) []cloudTag {
	var out []cloudTag
	for _, ct := range tags {
		if binding.NamesIdentity(ct.tag, identities) {
			out = append(out, ct)
		}
	}
	return out
}

// judge decides the verdict of a subject against the tags that name it. The
// first tag that holds decides; when none does, the tag that got furthest
// (valid then, but the repository or the requester does not match) gives the
// reason, then the one that was valid.
func (r *Reconciler) judge(s subject, tags []cloudTag) cloudVerdict {
	cands := naming(tags, s.identities)
	if len(cands) == 0 {
		return cloudVerdict{verdict: Untagged}
	}
	if s.claimOnly {
		v := cloudVerdict{verdict: ClaimInvalid, reason: ReasonTrailerOnly, tag: cands[0].tag, source: cands[0].source}
		v.detail = fmt.Sprintf("the commit names %s in a trailer, and its author is %s, not the agent; anyone can write a trailer, so this is a claim and nothing verifies it", cands[0].tag.Owner+"'s "+firstIdentity(cands[0].tag, s.identities), orWord(s.claimWho, "a person"))
		return v
	}
	at := s.at
	now := r.cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	var notes []string
	if at.IsZero() {
		at = now
		notes = append(notes, "the records carry no time, so the tags were checked as of now")
	}
	facts := binding.CloudFacts{Identities: s.identities, Repos: s.repos, Requesters: s.requesters, RequesterKnown: s.requesterKnown}
	var best *cloudVerdict
	bestStage := 0
	var winners []cloudTag
	var winnerNotes [][]string
	for _, ct := range cands {
		t := ct.tag
		fail := func(stage int, reason, format string, args ...any) {
			if stage > bestStage || best == nil {
				bestStage = stage
				v := cloudVerdict{verdict: ClaimInvalid, reason: reason, detail: fmt.Sprintf(format, args...), tag: t, source: ct.source}
				best = &v
			}
		}
		if at.Unix() >= t.ExpiresAt {
			fail(1, ReasonExpired, "the tag expired at %s, before the session at %s", fmtUnix(t.ExpiresAt), telemetry.FormatTime(at))
			continue
		}
		if at.Add(maxClockSkew).Unix() < t.IssuedAt {
			fail(1, ReasonNotYetValid, "the tag was issued at %s, after the session at %s", fmtUnix(t.IssuedAt), telemetry.FormatTime(at))
			continue
		}
		var tnotes []string
		revokedAt, ok := r.revoked[t.ID]
		if !ok {
			revokedAt, ok = r.statusRevokedAt(t)
		}
		if ok {
			if revokedAt <= at.Unix() {
				fail(1, ReasonRevoked, "the tag was revoked at %s, before the session at %s", fmtUnix(revokedAt), telemetry.FormatTime(at))
				continue
			}
			tnotes = append(tnotes, fmt.Sprintf("the tag was revoked at %s, after this session", fmtUnix(revokedAt)))
		}
		if t.ExpiresAt <= now.Unix() {
			tnotes = append(tnotes, "the tag has expired since, at "+fmtUnix(t.ExpiresAt))
		}
		if kind, why := binding.CheckCloud(t, facts); kind != "" {
			fail(2, ReasonBinding+kind, "%s", why)
			continue
		}
		winners = append(winners, ct)
		winnerNotes = append(winnerNotes, tnotes)
	}
	if len(winners) == 0 {
		best.notes = notes
		return *best
	}
	// cands are ordered mine first, so the first winner is mine when any is.
	t := winners[0].tag
	v := cloudVerdict{tag: t, source: winners[0].source, notes: append(notes, winnerNotes[0]...)}
	if len(r.me) == 0 || r.me[tag.ShortKeyID(t.KID)] {
		v.verdict, v.mine = Verified, len(r.me) > 0
	} else {
		v.verdict = OtherOwner
	}
	return v
}

func firstIdentity(t *tag.Tag, identities []string) string {
	for _, e := range t.Identities {
		for _, id := range identities {
			if strings.EqualFold(e, id) {
				return e
			}
		}
	}
	return ""
}

func orWord(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// obsOf is one event after the identity of its actor was worked out.
type obsOf struct {
	ev         telemetry.CloudEvent
	identities []string
	agent      *catalog.Agent
	evidence   string
	// requesters are entries "github-user:<login>"; requesterText is how a
	// requester is shown when it is not one.
	requesters []string
	session    string
	// claimOnly and claimWho: see subject.
	claimOnly bool
	claimWho  string
	// judged is false for a commit that names a local agent only.
	judged bool
}

var (
	noreplyAddress = regexp.MustCompile(`(?i)^(?:\d+\+)?([^@\s]+)@users\.noreply\.github\.com$`)
	uuidPattern    = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
)

// NoreplyLogin returns the GitHub login of a noreply address
// ("198982749+Copilot@users.noreply.github.com" is "Copilot").
func NoreplyLogin(email string) (string, bool) {
	m := noreplyAddress.FindStringSubmatch(strings.TrimSpace(email))
	if m == nil {
		return "", false
	}
	return m[1], true
}

// personIdentities returns the identities claim entries a commit person can
// be named by: the account behind a GitHub noreply address, and the address.
func personIdentities(email string) []string {
	var out []string
	if login, ok := NoreplyLogin(email); ok {
		out = append(out, binding.BotIdentities(login)...)
	}
	if email = strings.ToLower(strings.TrimSpace(email)); email != "" {
		out = append(out, tag.IdentityGitEmail+":"+email)
	}
	return out
}

// catalogIdentities returns the claim entries the documented identity of a
// catalog agent stands for: its audit log actors and its bots.
func catalogIdentities(a *catalog.Agent) []string {
	if a == nil || a.Identity == nil {
		return nil
	}
	var out []string
	for _, x := range a.Identity.Actors {
		out = append(out, binding.BotIdentities(x)...)
	}
	for _, x := range a.Identity.Bots {
		out = append(out, binding.BotIdentities(x)...)
	}
	return out
}

// sessionID reads the session id out of a session trailer's value: a UUID
// when the value has one, else the last path element of a URL, else the value.
func sessionID(v string) string {
	v = strings.TrimSpace(v)
	if u := uuidPattern.FindAllString(v, -1); len(u) > 0 {
		return strings.ToLower(u[len(u)-1])
	}
	if u, err := url.Parse(v); err == nil && u.Host != "" {
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if last := parts[len(parts)-1]; last != "" {
			return last
		}
	}
	return v
}

func (r *Reconciler) auditObs(e telemetry.CloudEvent, tags []cloudTag) (obsOf, bool) {
	ids := binding.BotIdentities(e.Actor)
	agent := r.cat.ActorAgent(e.Actor)
	if !e.ActorIsAgent && agent == nil && len(naming(tags, ids)) == 0 {
		return obsOf{}, false
	}
	o := obsOf{ev: e, identities: append(ids, catalogIdentities(agent)...), agent: agent, evidence: EvidenceAudit, judged: true, session: e.AgentSession}
	if e.Requester != "" {
		o.requesters = []string{tag.RequesterGitHubUser + ":" + e.Requester}
	}
	return o, true
}

// gitObs works out which agent a commit is of, from its author, its
// committer and its trailers.
func (r *Reconciler) gitObs(e telemetry.CloudEvent, tags []cloudTag) (obsOf, bool) {
	o := obsOf{ev: e}
	who := func(p telemetry.Person) (ids []string, a *catalog.Agent, named bool) {
		if p.IsZero() {
			return nil, nil, false
		}
		ids = personIdentities(p.Email)
		a = r.cat.AuthorAgent(p.Email)
		if a == nil {
			if login, ok := NoreplyLogin(p.Email); ok {
				a = r.cat.ActorAgent(login)
			}
		}
		return append(ids, catalogIdentities(a)...), a, len(naming(tags, ids)) > 0
	}
	var agentTrailers []telemetry.Person
	var sessions []string
	for _, tr := range e.Trailers {
		a, kind := r.cat.TrailerAgent(tr.Key, tr.Value)
		if a == nil {
			continue
		}
		if kind == catalog.TrailerSession {
			sessions = append(sessions, sessionID(tr.Value))
		} else {
			agentTrailers = append(agentTrailers, parsePerson(tr.Value))
		}
		// the Copilot CLI and the Copilot cloud agent share an address: a
		// trailer that only the cloud agent adds decides for it
		if o.agent == nil || (a.ClassOf() == catalog.ClassCloud && o.agent.ClassOf() != catalog.ClassCloud) {
			o.agent = a
		}
	}
	if len(sessions) > 0 {
		o.session = sessions[0]
	}
	if ids, a, named := who(e.Author); a != nil || named {
		o.identities, o.agent, o.evidence, o.judged = ids, a, EvidenceAuthor, true
	} else if ids, a, named := who(e.Committer); a != nil || named {
		o.identities, o.agent, o.evidence, o.judged = ids, a, EvidenceAuthor, true
	} else {
		// A person authored the commit. It is still of an agent when a trailer
		// names one, but only as a claim.
		var ids []string
		for _, p := range agentTrailers {
			ids = append(ids, personIdentities(p.Email)...)
		}
		ids = append(ids, catalogIdentities(o.agent)...)
		named := len(naming(tags, ids)) > 0
		switch {
		case o.agent == nil && !named:
			return obsOf{}, false
		case named:
			o.identities, o.evidence, o.claimOnly, o.judged = ids, EvidenceTrailer, true, true
		case o.agent.ClassOf() == catalog.ClassCloud:
			o.identities, o.evidence, o.judged = ids, EvidenceTrailer, true
		default:
			// A trailer of an agent that also runs on endpoints (Claude Code,
			// the Copilot CLI): attributed, not judged.
			o.identities, o.evidence, o.judged = ids, EvidenceTrailer, false
		}
		o.claimWho = personText(e.Author)
	}
	// Whoever else the commit credits is who asked: the co-authors that are not
	// the agent.
	for _, tr := range e.Trailers {
		if !strings.EqualFold(tr.Key, "co-authored-by") {
			continue
		}
		p := parsePerson(tr.Value)
		if len(naming(tags, personIdentities(p.Email))) > 0 || r.cat.AuthorAgent(p.Email) != nil || r.isAgentAddress(p.Email) {
			continue
		}
		if login, ok := NoreplyLogin(p.Email); ok {
			o.requesters = append(o.requesters, tag.RequesterGitHubUser+":"+login)
		} else if p.Email != "" {
			o.requesters = append(o.requesters, "email:"+strings.ToLower(p.Email))
		}
	}
	return o, true
}

// isAgentAddress reports whether the address is one of a catalog agent's
// co-author trailers or one of a bot.
func (r *Reconciler) isAgentAddress(email string) bool {
	if login, ok := NoreplyLogin(email); ok && (strings.HasSuffix(login, "[bot]") || r.cat.ActorAgent(login) != nil) {
		return true
	}
	return r.cat.CoAuthorAgent(email) != nil
}

func parsePerson(v string) telemetry.Person {
	v = strings.TrimSpace(v)
	if i := strings.LastIndexByte(v, '<'); i >= 0 {
		if j := strings.IndexByte(v[i:], '>'); j > 0 {
			return telemetry.Person{Name: strings.TrimSpace(v[:i]), Email: v[i+1 : i+j]}
		}
	}
	return telemetry.Person{Name: v}
}

func personText(p telemetry.Person) string {
	switch {
	case p.Name != "" && p.Email != "":
		return p.Name + " <" + p.Email + ">"
	case p.Email != "":
		return p.Email
	}
	return p.Name
}

// group is the events of one session.
type cloudGroup struct {
	key     string
	session string
	obs     []obsOf
}

// cloudReport decides every verdict of the cloud inputs.
func (r *Reconciler) cloudReport() *Cloud {
	c := &Cloud{Sessions: []CloudSession{}, Repos: []CloudRepo{}}
	tags := r.cloudTags()
	var audit, commits []obsOf
	for _, e := range r.cloud.events {
		switch e.Source {
		case telemetry.SourceGitHubAudit:
			if o, ok := r.auditObs(e, tags); ok {
				audit = append(audit, o)
				c.Counts.Events++
			} else {
				c.Counts.Ignored++
			}
		case telemetry.SourceGit:
			if o, ok := r.gitObs(e, tags); ok {
				commits = append(commits, o)
			}
		}
	}
	groups := map[string]*cloudGroup{}
	var order []string
	add := func(o obsOf) {
		key := "id:" + o.session
		if o.session == "" {
			key = "none:" + strings.ToLower(o.ev.Actor+"|"+o.ev.Repo+"|"+strings.Join(o.requesters, ","))
		}
		g := groups[key]
		if g == nil {
			g = &cloudGroup{key: key, session: o.session}
			groups[key] = g
			order = append(order, key)
		}
		g.obs = append(g.obs, o)
	}
	for _, o := range audit {
		add(o)
	}
	// A commit that names a session joins it. Without an audit event of the
	// session, the commits are the session's evidence.
	for _, o := range commits {
		if o.session != "" && o.judged {
			add(o)
		}
	}
	for _, key := range order {
		c.Sessions = append(c.Sessions, r.session(groups[key], tags))
	}
	for _, o := range commits {
		c.Commits = append(c.Commits, r.commit(o, tags))
	}
	c.recount()
	for _, a := range r.cat.CloudAgents() {
		if a.Identity != nil && !a.Identity.Documented {
			c.NoIdentity = append(c.NoIdentity, a.Name)
		}
	}
	c.Notes = append(c.Notes, r.cloud.notes...)
	if len(commits) > 0 {
		c.Notes = append(c.Notes, "A commit's author, committer and trailers are text its writer chose: git does not authenticate them. A commit whose author is an agent's address is attributed to the agent (evidence commit-author); one that only names the agent in a trailer is a claim (evidence commit-trailer), never verified.")
	}
	if len(audit) > 0 {
		c.Notes = append(c.Notes, "An audit log event's actor and its agent flags are written by the platform, so the verdict of a session rests on the platform and on the export you gave: only as complete and as unaltered as the export is.")
	}
	return c
}

func orRepos(r []string) []string {
	if len(r) == 0 {
		return []string{""}
	}
	return r
}

// session decides the verdict of one session. The audit log's events decide
// it when there are any; else its commits do.
func (r *Reconciler) session(g *cloudGroup, tags []cloudTag) CloudSession {
	var basis []obsOf
	var commitCount int
	sources := map[string]bool{}
	for _, o := range g.obs {
		sources[o.ev.Source] = true
		if o.ev.Source == telemetry.SourceGit {
			commitCount++
		}
		if o.evidence == EvidenceAudit {
			basis = append(basis, o)
		}
	}
	if len(basis) == 0 {
		// commits only: those where the agent is the author count first
		for _, o := range g.obs {
			if o.evidence == EvidenceAuthor {
				basis = append(basis, o)
			}
		}
		if len(basis) == 0 {
			basis = g.obs
		}
	}
	first := basis[0]
	// The actor of the session is the one most events name.
	counts := map[string]int{}
	for _, o := range basis {
		counts[strings.ToLower(actorOf(o))]++
	}
	for _, o := range basis {
		if counts[strings.ToLower(actorOf(o))] > counts[strings.ToLower(actorOf(first))] {
			first = o
		}
	}
	s := CloudSession{Session: g.session, Actor: actorOf(first), Identity: dedupe(first.identities), Evidence: first.evidence, Events: len(basis)}
	for k := range sources {
		s.Sources = append(s.Sources, k)
	}
	sort.Strings(s.Sources)
	if commitCount > 0 {
		s.Commits = commitCount
	}
	if first.agent != nil {
		s.CatalogAgent, s.Kind = first.agent.Name, first.agent.Kind
	}
	sub := subject{identities: first.identities, claimOnly: first.claimOnly, claimWho: first.claimWho}
	reposSeen, reqSeen := map[string]bool{}, map[string]bool{}
	var others []string
	for _, o := range basis {
		if !strings.EqualFold(actorOf(o), actorOf(first)) {
			others = append(others, actorOf(o))
		}
		if o.ev.Repo != "" && !reposSeen[strings.ToLower(o.ev.Repo)] {
			reposSeen[strings.ToLower(o.ev.Repo)] = true
			s.Repos = append(s.Repos, o.ev.Repo)
		}
		for _, q := range o.requesters {
			if !reqSeen[strings.ToLower(q)] {
				reqSeen[strings.ToLower(q)] = true
				s.Requesters = append(s.Requesters, q)
			}
		}
		if t := o.ev.Time; !t.IsZero() {
			if sub.at.IsZero() || t.Before(sub.at) {
				sub.at = t
			}
			if s.First == "" || telemetry.FormatTime(t) < s.First {
				s.First = telemetry.FormatTime(t)
			}
			if telemetry.FormatTime(t) > s.Last {
				s.Last = telemetry.FormatTime(t)
			}
		}
		if o.ev.WorkflowWrite {
			s.WorkflowWrite = true
			if s.TokenScopes == "" {
				s.TokenScopes = o.ev.TokenScopes
			}
		}
	}
	sort.Strings(s.Repos)
	sort.Strings(s.Requesters)
	sub.repos, sub.requesters, sub.requesterKnown = s.Repos, s.Requesters, len(s.Requesters) > 0
	if len(others) > 0 {
		s.Notes = append(s.Notes, "other actors named in the same session: "+strings.Join(dedupe(others), ", "))
	}
	v := r.judge(sub, tags)
	s.Verdict, s.Reason, s.Detail, s.Notes = v.verdict, v.reason, v.detail, append(s.Notes, v.notes...)
	s.Mine = v.mine
	if v.tag != nil {
		t := v.tag
		s.TagID, s.KID, s.Owner, s.Agent, s.Purpose, s.TagSource = t.ID, t.KID, t.Owner, t.Agent, t.Purpose, v.source
	}
	switch s.Verdict {
	case Untagged:
		s.Findings = append(s.Findings, FindingCloudUntagged)
		s.Detail = untaggedDetail(s.Actor, s.CatalogAgent, s.Evidence)
	}
	if s.WorkflowWrite {
		s.Findings = append(s.Findings, FindingCloudWorkflowWrite)
	}
	s.Frameworks = cloudRefs(s.Verdict, s.Reason, s.Findings)
	return s
}

func actorOf(o obsOf) string {
	if o.ev.Source == telemetry.SourceGit {
		if o.evidence == EvidenceAuthor {
			return o.ev.Author.Name
		}
		if o.agent != nil {
			return o.agent.Name
		}
		return o.ev.Author.Name
	}
	return o.ev.Actor
}

func untaggedDetail(actor, catalogAgent, evidence string) string {
	d := "no tag you trust names " + orWord(actor, "this agent")
	if catalogAgent != "" {
		d += " (" + catalogAgent + ")"
	}
	if evidence == EvidenceTrailer {
		d += "; the commits only name it in a trailer"
	}
	return d
}

func dedupe(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if k := strings.ToLower(x); !seen[k] {
			seen[k] = true
			out = append(out, x)
		}
	}
	return out
}

func (r *Reconciler) commit(o obsOf, tags []cloudTag) CloudCommit {
	cm := CloudCommit{
		Commit: o.ev.ID, Repo: o.ev.Repo, Subject: o.ev.Subject, Author: personText(o.ev.Author), Session: o.session,
		Evidence: o.evidence, Identity: dedupe(o.identities), Actor: actorOf(o),
	}
	if !o.ev.Time.IsZero() {
		cm.Time = telemetry.FormatTime(o.ev.Time)
	}
	if !o.ev.Committer.IsZero() && o.ev.Committer != o.ev.Author {
		cm.Committer = personText(o.ev.Committer)
	}
	if o.agent != nil {
		cm.CatalogAgent, cm.Kind = o.agent.Name, o.agent.Kind
	}
	if len(o.requesters) > 0 {
		cm.Requester = strings.Join(o.requesters, ", ")
	}
	if !o.judged {
		return cm
	}
	sub := subject{identities: o.identities, requesters: o.requesters, requesterKnown: len(o.requesters) > 0,
		at: o.ev.Time, claimOnly: o.claimOnly, claimWho: o.claimWho}
	if o.ev.Repo != "" {
		sub.repos = []string{o.ev.Repo}
	}
	v := r.judge(sub, tags)
	cm.Verdict, cm.Reason, cm.Detail = v.verdict, v.reason, v.detail
	cm.Mine = v.mine
	if v.tag != nil {
		cm.TagID, cm.Owner = v.tag.ID, v.tag.Owner
	}
	if cm.Verdict == Untagged {
		cm.Findings = append(cm.Findings, FindingCloudUntagged)
		cm.Detail = untaggedDetail(o.ev.Author.Name, cm.CatalogAgent, o.evidence)
	}
	cm.Frameworks = cloudRefs(cm.Verdict, cm.Reason, cm.Findings)
	return cm
}

func sessionFinding(f string, s CloudSession) CloudFinding {
	repo := ""
	if len(s.Repos) > 0 {
		repo = strings.Join(s.Repos, ", ")
	}
	detail := s.Detail
	if f == FindingCloudWorkflowWrite {
		detail = "the token scopes of the session's events show workflow write (" + orWord(s.TokenScopes, "workflow") + "): the agent can change the CI that is supposed to check its work"
	}
	return CloudFinding{Finding: f, Session: s.Session, Actor: s.Actor, Repo: repo, Verdict: s.Verdict, Detail: detail, Frameworks: findingRefs(f)}
}

func findingRefs(f string) *framework.Refs {
	refs := framework.Default().Finding(f)
	if refs.IsZero() {
		return nil
	}
	return &refs
}

func cloudRefs(verdict, reason string, findings []string) *framework.Refs {
	d := framework.Default()
	refs := []framework.Refs{d.Verdict(verdict, reason)}
	for _, f := range findings {
		refs = append(refs, d.Finding(f))
	}
	u := framework.Union(refs...)
	if u.IsZero() {
		return nil
	}
	return &u
}

var cloudVerdictRank = map[string]int{ClaimInvalid: 0, Untagged: 1, OtherOwner: 2, Verified: 3, "": 4}

func sortCloud(c *Cloud) {
	sort.SliceStable(c.Sessions, func(i, j int) bool {
		a, b := &c.Sessions[i], &c.Sessions[j]
		if cloudVerdictRank[a.Verdict] != cloudVerdictRank[b.Verdict] {
			return cloudVerdictRank[a.Verdict] < cloudVerdictRank[b.Verdict]
		}
		if a.First != b.First {
			return a.First > b.First
		}
		return a.Session < b.Session
	})
	if len(c.Sessions) > maxCloudSessions {
		c.Sessions = c.Sessions[:maxCloudSessions]
	}
	sort.SliceStable(c.Commits, func(i, j int) bool {
		a, b := &c.Commits[i], &c.Commits[j]
		if cloudVerdictRank[a.Verdict] != cloudVerdictRank[b.Verdict] {
			return cloudVerdictRank[a.Verdict] < cloudVerdictRank[b.Verdict]
		}
		if a.Time != b.Time {
			return a.Time > b.Time
		}
		return a.Commit < b.Commit
	})
	sort.SliceStable(c.Findings, func(i, j int) bool {
		a, b := &c.Findings[i], &c.Findings[j]
		if a.Finding != b.Finding {
			return a.Finding < b.Finding
		}
		return a.Session+a.Commit < b.Session+b.Commit
	})
}

// writeMarkdown writes the "Cloud agents" section.
func (c *Cloud) writeMarkdown(b *strings.Builder) {
	n := c.Counts
	b.WriteString("\n## Cloud agents\n\n")
	fmt.Fprintf(b, "**%d sessions** in %d repositories: %d verified (%d mine), %d other owner, %d claim invalid, %d untagged.", n.Sessions, n.Repos, n.Verified, n.Mine, n.OtherOwner, n.ClaimInvalid, n.Untagged)
	if n.Commits > 0 {
		fmt.Fprintf(b, " **%d commits** of agents: %d verified, %d other owner, %d claim invalid, %d untagged", n.Commits, n.CommitsVerified, n.CommitsOther, n.CommitsInvalid, n.CommitsUntagged)
		if n.Attributed > 0 {
			fmt.Fprintf(b, ", %d only name a local agent in a trailer (attributed, not judged)", n.Attributed)
		}
		b.WriteString(".")
	}
	b.WriteString("\n\nCloud agents run on a vendor's servers, so no endpoint process records them: their verdicts come from the platform's audit log and from commits, and a tag binds them by the identities it names (`github-app:`, `github-bot:`, `github-actor-agent:`), the repositories it allows and the people who may ask them. See docs/cloud-agents.md.\n")
	if len(c.Sessions) > 0 {
		b.WriteString("\n### Sessions\n\n| Session | Actor | Verdict | Reason | Evidence | Repositories | Requested by | Events | Frameworks | Tag | Owner | Detail |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, s := range c.Sessions {
			verdict := s.Verdict
			if s.Mine {
				verdict += " (mine)"
			}
			tagID := ""
			if s.TagID != "" {
				tagID = "`" + s.TagID + "`"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s | %d | %s | %s | %s | %s |\n", cell(orWord(s.Session, "(none)")), cell(s.Actor), verdict, s.Reason, s.Evidence,
				cell(strings.Join(s.Repos, ", ")), cell(strings.Join(s.Requesters, ", ")), s.Events+s.Commits, frameworksCell(s.Frameworks), tagID, cell(s.Owner), cell(s.Detail))
		}
	}
	if len(c.Commits) > 0 {
		b.WriteString("\n### Commits\n\n| Commit | Repository | Author | Evidence | Verdict | Reason | Frameworks | Agent | Requested by | Detail |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, cm := range c.Commits {
			verdict := cm.Verdict
			switch {
			case verdict == "":
				verdict = "attributed"
			case cm.Mine:
				verdict += " (mine)"
			}
			sha := cm.Commit
			if len(sha) > 12 {
				sha = sha[:12]
			}
			fmt.Fprintf(b, "| `%s` | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", sha, cell(cm.Repo), cell(cm.Author), cm.Evidence, verdict, cm.Reason, frameworksCell(cm.Frameworks), cell(cm.CatalogAgent), cell(cm.Requester), cell(cm.Detail))
		}
		if c.CommitsMore > 0 {
			fmt.Fprintf(b, "\n%d more commits are not listed.\n", c.CommitsMore)
		}
	}
	if len(c.Repos) > 0 {
		b.WriteString("\n### Repositories\n\n| Repository | Sessions | Commits | Verified | Other owner | Claim invalid | Untagged | Agents |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, cr := range c.Repos {
			fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %s |\n", cell(cr.Repo), cr.Sessions, cr.Commits, cr.Verified, cr.OtherOwner, cr.ClaimInvalid, cr.Untagged, cell(strings.Join(cr.Agents, ", ")))
		}
	}
	if len(c.Findings) > 0 {
		b.WriteString("\n### Cloud agent findings\n\n| Finding | Session | Commit | Actor | Repository | Frameworks | Detail |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, f := range c.Findings {
			commit := f.Commit
			if len(commit) > 12 {
				commit = commit[:12]
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s |\n", f.Finding, cell(f.Session), commit, cell(f.Actor), cell(f.Repo), frameworksCell(f.Frameworks), cell(f.Detail))
		}
	}
	if len(c.NoIdentity) > 0 {
		fmt.Fprintf(b, "\nNo identity documented by their vendors, so their work cannot be told from their user's: %s.\n", strings.Join(c.NoIdentity, ", "))
	}
	for _, note := range c.Notes {
		fmt.Fprintf(b, "\n%s\n", oneLine(note))
	}
}
