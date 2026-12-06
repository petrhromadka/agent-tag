package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// buildCloud merges the cloud sections of the reconcile reports: the sessions
// of cloud agents that the audit log of a GitHub organisation and the commits
// of a repository show, and the verdicts the reconciler gave them.
func (r *Report) buildCloud(reports []*reconcile.Report) {
	var clouds []*reconcile.Cloud
	for _, rep := range reports {
		if rep.Cloud != nil {
			clouds = append(clouds, rep.Cloud)
		}
	}
	r.Cloud = reconcile.MergeCloud(clouds...)
	if r.Cloud == nil {
		return
	}
	d := framework.Default()
	for i := range r.Cloud.Sessions {
		if s := &r.Cloud.Sessions[i]; s.Frameworks == nil {
			s.Frameworks = refsOf(d.Verdict(s.Verdict, s.Reason))
		}
	}
}

func refsOf(r framework.Refs) *framework.Refs {
	if r.IsZero() {
		return nil
	}
	return &r
}

// cloudAttention is the number of cloud agent sessions that need a look.
func (r *Report) cloudAttention() int {
	if r.Cloud == nil {
		return 0
	}
	n := r.Cloud.Counts
	return n.ClaimInvalid + n.Untagged + n.OtherOwner
}

// cloudActions adds the entries of the "what to do" list that the cloud
// agents call for.
func (r *Report) cloudActions(add func(sev, count int, title, detail, command string)) {
	c := r.Cloud
	if c == nil {
		return
	}
	byReason := map[string][]reconcile.CloudSession{}
	var untagged, other []reconcile.CloudSession
	workflow := 0
	for _, s := range c.Sessions {
		switch s.Verdict {
		case reconcile.ClaimInvalid:
			byReason[s.Reason] = append(byReason[s.Reason], s)
		case reconcile.Untagged:
			untagged = append(untagged, s)
		case reconcile.OtherOwner:
			other = append(other, s)
		}
		if s.WorkflowWrite {
			workflow++
		}
	}
	reasons := make([]string, 0, len(byReason))
	for k := range byReason {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)
	for _, k := range reasons {
		ss := byReason[k]
		where := cloudRepos(ss)
		switch k {
		case reconcile.ReasonBinding + "repo":
			add(2, len(ss), fmt.Sprintf("%s of cloud agents worked outside the repositories their tag allows%s", sessionCount(len(ss)), where),
				"The tag names the agent, and the session is in a repository its repos claim does not list: an agent identity used where its owner did not allow it. Find who enabled it there, and remove it, or issue a tag that lists the repository.",
				"agent-tag issue --agent <name> --cloud-identity <identity> --repo <owner>/<name>")
		case reconcile.ReasonBinding + "requester":
			add(2, len(ss), fmt.Sprintf("%s of cloud agents were asked by people their tag does not allow%s", sessionCount(len(ss)), where),
				"The agent's authority was used on behalf of someone its tag does not name. Check who may start the agent in these repositories.", "")
		case reconcile.ReasonTrailerOnly:
			add(3, len(ss), fmt.Sprintf("%s name a tagged cloud agent in a commit trailer only%s", sessionCount(len(ss)), where),
				"A person wrote the agent's trailer under their own name. Anyone can: nothing verifies it, so it is a claim, not the agent's work. Compare with the audit log of the session.", "")
		case reconcile.ReasonRevoked, reconcile.ReasonExpired, reconcile.ReasonNotYetValid:
			add(3, len(ss), fmt.Sprintf("%s of cloud agents under a tag that was not valid then%s", sessionCount(len(ss)), where),
				"The tag that names the agent had expired, was not yet valid or had been revoked when the session happened. Issue a fresh tag if the agent is still wanted, or disable it.",
				"agent-tag issue --agent <name> --cloud-identity <identity> --ttl 30d")
		default:
			add(3, len(ss), fmt.Sprintf("%s of cloud agents whose tag claim does not hold%s", sessionCount(len(ss)), where), "See the reasons in the table of cloud agents.", "")
		}
	}
	if n := len(untagged); n > 0 {
		add(4, n, fmt.Sprintf("%s of cloud agents that no tag names%s", sessionCount(n), cloudRepos(untagged)),
			"The audit log or the commits show an agent at work and no tag you trust vouches for its identity. Tag it with the identity, repositories and people you allow, or disable it in the organisation.",
			"agent-tag issue --agent <name> --cloud-identity <identity> --repo <owner>/*")
	}
	if workflow > 0 {
		add(3, workflow, sessionCount(workflow)+" of cloud agents with a token that can write workflow files",
			"An agent that can change the CI that is supposed to check its work can approve its own changes. Remove the workflow permission, or protect the workflows with a ruleset.", "")
	}
	if n := len(other); n > 0 {
		add(5, n, fmt.Sprintf("%s of cloud agents under a valid tag of another owner%s", sessionCount(n), cloudRepos(other)),
			"The tags verify, but they are not yours. Check that you meant to trust that owner.", "agent-tag list --tags")
	}
}

func sessionCount(n int) string {
	if n == 1 {
		return "1 session"
	}
	return fmt.Sprintf("%d sessions", n)
}

// cloudRepos names where the sessions worked: " in a/b, c/d and 2 more
// repositories", or "".
func cloudRepos(ss []reconcile.CloudSession) string {
	set := map[string]bool{}
	for _, s := range ss {
		for _, repo := range s.Repos {
			set[repo] = true
		}
	}
	repos := sortedKeys(set)
	switch {
	case len(repos) == 0:
		return ""
	case len(repos) > 3:
		return fmt.Sprintf(" in %s and %d more repositories", strings.Join(repos[:3], ", "), len(repos)-3)
	}
	return " in " + strings.Join(repos, ", ")
}

// cloudFrameworks counts the framework ids of the cloud sessions and findings
// the way buildFrameworks counts those of agents and findings.
func (r *Report) cloudFrameworks(agents, findings map[string]int) {
	c := r.Cloud
	if c == nil {
		return
	}
	for _, s := range c.Sessions {
		if s.Frameworks != nil {
			for _, id := range s.Frameworks.IDs() {
				agents[id]++
			}
		}
	}
	for _, f := range c.Findings {
		if f.Frameworks != nil {
			for _, id := range f.Frameworks.IDs() {
				findings[id]++
			}
		}
	}
}

func (r *Report) htmlCloud(b *strings.Builder) {
	c := r.Cloud
	if c == nil {
		return
	}
	n := c.Counts
	b.WriteString("<section id=\"cloud\" aria-labelledby=\"h-cloud\">\n<h2 id=\"h-cloud\">Cloud agents</h2>\n")
	b.WriteString("<p class=\"sub\">Agents that run on a vendor's servers leave no process on an endpoint. Their sessions are read from the audit log of the GitHub organisation and from the commits of a repository, and a tag binds each one by the identity it names, the repositories it allows and the people who may ask it. <code>docs/cloud-agents.md</code> says what the evidence is worth.</p>\n")
	fmt.Fprintf(b, "<ul class=\"stats\"><li><span class=\"n\">%d</span><span class=\"l\">sessions</span></li><li><span class=\"n\">%d</span><span class=\"l\">repositories</span></li><li><span class=\"n\">%d</span><span class=\"l\">verified</span></li><li><span class=\"n\">%d</span><span class=\"l\">other owner</span></li><li><span class=\"n\">%d</span><span class=\"l\">claim invalid</span></li><li><span class=\"n\">%d</span><span class=\"l\">untagged</span></li>",
		n.Sessions, n.Repos, n.Verified, n.OtherOwner, n.ClaimInvalid, n.Untagged)
	if n.Commits > 0 {
		fmt.Fprintf(b, "<li><span class=\"n\">%d</span><span class=\"l\">commits of agents</span></li>", n.Commits)
	}
	b.WriteString("</ul>\n")
	if len(c.Sessions) > 0 {
		b.WriteString("<div class=\"scroll\"><table class=\"compact tcalls cloud\">\n<thead><tr><th scope=\"col\">Agent</th><th scope=\"col\">Verdict</th><th scope=\"col\">Repositories</th><th scope=\"col\">Requested by</th><th scope=\"col\">Evidence</th><th scope=\"col\" class=\"num\">Events</th><th scope=\"col\">Owner</th><th scope=\"col\">Session</th></tr></thead>\n<tbody>\n")
		for i, s := range c.Sessions {
			if i == maxListed {
				fmt.Fprintf(b, "<tr><td colspan=\"8\" class=\"more\">and %d more</td></tr>\n", len(c.Sessions)-maxListed)
				break
			}
			verdict := esc(s.Verdict)
			reason := ""
			if s.Reason != "" {
				reason = "<span class=\"reason\">" + esc(s.Reason) + "</span>"
			}
			mine := ""
			if s.Mine {
				mine = " <span class=\"mine\">mine</span>"
			}
			detail := ""
			if s.Detail != "" {
				detail = esc(sentence(s.Detail))
			}
			detail += fwInline(s.Frameworks)
			id := nz(s.Session, "none")
			short := id
			if len(short) > 13 {
				short = short[:8] + "…" + short[len(short)-4:]
			}
			fmt.Fprintf(b, "<tr><td class=\"t-agent\">%s</td><td class=\"t-verdict\"><span class=\"badge %s\">%s</span>%s</td><td class=\"t-host\">%s</td><td class=\"t-req\">%s</td><td class=\"t-ev nowrap\">%s</td><td class=\"num t-n\" data-label=\"events\">%d</td><td class=\"t-owner\">%s%s</td><td class=\"t-time nowrap\"><code title=\"%s\">%s</code></td></tr>\n",
				esc(nz(s.Actor, "unknown agent")), verdictClass(s.Verdict), verdict, reason,
				esc(nz(strings.Join(s.Repos, ", "), "no repository named")), esc(nz(strings.Join(trimPrefixes(s.Requesters, "github-user:"), ", "), "-")),
				esc(s.Evidence), s.Events+s.Commits, esc(nz(s.Owner, "-")), mine, esc(id), esc(short))
			if detail != "" {
				fmt.Fprintf(b, "<tr class=\"t-detail\"><td colspan=\"8\">%s</td></tr>\n", detail)
			}
		}
		b.WriteString("</tbody></table></div>\n")
	}
	if len(c.Repos) > 0 {
		b.WriteString("<h3>Repositories</h3>\n<div class=\"scroll\"><table class=\"compact tcalls cloud-repos\">\n<thead><tr><th scope=\"col\">Repository</th><th scope=\"col\" class=\"num\">Sessions</th><th scope=\"col\" class=\"num\">Commits</th><th scope=\"col\" class=\"num\">Verified</th><th scope=\"col\" class=\"num\">Other owner</th><th scope=\"col\" class=\"num\">Claim invalid</th><th scope=\"col\" class=\"num\">Untagged</th><th scope=\"col\">Agents</th></tr></thead>\n<tbody>\n")
		for i, cr := range c.Repos {
			if i == maxListed {
				fmt.Fprintf(b, "<tr><td colspan=\"8\" class=\"more\">and %d more</td></tr>\n", len(c.Repos)-maxListed)
				break
			}
			fmt.Fprintf(b, "<tr><td class=\"t-agent nowrap\">%s</td><td class=\"num t-n\" data-label=\"sessions\">%d</td><td class=\"num t-n\" data-label=\"commits\">%d</td><td class=\"num t-n g-verified-c\" data-label=\"verified\">%s</td><td class=\"num t-n g-other-c\" data-label=\"other owner\">%s</td><td class=\"num t-n g-invalid-c\" data-label=\"claim invalid\">%s</td><td class=\"num t-n g-untagged-c\" data-label=\"untagged\">%s</td><td class=\"t-tools\">%s</td></tr>\n",
				esc(cr.Repo), cr.Sessions, cr.Commits, esc(dash(cr.Verified)), esc(dash(cr.OtherOwner)), esc(dash(cr.ClaimInvalid)), esc(dash(cr.Untagged)), esc(strings.Join(cr.Agents, ", ")))
		}
		b.WriteString("</tbody></table></div>\n")
	}
	if len(c.Commits) > 0 {
		b.WriteString("<h3>Commits of agents</h3>\n<div class=\"scroll\"><table class=\"compact tcalls cloud-commits\">\n<thead><tr><th scope=\"col\">Agent</th><th scope=\"col\">Verdict</th><th scope=\"col\">Repository</th><th scope=\"col\">Evidence</th><th scope=\"col\">Commit</th><th scope=\"col\">Subject</th></tr></thead>\n<tbody>\n")
		for i, cm := range c.Commits {
			if i == maxListed {
				fmt.Fprintf(b, "<tr><td colspan=\"6\" class=\"more\">and %d more</td></tr>\n", len(c.Commits)-maxListed+c.CommitsMore)
				break
			}
			verdict, class := "attributed", "g-other"
			if cm.Verdict != "" {
				verdict, class = cm.Verdict, verdictClass(cm.Verdict)
			}
			reason := ""
			if cm.Reason != "" {
				reason = "<span class=\"reason\">" + esc(cm.Reason) + "</span>"
			}
			verdict = esc(verdict)
			sha := cm.Commit
			if len(sha) > 12 {
				sha = sha[:12]
			}
			fmt.Fprintf(b, "<tr><td class=\"t-agent\">%s</td><td class=\"t-verdict\"><span class=\"badge %s\">%s</span>%s</td><td class=\"t-host\">%s</td><td class=\"t-ev nowrap\">%s</td><td class=\"t-time\"><code>%s</code></td><td class=\"t-tools\">%s</td></tr>\n",
				esc(nz(cm.Actor, cm.Author)), class, verdict, reason, esc(nz(cm.Repo, "-")), esc(cm.Evidence), esc(sha), esc(cm.Subject))
		}
		b.WriteString("</tbody></table></div>\n")
	}
	if len(c.Findings) > 0 {
		b.WriteString("<h3>Findings</h3>\n<ul class=\"findings\">\n")
		for _, f := range c.Findings {
			class := "g-untagged"
			if f.Finding == reconcile.FindingCloudWorkflowWrite {
				class = "g-invalid"
			}
			who := nz(f.Session, shortID(f.Commit))
			fmt.Fprintf(b, "<li><span class=\"badge %s\">%s</span> <code>%s</code> %s: %s%s</li>\n", class, esc(f.Finding), esc(who), esc(f.Actor), esc(sentence(f.Detail)), fwInline(f.Frameworks))
		}
		b.WriteString("</ul>\n")
	}
	if len(c.NoIdentity) > 0 {
		fmt.Fprintf(b, "<p class=\"verdict-line\">No identity documented by their vendors, so their work cannot be told from their user's own: %s.</p>\n", esc(strings.Join(c.NoIdentity, ", ")))
	}
	for _, note := range c.Notes {
		fmt.Fprintf(b, "<p class=\"empty-note\">%s</p>\n", esc(note))
	}
	b.WriteString("</section>\n")
}

func trimPrefixes(in []string, prefix string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.TrimPrefix(s, prefix)
	}
	return out
}

func (r *Report) mdCloud(b *strings.Builder) {
	c := r.Cloud
	if c == nil {
		return
	}
	n := c.Counts
	b.WriteString("## Cloud agents\n\n")
	fmt.Fprintf(b, "%d session%s in %d repositor%s: %d verified, %d other owner, %d claim invalid, %d untagged.", n.Sessions, plural(n.Sessions, "", "s"), n.Repos, plural(n.Repos, "y", "ies"),
		n.Verified, n.OtherOwner, n.ClaimInvalid, n.Untagged)
	if n.Commits > 0 {
		fmt.Fprintf(b, " %d commit%s of agents: %d verified, %d other owner, %d claim invalid, %d untagged, %d attributed only.", n.Commits, plural(n.Commits, "", "s"),
			n.CommitsVerified, n.CommitsOther, n.CommitsInvalid, n.CommitsUntagged, n.Attributed)
	}
	b.WriteString(" Agents that run on a vendor's servers leave no process on an endpoint: these verdicts come from the audit log of the GitHub organisation and from commits (`docs/cloud-agents.md`).\n\n")
	if len(c.Sessions) > 0 {
		b.WriteString("| Agent | Verdict | Reason | Repositories | Requested by | Evidence | Events | Owner | Session | Frameworks |\n| --- | --- | --- | --- | --- | --- | ---: | --- | --- | --- |\n")
		for i, s := range c.Sessions {
			if i == maxListed {
				fmt.Fprintf(b, "\nand %d more sessions.\n", len(c.Sessions)-maxListed)
				break
			}
			verdict := s.Verdict
			if s.Mine {
				verdict += " (mine)"
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %d | %s | `%s` | %s |\n", mdText(nz(s.Actor, "unknown agent")), mdText(verdict), mdText(s.Reason),
				mdText(strings.Join(s.Repos, ", ")), mdText(strings.Join(trimPrefixes(s.Requesters, "github-user:"), ", ")), mdText(s.Evidence), s.Events+s.Commits,
				mdText(nz(s.Owner, "-")), mdCode(nz(s.Session, "none")), mdFrameworks(s.Frameworks))
		}
		b.WriteString("\n")
	}
	if len(c.Repos) > 0 {
		b.WriteString("| Repository | Sessions | Commits | Verified | Other owner | Claim invalid | Untagged | Agents |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n")
		for i, cr := range c.Repos {
			if i == maxListed {
				fmt.Fprintf(b, "\nand %d more repositories.\n", len(c.Repos)-maxListed)
				break
			}
			fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d | %s |\n", mdText(cr.Repo), cr.Sessions, cr.Commits, cr.Verified, cr.OtherOwner, cr.ClaimInvalid, cr.Untagged, mdText(strings.Join(cr.Agents, ", ")))
		}
		b.WriteString("\n")
	}
	if len(c.Findings) > 0 {
		b.WriteString("Findings:\n\n")
		for _, f := range c.Findings {
			fmt.Fprintf(b, "- **%s** `%s` %s: %s\n", mdText(f.Finding), mdCode(nz(f.Session, shortID(f.Commit))), mdText(f.Actor), mdText(sentence(f.Detail)))
		}
		b.WriteString("\n")
	}
	if len(c.NoIdentity) > 0 {
		fmt.Fprintf(b, "No identity documented by their vendors, so their work cannot be told from their user's own: %s.\n\n", mdText(strings.Join(c.NoIdentity, ", ")))
	}
	for _, note := range c.Notes {
		fmt.Fprintf(b, "%s\n\n", mdText(note))
	}
}
