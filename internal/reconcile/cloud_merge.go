package reconcile

import (
	"sort"
	"strings"
)

// MergeCloud joins the cloud sections of several reports into one, for the
// report and the fleet view. A session that two reports both name is listed
// once, with the worse verdict (a claim that fails over a verified one: one
// of the two inputs saw something the other did not). The counts are
// recomputed from the merged lists.
func MergeCloud(clouds ...*Cloud) *Cloud {
	var in []*Cloud
	for _, c := range clouds {
		if c != nil {
			in = append(in, c)
		}
	}
	if len(in) == 0 {
		return nil
	}
	out := &Cloud{Sessions: []CloudSession{}, Repos: []CloudRepo{}}
	sessions := map[string]int{}
	commits := map[string]bool{}
	notes := map[string]bool{}
	noID := map[string]bool{}
	for _, c := range in {
		out.Counts.Events += c.Counts.Events
		out.Counts.Ignored += c.Counts.Ignored
		out.CommitsMore += c.CommitsMore
		for _, s := range c.Sessions {
			key := "id:" + s.Session
			if s.Session == "" {
				key = "none:" + strings.ToLower(s.Actor+"|"+strings.Join(s.Repos, ",")+"|"+strings.Join(s.Requesters, ",")+"|"+s.First)
			}
			if i, ok := sessions[key]; ok {
				if cloudVerdictRank[s.Verdict] < cloudVerdictRank[out.Sessions[i].Verdict] {
					out.Sessions[i] = s
				}
				continue
			}
			sessions[key] = len(out.Sessions)
			out.Sessions = append(out.Sessions, s)
		}
		for _, cm := range c.Commits {
			key := cm.Repo + "\x00" + cm.Commit
			if !commits[key] {
				commits[key] = true
				out.Commits = append(out.Commits, cm)
			}
		}
		for _, n := range c.NoIdentity {
			if !noID[n] {
				noID[n] = true
				out.NoIdentity = append(out.NoIdentity, n)
			}
		}
		for _, n := range c.Notes {
			if !notes[n] {
				notes[n] = true
				out.Notes = append(out.Notes, n)
			}
		}
	}
	out.recount()
	return out
}

// recount recomputes the counts, the repositories and the findings of the
// section from its sessions and commits.
func (c *Cloud) recount() {
	ev, ign, more := c.Counts.Events, c.Counts.Ignored, c.CommitsMore
	c.Counts = CloudCounts{Events: ev, Ignored: ign}
	c.Repos, c.Findings = []CloudRepo{}, nil
	sortCloud(c)
	repos := map[string]*CloudRepo{}
	agents := map[string]map[string]bool{}
	touch := func(repo, actor string) *CloudRepo {
		if repo == "" {
			repo = "(unknown)"
		}
		cr := repos[repo]
		if cr == nil {
			cr = &CloudRepo{Repo: repo, Agents: []string{}}
			repos[repo] = cr
			agents[repo] = map[string]bool{}
		}
		if actor != "" && !agents[repo][actor] {
			agents[repo][actor] = true
			cr.Agents = append(cr.Agents, actor)
		}
		return cr
	}
	tally := func(v string, verified, other, invalid, untagged *int) {
		switch v {
		case Verified:
			*verified++
		case OtherOwner:
			*other++
		case ClaimInvalid:
			*invalid++
		case Untagged:
			*untagged++
		}
	}
	n := &c.Counts
	for _, s := range c.Sessions {
		n.Sessions++
		tally(s.Verdict, &n.Verified, &n.OtherOwner, &n.ClaimInvalid, &n.Untagged)
		if s.Verdict == Verified && s.Mine {
			n.Mine++
		}
		for _, repo := range orRepos(s.Repos) {
			cr := touch(repo, s.Actor)
			cr.Sessions++
			tally(s.Verdict, &cr.Verified, &cr.OtherOwner, &cr.ClaimInvalid, &cr.Untagged)
		}
	}
	for _, cm := range c.Commits {
		n.Commits++
		touch(cm.Repo, cm.Actor).Commits++
		if cm.Verdict == "" {
			n.Attributed++
			continue
		}
		tally(cm.Verdict, &n.CommitsVerified, &n.CommitsOther, &n.CommitsInvalid, &n.CommitsUntagged)
	}
	n.Commits += more
	for _, cr := range repos {
		sort.Strings(cr.Agents)
		c.Repos = append(c.Repos, *cr)
	}
	sort.Slice(c.Repos, func(i, j int) bool {
		a, b := &c.Repos[i], &c.Repos[j]
		if ai, bi := a.ClaimInvalid+a.Untagged, b.ClaimInvalid+b.Untagged; ai != bi {
			return ai > bi
		}
		return a.Repo < b.Repo
	})
	n.Repos = len(repos)
	if len(c.Repos) > maxCloudRepos {
		c.Repos = c.Repos[:maxCloudRepos]
	}
	for _, s := range c.Sessions {
		for _, f := range s.Findings {
			c.Findings = append(c.Findings, sessionFinding(f, s))
		}
	}
	for _, cm := range c.Commits {
		for _, f := range cm.Findings {
			c.Findings = append(c.Findings, CloudFinding{Finding: f, Commit: cm.Commit, Actor: cm.Actor, Repo: cm.Repo, Verdict: cm.Verdict,
				Detail: cm.Detail, Frameworks: findingRefs(f)})
		}
	}
	n.Findings = len(c.Findings)
	sortCloud(c)
	if len(c.Commits) > maxCloudCommits {
		c.CommitsMore = more + len(c.Commits) - maxCloudCommits
		c.Commits = c.Commits[:maxCloudCommits]
	}
}
