package binding

import (
	"fmt"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Kinds of a cloud binding that is not satisfied (the part after
// "binding-mismatch:" in a reconcile reason).
const (
	CloudRepo      = "repo"
	CloudRequester = "requester"
)

// CloudFacts are what a cloud agent session of GitHub's audit log or of a
// repository's commits shows: the identities the actor goes by, the
// repositories it worked in and the people who asked it to.
type CloudFacts struct {
	// Identities are the entries the actor can be named by, as the identities
	// claim writes them: an actor "octo-agent[bot]" is both
	// "github-bot:octo-agent[bot]" and "github-app:octo-agent"; an agent
	// actor "Copilot" is "github-actor-agent:Copilot".
	Identities []string
	// Repos are the repositories, "owner/name", of every event of the
	// session.
	Repos []string
	// Requesters are the people who asked the agent, "github-user:<login>".
	Requesters []string
	// RequesterKnown is false when the session names nobody who asked.
	RequesterKnown bool
}

// BotIdentities returns the identities claim entries an actor login stands
// for. A bot login "name[bot]" is the bot account and, by GitHub's naming of
// Apps, the App "name"; any other login is the agent actor of that name.
func BotIdentities(actor string) []string {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return nil
	}
	if slug, ok := strings.CutSuffix(actor, "[bot]"); ok {
		return []string{tag.IdentityGitHubBot + ":" + actor, tag.IdentityGitHubApp + ":" + strings.ToLower(slug)}
	}
	return []string{tag.IdentityGitHubActorAgent + ":" + actor}
}

// NamesIdentity reports whether the tag's identities claim names the actor
// the facts describe. Names compare without regard to case, as GitHub's do.
func NamesIdentity(t *tag.Tag, identities []string) bool {
	for _, e := range t.Identities {
		for _, id := range identities {
			if strings.EqualFold(e, id) {
				return true
			}
		}
	}
	return false
}

// RepoMatches reports whether a repos entry allows a repository: "owner/name"
// the repository itself, "owner/*" every repository of the owner.
func RepoMatches(entry, repo string) bool {
	eo, en, ok := strings.Cut(entry, "/")
	ro, rn, ok2 := strings.Cut(repo, "/")
	if !ok || !ok2 || !strings.EqualFold(eo, ro) {
		return false
	}
	return en == "*" || strings.EqualFold(en, rn)
}

// CheckCloud checks the bindings of a tag that names the actor: the
// repositories and the requesters. It returns the kind of the first binding
// that is not satisfied (CloudRepo or CloudRequester) and why, or "". A tag
// without a repos claim allows every repository, and one without a requesters
// claim every requester; a session that names nobody who asked cannot satisfy
// a requesters claim.
func CheckCloud(t *tag.Tag, f CloudFacts) (kind, why string) {
	if len(t.Repos) > 0 {
		for _, r := range f.Repos {
			if !matchAny(t.Repos, func(e string) bool { return RepoMatches(e, r) }) {
				return CloudRepo, fmt.Sprintf("the session worked in %s; the tag allows %s", r, strings.Join(t.Repos, "; "))
			}
		}
		if len(f.Repos) == 0 {
			return CloudRepo, "the session names no repository; the tag allows " + strings.Join(t.Repos, "; ")
		}
	}
	if len(t.Requesters) > 0 {
		if !f.RequesterKnown || len(f.Requesters) == 0 {
			return CloudRequester, "the session names nobody who asked the agent; the tag allows " + strings.Join(t.Requesters, "; ")
		}
		for _, r := range f.Requesters {
			if !matchAny(t.Requesters, func(e string) bool { return strings.EqualFold(e, r) }) {
				return CloudRequester, fmt.Sprintf("the agent was asked by %s; the tag allows %s", r, strings.Join(t.Requesters, "; "))
			}
		}
	}
	return "", ""
}
