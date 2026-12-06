package tag

import (
	"fmt"
	"regexp"
	"strings"
)

// The kinds of a cloud identity entry (the identities claim) and of a
// requester entry. A cloud agent does not run on an endpoint: it is a GitHub
// App, a bot account or the agent actor of GitHub's audit log, and the claim
// names it the way the audit log and the commits do.
const (
	// IdentityGitHubApp names a GitHub App by its slug: its audit log actor
	// and commit author is "<slug>[bot]".
	IdentityGitHubApp = "github-app"
	// IdentityGitHubBot names a bot account by its login, "<name>[bot]".
	IdentityGitHubBot = "github-bot"
	// IdentityGitHubActorAgent names the agent actor of the audit log, the
	// value of "actor" on an event whose actor_is_agent is true ("Copilot").
	IdentityGitHubActorAgent = "github-actor-agent"
	// IdentityGitEmail names an agent by the address its commits carry as
	// author, for a cloud agent that commits under an address of its own
	// ("cursoragent@cursor.com") instead of a GitHub account. Git does not
	// authenticate an address: see docs/cloud-agents.md.
	IdentityGitEmail = "git-email"
	// RequesterGitHubUser names the person who asked the agent to act: the
	// "user" of an agent event of the audit log.
	RequesterGitHubUser = "github-user"
)

var (
	appSlugPattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$`)
	botLoginPattern  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,98}[A-Za-z0-9])?\[bot\]$`)
	actorNamePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,98}[A-Za-z0-9])?(?:\[bot\])?$`)
	emailPattern     = regexp.MustCompile(`^[^\s@*?<>]+@[^\s@*?<>]+\.[^\s@*?<>]+$`)
	userLoginPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,98}[A-Za-z0-9])?$`)
	repoOwnerPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,98}[A-Za-z0-9])?$`)
	repoNamePattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// SplitEntry cuts an identities or requesters entry into its kind and value.
func SplitEntry(entry string) (kind, value string) {
	kind, value, _ = strings.Cut(entry, ":")
	return kind, value
}

// KnownIdentityKind reports whether kind is an identities kind this version
// matches. A tag may carry a kind it does not know (it never matches, so it
// can only make the tag stricter); 'agent-tag issue' refuses to sign one.
func KnownIdentityKind(kind string) bool {
	switch kind {
	case IdentityGitHubApp, IdentityGitHubBot, IdentityGitHubActorAgent, IdentityGitEmail:
		return true
	}
	return false
}

// KnownRequesterKind reports whether kind is a requesters kind this version
// matches.
func KnownRequesterKind(kind string) bool { return kind == RequesterGitHubUser }

// hasWildcard reports whether s uses a glob character. Only a repos entry may
// (its name "*"): a wildcard in an identity or a requester would let one tag
// vouch for every agent or every person.
func hasWildcard(s string) bool { return strings.ContainsAny(s, "*?") }

// checkIdentities validates the identities claim: each entry is
// "<kind>:<value>", the value of a kind this version knows has the shape of
// that kind, and no entry has a wildcard.
func checkIdentities(entries []string) error {
	if err := checkBindings("identities", entries, bindingPattern, maxBindings); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, e := range entries {
		kind, v := SplitEntry(e)
		if hasWildcard(e) {
			return fmt.Errorf("%w: identities entry %q has a wildcard; only a repos entry may end in /*", ErrMalformed, e)
		}
		var re *regexp.Regexp
		switch kind {
		case IdentityGitHubApp:
			re = appSlugPattern
		case IdentityGitHubBot:
			re = botLoginPattern
		case IdentityGitHubActorAgent:
			re = actorNamePattern
		case IdentityGitEmail:
			re = emailPattern
		}
		if re != nil && !re.MatchString(v) {
			return fmt.Errorf("%w: identities entry %q: %q is not the shape of a %s", ErrMalformed, e, v, kind)
		}
		k := strings.ToLower(e)
		if seen[k] {
			return fmt.Errorf("%w: identities entry %q is listed twice", ErrMalformed, e)
		}
		seen[k] = true
	}
	return nil
}

// checkRequesters validates the requesters claim like checkIdentities does
// the identities.
func checkRequesters(entries []string) error {
	if err := checkBindings("requesters", entries, bindingPattern, maxBindings); err != nil {
		return err
	}
	for _, e := range entries {
		kind, v := SplitEntry(e)
		if hasWildcard(e) {
			return fmt.Errorf("%w: requesters entry %q has a wildcard; name each person", ErrMalformed, e)
		}
		if kind == RequesterGitHubUser && !userLoginPattern.MatchString(v) {
			return fmt.Errorf("%w: requesters entry %q: %q is not the shape of a GitHub login", ErrMalformed, e, v)
		}
	}
	return nil
}

// checkRepos validates the repos claim: "owner/name", or "owner/*" for every
// repository of an owner. A wildcard anywhere else (an owner, a part of a
// name) is refused, so that no entry names the repositories of everyone.
func checkRepos(entries []string) error {
	if len(entries) > maxBindings {
		return fmt.Errorf("%w: too many repos entries", ErrMalformed)
	}
	for _, e := range entries {
		if err := checkText("repos entry", e, 1, maxBinding); err != nil {
			return err
		}
		owner, name, ok := strings.Cut(e, "/")
		switch {
		case !ok || !repoOwnerPattern.MatchString(owner):
			return fmt.Errorf("%w: repos entry %q: want owner/name or owner/* (a literal owner)", ErrMalformed, e)
		case name != "*" && (hasWildcard(name) || !repoNamePattern.MatchString(name)):
			return fmt.Errorf("%w: repos entry %q: the name is a literal repository name, or exactly *", ErrMalformed, e)
		}
	}
	return nil
}

// checkCloud validates the three claims together: repos and requesters narrow
// identities, so they mean nothing without it.
func (p *Payload) checkCloud() error {
	if err := checkIdentities(p.Identities); err != nil {
		return err
	}
	if err := checkRepos(p.Repos); err != nil {
		return err
	}
	if err := checkRequesters(p.Requesters); err != nil {
		return err
	}
	if len(p.Identities) == 0 && (len(p.Repos) > 0 || len(p.Requesters) > 0) {
		return fmt.Errorf("%w: repos and requesters narrow the identities claim, and the tag has none", ErrMalformed)
	}
	return nil
}

// HasCloudClaims reports whether the tag binds cloud identities.
func (p *Payload) HasCloudClaims() bool { return len(p.Identities) > 0 }

// CheckIssuable is the extra check 'agent-tag issue' makes before it signs a
// cloud claim: it refuses the entry kinds this version does not know, which a
// verifier would accept but never match.
func (p *Payload) CheckIssuable() error {
	for _, e := range p.Identities {
		if kind, _ := SplitEntry(e); !KnownIdentityKind(kind) {
			return fmt.Errorf("identities entry %q: the kind must be %s, %s, %s or %s", e, IdentityGitHubApp, IdentityGitHubBot, IdentityGitHubActorAgent, IdentityGitEmail)
		}
	}
	for _, e := range p.Requesters {
		if kind, _ := SplitEntry(e); !KnownRequesterKind(kind) {
			return fmt.Errorf("requesters entry %q: the kind must be %s", e, RequesterGitHubUser)
		}
	}
	return nil
}
