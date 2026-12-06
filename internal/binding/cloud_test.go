package binding_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

func TestBotIdentities(t *testing.T) {
	for actor, want := range map[string][]string{
		"Copilot":             {"github-actor-agent:Copilot"},
		"release-bot[bot]":    {"github-bot:release-bot[bot]", "github-app:release-bot"},
		"Release-Bot[bot]":    {"github-bot:Release-Bot[bot]", "github-app:release-bot"},
		"":                    nil,
		"  triage-agent[bot]": {"github-bot:triage-agent[bot]", "github-app:triage-agent"},
	} {
		if got := binding.BotIdentities(actor); !slices.Equal(got, want) {
			t.Errorf("BotIdentities(%q) = %v, want %v", actor, got, want)
		}
	}
}

func TestRepoMatches(t *testing.T) {
	for _, c := range []struct {
		entry, repo string
		want        bool
	}{
		{"acme/web", "acme/web", true},
		{"acme/web", "ACME/Web", true},
		{"acme/*", "acme/anything", true},
		{"acme/*", "other/web", false},
		{"acme/web", "acme/web2", false},
		{"acme/web", "acme", false},
		{"acme", "acme/web", false},
		{"acme/*", "acme-evil/web", false},
	} {
		if got := binding.RepoMatches(c.entry, c.repo); got != c.want {
			t.Errorf("RepoMatches(%q, %q) = %v, want %v", c.entry, c.repo, got, c.want)
		}
	}
}

// The bindings of a tag that names the agent: the repositories, then the
// people who asked. A tag without a claim allows everything; a requesters
// claim cannot be satisfied by a session that names nobody.
func TestCheckCloud(t *testing.T) {
	mk := func(repos, requesters []string) *tag.Tag {
		return &tag.Tag{Payload: tag.Payload{Identities: []string{"github-app:a"}, Repos: repos, Requesters: requesters}}
	}
	alice := []string{"github-user:alice"}
	for _, c := range []struct {
		name  string
		t     *tag.Tag
		facts binding.CloudFacts
		kind  string
	}{
		{"no claims allow anything", mk(nil, nil), binding.CloudFacts{Repos: []string{"x/y"}}, ""},
		{"repo inside owner/*", mk([]string{"acme/*"}, nil), binding.CloudFacts{Repos: []string{"acme/web"}}, ""},
		{"repo outside", mk([]string{"acme/*"}, nil), binding.CloudFacts{Repos: []string{"acme/web", "other/site"}}, binding.CloudRepo},
		{"no repository named", mk([]string{"acme/*"}, nil), binding.CloudFacts{}, binding.CloudRepo},
		{"requester allowed", mk(nil, alice), binding.CloudFacts{Requesters: alice, RequesterKnown: true}, ""},
		{"requester not allowed", mk(nil, alice), binding.CloudFacts{Requesters: []string{"github-user:mallory"}, RequesterKnown: true}, binding.CloudRequester},
		{"nobody asked", mk(nil, alice), binding.CloudFacts{RequesterKnown: false}, binding.CloudRequester},
		{"repo is checked before the requester", mk([]string{"acme/web"}, alice), binding.CloudFacts{Repos: []string{"x/y"}, Requesters: []string{"github-user:mallory"}, RequesterKnown: true}, binding.CloudRepo},
	} {
		if kind, why := binding.CheckCloud(c.t, c.facts); kind != c.kind || (kind != "" && why == "") {
			t.Errorf("%s: kind %q (%s), want %q", c.name, kind, why, c.kind)
		}
	}
}

// A tag that allows loopback only is not satisfied by a process that listens elsewhere; any, and a tag
// without the binding, are.
func TestListenCheck(t *testing.T) {
	exposed := []string{"0.0.0.0:11434"}
	for _, c := range []struct {
		listen  string
		exposed []string
		ok      bool
	}{
		{tag.ListenLoopback, exposed, false},
		{tag.ListenLoopback, nil, true},
		{tag.ListenAny, exposed, true},
		{"", exposed, true},
	} {
		err := binding.Check(&tag.Tag{Payload: tag.Payload{Listen: c.listen}}, binding.Facts{Exposed: c.exposed})
		if (err == nil) != c.ok {
			t.Errorf("listen %q with %v: %v", c.listen, c.exposed, err)
		}
		if err != nil && !strings.Contains(err.Error(), "0.0.0.0:11434") {
			t.Errorf("the message omits the address: %v", err)
		}
	}
}
