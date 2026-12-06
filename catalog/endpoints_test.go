package catalog

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// Every entry of endpoints.json names a source, and a source is a URL.
func TestEndpointsEverySourced(t *testing.T) {
	e := DefaultEndpoints()
	if len(e.Endpoints) < 100 {
		t.Fatalf("the endpoint catalog lists %d hosts", len(e.Endpoints))
	}
	for _, ep := range e.Endpoints {
		if !strings.HasPrefix(ep.Source, "https://") {
			t.Errorf("%s: source %q is not a URL", ep.Host, ep.Source)
		}
		if ep.Provider == "" || ep.Confidence == "" || ep.Category == "" {
			t.Errorf("%s: %+v", ep.Host, ep)
		}
		if len(ep.Ranges) > 0 && !strings.HasPrefix(ep.RangesSource, "https://") {
			t.Errorf("%s: ranges without a source", ep.Host)
		}
	}
	for _, v := range e.BaseURLVars {
		if !strings.HasPrefix(v.Source, "https://") {
			t.Errorf("base URL variable %s%s: source %q is not a URL", v.Name, v.Pattern, v.Source)
		}
	}
}

// The parser refuses an entry without a source, a host listed twice and
// members it does not know.
func TestEndpointsParseErrors(t *testing.T) {
	good := `{"host":"api.example.com","provider":"Example","category":"model-provider","shared":false,"confidence":"high","source":"https://example.com/docs"}`
	wrap := func(entries string) string { return `{"v":1,"base_url_vars":[],"endpoints":[` + entries + `]}` }
	for name, c := range map[string]struct{ doc, want string }{
		"no source":    {wrap(strings.Replace(good, `"source":"https://example.com/docs"`, `"source":""`, 1)), "needs a source"},
		"twice":        {wrap(good + "," + good), "listed twice"},
		"bad category": {wrap(strings.Replace(good, "model-provider", "chatbot", 1)), "unknown category"},
		"bad host":     {wrap(strings.Replace(good, "api.example.com", "API.Example.com", 1)), "lower case"},
		"bad range":    {wrap(strings.Replace(good, `"shared"`, `"ranges":["10.0.0.1/8"],"ranges_source":"https://example.com","shared"`, 1)), "host bits"},
		"range source": {wrap(strings.Replace(good, `"shared"`, `"ranges":["10.0.0.0/8"],"shared"`, 1)), "ranges_source"},
		"unknown":      {wrap(strings.Replace(good, `"shared"`, `"colour":"red","shared"`, 1)), "unknown field"},
		"version":      {`{"v":2,"endpoints":[]}`, "version"},
	} {
		if _, err := ParseEndpoints([]byte(c.doc)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, c.want)
		}
	}
	if _, err := ParseEndpoints([]byte(wrap(good))); err != nil {
		t.Errorf("a good catalog: %v", err)
	}
}

func TestEndpointsMatch(t *testing.T) {
	e := DefaultEndpoints()
	for host, want := range map[string]string{
		"api.anthropic.com":                       "api.anthropic.com",
		"API.Anthropic.com.":                      "api.anthropic.com",
		"api.anthropic.com:443":                   "api.anthropic.com",
		"acme-prod.openai.azure.com":              "*.openai.azure.com",
		"bedrock-runtime.eu-west-1.amazonaws.com": "bedrock-runtime.*.amazonaws.com",
		"europe-west4-aiplatform.googleapis.com":  "*-aiplatform.googleapis.com",
		"openrouter.ai":                           "openrouter.ai",
		"huggingface.co":                          "huggingface.co",
		"github.com":                              "",
		"openai.azure.com":                        "", // a "*" stands for at least one character
		"":                                        "",
	} {
		got := ""
		if ep := e.Match(host); ep != nil {
			got = ep.Host
		}
		if got != want {
			t.Errorf("Match(%q) = %q, want %q", host, got, want)
		}
	}
	if ep := e.Match("huggingface.co"); ep == nil || !ep.Shared {
		t.Errorf("huggingface.co: %+v, want a shared host", ep)
	}
}

func TestEndpointsMatchIP(t *testing.T) {
	e := DefaultEndpoints()
	for ip, want := range map[string]string{
		"160.79.104.10":        "api.anthropic.com",
		"160.79.105.255":       "api.anthropic.com",
		"160.79.106.1":         "",
		"153.61.225.7":         "api.anthropic.com",
		"2607:6bc0::7":         "api.anthropic.com",
		"::ffff:160.79.104.10": "api.anthropic.com",
		"8.8.8.8":              "",
	} {
		got := ""
		if ep := e.MatchIP(netip.MustParseAddr(ip)); ep != nil {
			got = ep.Host
		}
		if got != want {
			t.Errorf("MatchIP(%s) = %q, want %q", ip, got, want)
		}
	}
}

func TestEndpointsBaseURLVars(t *testing.T) {
	e := DefaultEndpoints()
	for name, want := range map[string]bool{
		"ANTHROPIC_BASE_URL": true, "OPENAI_BASE_URL": true, "GOOGLE_GEMINI_BASE_URL": true,
		"MISTRAL_API_BASE": true, "LITELLM_API_URL": true, "PATH": false, "HOME": false, "OPENAI_API_KEY": false,
	} {
		if got := e.BaseURLVar(name) != nil; got != want {
			t.Errorf("BaseURLVar(%q) = %v, want %v", name, got, want)
		}
	}
}

// The endpoint catalog lists every host the agent catalog listed before it
// (testdata/llm-domains-v62.txt, the llm_domains of the agents and the
// llm_api_domains of the providers at the time), the generated rules list them
// all, and every host an agent calls has an entry with a source.
func TestEndpointsCoverThePreviousHostLists(t *testing.T) {
	data, err := os.ReadFile("testdata/llm-domains-v62.txt")
	if err != nil {
		t.Fatal(err)
	}
	c, e := Default(), DefaultEndpoints()
	rules := map[string]bool{}
	for _, h := range c.LLMDomains() {
		rules[h] = true
	}
	for _, h := range strings.Fields(string(data)) {
		if _, ok := e.exact[h]; !ok {
			t.Errorf("%s was a model API host of the catalog and has no entry in endpoints.json", h)
		}
		if !rules[h] {
			t.Errorf("%s was a model API host of the catalog and the rules no longer list it", h)
		}
	}
	for _, a := range c.Agents {
		for _, h := range a.LLMDomains {
			if _, ok := e.exact[h]; !ok {
				t.Errorf("%s: llm_domains %s has no entry in endpoints.json (add it, with its source)", a.Name, h)
			}
		}
	}
	if len(c.LLMAPIDomains) != 0 {
		t.Errorf("agents.json still lists %d llm_api_domains, which belong in endpoints.json", len(c.LLMAPIDomains))
	}
	if len(rules) <= len(strings.Fields(string(data))) {
		t.Errorf("the rules list %d hosts, no more than the %d they listed before", len(rules), len(strings.Fields(string(data))))
	}
}

// The rules list the model and agent backends, shared hosts included, and leave
// out the web assistants, agent infrastructure and model downloads.
func TestEndpointsRuleHosts(t *testing.T) {
	e := DefaultEndpoints()
	rules := map[string]bool{}
	for _, h := range e.RuleHosts() {
		rules[h] = true
	}
	for _, in := range []string{"api.openai.com", "openrouter.ai", "chatgpt.com", "api.cerebras.ai"} {
		if !rules[in] {
			t.Errorf("the rules should list %s", in)
		}
	}
	for _, out := range []string{"claude.ai", "registry.ollama.ai", "api.browserbase.com", "huggingface.co"} {
		if rules[out] {
			t.Errorf("the rules should not list %s", out)
		}
	}
}
