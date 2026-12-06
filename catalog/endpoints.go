package catalog

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
)

//go:embed endpoints.json
var embeddedEndpoints []byte

// EndpointsVersion is the version of the endpoint catalog format.
const EndpointsVersion = 1

// Categories of an endpoint. The first seven are model and agent backends:
// the LLM-egress rules list them. A web assistant is a chat website, agent
// infrastructure is what agents rent besides a model (browsers, sandboxes)
// and a model download is a registry; reconcile counts traffic to them, the
// rules do not list them.
const (
	CategoryModelProvider     = "model-provider"
	CategoryInferencePlatform = "inference-platform"
	CategoryAggregator        = "aggregator"
	CategoryGateway           = "gateway"
	CategoryRelay             = "relay"
	CategoryDevTool           = "dev-tool"
	CategoryAgentBackend      = "agent-backend"
	CategoryWebAssistant      = "web-assistant"
	CategoryAgentInfra        = "agent-infra"
	CategoryModelDownload     = "model-download"
)

const (
	confidenceHigh             = "high"
	confidenceMedium           = "medium"
	confidenceLow              = "low"
	maxEndpointRanges          = 16
	endpointCatalogMaxPatterns = 64
)

var endpointCategories = map[string]bool{
	CategoryModelProvider: true, CategoryInferencePlatform: true, CategoryAggregator: true, CategoryGateway: true,
	CategoryRelay: true, CategoryDevTool: true, CategoryAgentBackend: true, CategoryWebAssistant: true,
	CategoryAgentInfra: true, CategoryModelDownload: true,
}

// Endpoint is one model API or AI service host of the endpoint catalog.
type Endpoint struct {
	// Host is a lower case host name with at most one "*" (checkHost).
	Host     string `json:"host"`
	Provider string `json:"provider"`
	Category string `json:"category"`
	// Shared marks a host that also serves traffic that is not AI (a website,
	// a model hub, a cloud AI service that is not only a model API): a
	// connection to it never makes a finding on its own.
	Shared bool `json:"shared"`
	// Confidence is "high" when the provider documents the host, "medium"
	// when a vendor source of an agent or the Agent Detector paper names it,
	// "low" for resellers and relays.
	Confidence string `json:"confidence"`
	// Source is where the entry comes from: a URL, optionally followed by a
	// note in parentheses.
	Source string `json:"source"`
	// Ranges are the address ranges (CIDR) that serve the host exclusively, as
	// the provider documents them, for telemetry that records an address and no
	// name. RangesSource says where they come from.
	Ranges       []string `json:"ranges,omitempty"`
	RangesSource string   `json:"ranges_source,omitempty"`

	prefixes []netip.Prefix
	pre, suf string // the parts of a Host with a "*"
	glob     bool
}

// BaseURLVar is an environment variable (or a family of them) that points an
// agent or an SDK at another API host. Exactly one of Name and Pattern is set.
type BaseURLVar struct {
	Name     string `json:"name,omitempty"`
	Pattern  string `json:"pattern,omitempty"`
	Provider string `json:"provider"`
	Source   string `json:"source"`

	re *regexp.Regexp
}

// Endpoints is the endpoint catalog: endpoints.json.
type Endpoints struct {
	V           int          `json:"v"`
	Comment     string       `json:"_comment,omitempty"`
	BaseURLVars []BaseURLVar `json:"base_url_vars"`
	Endpoints   []Endpoint   `json:"endpoints"`
	exact       map[string]*Endpoint
	globs       []*Endpoint // longest fixed text first
}

var (
	defaultEndpointsOnce sync.Once
	defaultEndpoints     *Endpoints
	errDefaultEndpoints  error
)

// DefaultEndpoints returns the embedded endpoint catalog.
func DefaultEndpoints() *Endpoints {
	defaultEndpointsOnce.Do(func() {
		defaultEndpoints, errDefaultEndpoints = ParseEndpoints(embeddedEndpoints)
	})
	if errDefaultEndpoints != nil {
		panic("embedded endpoint catalog: " + errDefaultEndpoints.Error())
	}
	return defaultEndpoints
}

// LoadEndpoints reads an endpoint catalog file.
func LoadEndpoints(path string) (*Endpoints, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	e, err := ParseEndpoints(data)
	if err != nil {
		return nil, fmt.Errorf("endpoint catalog %s: %w", path, err)
	}
	return e, nil
}

// ParseEndpoints decodes and checks an endpoint catalog. Unknown members are an
// error, and every entry must name its source.
func ParseEndpoints(data []byte) (*Endpoints, error) {
	var e Endpoints
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return nil, err
	}
	if e.V != EndpointsVersion {
		return nil, fmt.Errorf("unsupported endpoint catalog version %d (want %d)", e.V, EndpointsVersion)
	}
	e.exact = map[string]*Endpoint{}
	for i := range e.Endpoints {
		ep := &e.Endpoints[i]
		if err := checkHost(ep.Host); err != nil {
			return nil, fmt.Errorf("endpoints: %w", err)
		}
		if _, dup := e.exact[ep.Host]; dup {
			return nil, fmt.Errorf("endpoints: %s is listed twice", ep.Host)
		}
		if ep.Provider == "" {
			return nil, fmt.Errorf("endpoints: %s needs a provider", ep.Host)
		}
		if !endpointCategories[ep.Category] {
			return nil, fmt.Errorf("endpoints: %s: unknown category %q", ep.Host, ep.Category)
		}
		switch ep.Confidence {
		case confidenceHigh, confidenceMedium, confidenceLow:
		default:
			return nil, fmt.Errorf("endpoints: %s: confidence must be high, medium or low, not %q", ep.Host, ep.Confidence)
		}
		if !isSource(ep.Source) {
			return nil, fmt.Errorf("endpoints: %s needs a source that starts with a URL", ep.Host)
		}
		if len(ep.Ranges) > maxEndpointRanges {
			return nil, fmt.Errorf("endpoints: %s: more than %d ranges", ep.Host, maxEndpointRanges)
		}
		if len(ep.Ranges) > 0 && !isSource(ep.RangesSource) {
			return nil, fmt.Errorf("endpoints: %s has ranges and needs a ranges_source that starts with a URL", ep.Host)
		}
		for _, r := range ep.Ranges {
			p, err := netip.ParsePrefix(r)
			if err != nil || p.Masked() != p {
				return nil, fmt.Errorf("endpoints: %s: %q is not a CIDR range with its host bits zero", ep.Host, r)
			}
			ep.prefixes = append(ep.prefixes, p)
		}
		if pre, post, ok := strings.Cut(ep.Host, "*"); ok {
			ep.glob, ep.pre, ep.suf = true, pre, post
			e.globs = append(e.globs, ep)
		}
		e.exact[ep.Host] = ep
	}
	sort.SliceStable(e.globs, func(i, j int) bool {
		return len(e.globs[i].pre)+len(e.globs[i].suf) > len(e.globs[j].pre)+len(e.globs[j].suf)
	})
	if len(e.BaseURLVars) > endpointCatalogMaxPatterns {
		return nil, fmt.Errorf("base_url_vars: more than %d entries", endpointCatalogMaxPatterns)
	}
	for i := range e.BaseURLVars {
		v := &e.BaseURLVars[i]
		if (v.Name == "") == (v.Pattern == "") {
			return nil, fmt.Errorf("base_url_vars: entry %d needs exactly one of name and pattern", i+1)
		}
		if !isSource(v.Source) || v.Provider == "" {
			return nil, fmt.Errorf("base_url_vars: entry %d needs a provider and a source that starts with a URL", i+1)
		}
		if v.Pattern != "" {
			re, err := regexp.Compile(v.Pattern)
			if err != nil {
				return nil, fmt.Errorf("base_url_vars: entry %d: %w", i+1, err)
			}
			v.re = re
		}
	}
	return &e, nil
}

func isSource(s string) bool {
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")
}

// NormalizeHost lower-cases a host name and removes a trailing dot, a port and
// the brackets of an IPv6 literal.
func NormalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			return h[1:i]
		}
	}
	if i := strings.LastIndexByte(h, ':'); i > 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

// Match returns the endpoint a host name belongs to: an exact entry first,
// else the wildcard entry with the most fixed text. A "*" stands for one or
// more characters, as in the rules. It returns nil for a host the catalog does
// not list.
func (e *Endpoints) Match(host string) *Endpoint {
	if e == nil {
		return nil
	}
	host = NormalizeHost(host)
	if host == "" {
		return nil
	}
	if ep := e.exact[host]; ep != nil && !ep.glob {
		return ep
	}
	for _, ep := range e.globs {
		if len(host) > len(ep.pre)+len(ep.suf) && strings.HasPrefix(host, ep.pre) && strings.HasSuffix(host, ep.suf) {
			return ep
		}
	}
	return nil
}

// MatchIP returns the endpoint whose documented address ranges hold ip, or nil.
func (e *Endpoints) MatchIP(ip netip.Addr) *Endpoint {
	if e == nil {
		return nil
	}
	ip = ip.Unmap()
	for i := range e.Endpoints {
		for _, p := range e.Endpoints[i].prefixes {
			if p.Contains(ip) {
				return &e.Endpoints[i]
			}
		}
	}
	return nil
}

// LLM reports whether the endpoint is a model or agent backend, the kind the
// LLM-egress rules list (not a web assistant, agent infrastructure or a model
// download).
func (ep *Endpoint) LLM() bool {
	switch ep.Category {
	case CategoryWebAssistant, CategoryAgentInfra, CategoryModelDownload:
		return false
	}
	return true
}

// RuleHosts returns the hosts the LLM-egress rules list, sorted and without
// repeats: the model and agent backends of the catalog, shared hosts included.
func (e *Endpoints) RuleHosts() []string {
	if e == nil {
		return nil
	}
	var out []string
	for i := range e.Endpoints {
		if e.Endpoints[i].LLM() {
			out = append(out, e.Endpoints[i].Host)
		}
	}
	sort.Strings(out)
	return out
}

// BaseURLVar returns the entry that names an environment variable, or nil.
func (e *Endpoints) BaseURLVar(name string) *BaseURLVar {
	if e == nil {
		return nil
	}
	for i := range e.BaseURLVars {
		v := &e.BaseURLVars[i]
		if (v.Name != "" && v.Name == name) || (v.re != nil && v.re.MatchString(name)) {
			return v
		}
	}
	return nil
}
