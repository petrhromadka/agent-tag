// Package otelenv merges agent-tag's resource attributes into the
// OTEL_RESOURCE_ATTRIBUTES environment variable, so that an agent that
// exports OpenTelemetry (Claude Code, Copilot CLI, OpenCode, ...) labels its
// own telemetry with the tag it runs under.
//
// The variable holds "key1=value1,key2=value2". The OpenTelemetry resource
// SDK specification says that "," and "=" in keys and values MUST be percent
// encoded and other characters MAY be; some agents also reject spaces. Values
// written here are therefore percent-encoded except for the RFC 3986
// unreserved characters.
package otelenv

import (
	"net/url"
	"strings"
)

// Var is the environment variable OpenTelemetry SDKs read resource
// attributes from.
const Var = "OTEL_RESOURCE_ATTRIBUTES"

// Attribute keys agent-tag sets. The agent_tag.* keys are agent-tag's own
// namespace. gen_ai.agent.id and gen_ai.agent.name are the OpenTelemetry
// GenAI semantic conventions for the agent's stable identifier and its
// human-readable name (registry of open-telemetry/semantic-conventions-genai,
// stability "development"). The convention defines them for agent spans;
// agent-tag sets them as resource attributes, so that every span, metric and
// log an agent exports carries them.
const (
	KeyID        = "agent_tag.id"
	KeyKID       = "agent_tag.kid"
	KeyLaunchID  = "agent_tag.launch_id"
	KeyAgentID   = "gen_ai.agent.id"
	KeyAgentName = "gen_ai.agent.name"
)

// Attr is one resource attribute.
type Attr struct {
	Key, Value string
}

// Merge returns existing with attrs added. Pairs in existing are kept as
// written, in their order, except agent_tag.* pairs, which attrs replace (an
// inherited agent_tag.id belongs to an outer launch, not to this one). An
// existing value of any other key wins over the same key in attrs, so a
// gen_ai.agent.name the user set is preserved. Attributes with an empty
// value are skipped.
func Merge(existing string, attrs []Attr) string {
	var out []string
	have := map[string]bool{}
	for _, pair := range strings.Split(existing, ",") {
		if strings.TrimSpace(pair) == "" {
			continue
		}
		key, _, _ := strings.Cut(pair, "=")
		key = decode(strings.TrimSpace(key))
		if strings.HasPrefix(key, "agent_tag.") {
			continue
		}
		have[key] = true
		out = append(out, pair)
	}
	for _, a := range attrs {
		if a.Value == "" || have[a.Key] {
			continue
		}
		have[a.Key] = true
		out = append(out, encode(a.Key)+"="+encode(a.Value))
	}
	return strings.Join(out, ",")
}

// encode percent-encodes everything but the RFC 3986 unreserved characters.
func encode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		const hex = "0123456789ABCDEF"
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

func decode(s string) string {
	if v, err := url.PathUnescape(s); err == nil {
		return v
	}
	return s
}
