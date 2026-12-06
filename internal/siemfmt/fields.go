package siemfmt

import (
	"net/url"
	"strconv"
)

// field is one key and value of the extension of a CEF event or the attributes
// of a LEEF event. Keys are fixed names; only values come from outside.
type field struct{ key, value string }

// severity10 is the severity of CEF and LEEF (0 to 10) for an OCSF severity_id.
func severity10(id int) int {
	switch id {
	case SevInformational:
		return 1
	case SevLow:
		return 3
	case SevMedium:
		return 5
	case SevHigh:
		return 8
	case SevCritical:
		return 10
	}
	return 0
}

// verdictField is what the cs3 field of CEF and LEEF says: the verdict of the
// agent, and for an event that has none of its own the outcome that is the
// closest: the hook's decision, the approval's state, the gateway's decision,
// the enforcer's outcome.
func (e *Event) verdictField() string {
	switch {
	case e.Verdict != "":
		return e.Verdict
	case e.Outcome != "":
		return e.Outcome
	case e.Approval != "" && e.Kind == KindApproval:
		return e.Approval
	case e.GWDecision != "":
		return e.GWDecision
	}
	return e.Decision
}

// fields returns the extension of the event, in a fixed order, without the
// time (CEF and LEEF write that in their own way). cs1 is the agent id (the tag
// id), cs2 the owner, cs3 the verdict, cs4 the framework ids (MITRE ATLAS and
// OWASP, space separated), cs5 the launch id and cs6 the agent's session id.
func (e *Event) fields() []field {
	var out []field
	add := func(k, v string, limit int) {
		if v = Clean(v, limit); v != "" {
			out = append(out, field{k, v})
		}
	}
	add("dvchost", e.Device, MaxName)
	add("app", e.AgentKind, MaxName)
	add("suser", e.Account, MaxName)
	add("sproc", e.ProcessName, MaxName)
	if e.PID > 0 {
		out = append(out, field{"spid", strconv.Itoa(e.PID)})
	}
	add("fileHash", e.SHA256, MaxID)
	add("filePath", e.Image, MaxName)
	switch e.Kind {
	case KindAction:
		add("act", e.Tool, MaxName)
		add("outcome", e.Decision, MaxID)
		add("fname", e.Summary, MaxName)
	case KindApproval:
		add("act", e.Tool, MaxName)
		add("outcome", e.Approval, MaxID)
		add("fname", e.Summary, MaxName)
	case KindEnforcement:
		add("act", e.EnforceAction, MaxID)
		add("outcome", e.Outcome, MaxID)
	case KindGateway:
		add("act", e.GWDecision, MaxID)
		add("outcome", strconv.Itoa(e.HTTPStatus), MaxID)
		add("requestMethod", e.Method, MaxID)
		add("request", e.Path, MaxName)
		if u, err := url.Parse(e.Upstream); err == nil {
			add("dhost", u.Hostname(), MaxName)
		}
	}
	add("reason", firstNonEmpty(e.Reason, e.DenyReason), MaxText)
	add("msg", e.Message(), MaxText)
	add("externalId", e.ID(), MaxID)
	add("cs1", e.TagID, MaxID)
	add("cs2", e.Owner, MaxName)
	add("cs3", e.verdictField(), MaxID)
	if e.Frameworks != nil {
		add("cs4", e.Frameworks.String(), MaxText)
	}
	add("cs5", e.LaunchID, MaxID)
	add("cs6", e.SessionID, MaxID)
	labels := []struct{ key, label string }{{"cs1", "agentId"}, {"cs2", "owner"}, {"cs3", "verdict"}, {"cs4", "frameworks"}, {"cs5", "launchId"}, {"cs6", "sessionId"}}
	have := map[string]bool{}
	for _, f := range out {
		have[f.key] = true
	}
	for _, l := range labels {
		if have[l.key] {
			out = append(out, field{l.key + "Label", l.label})
		}
	}
	return out
}

// headerText cleans a header field of CEF or LEEF.
func headerText(s string, limit int) string { return Clean(s, limit) }
