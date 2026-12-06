package otel

import (
	"encoding/json"
	"io"
	"sort"
	"strconv"
	"time"
)

// SemconvVersion is the release of open-telemetry/semantic-conventions-genai
// whose attribute names this package writes. The conventions are at stability
// "Development" in that release: a later release may rename them.
const SemconvVersion = "v0.1.0"

// ScopeName is the instrumentation scope of the records agent-tag writes.
const ScopeName = "github.com/petrhromadka/agent-tag"

// Event names of the records agent-tag writes (the eventName member).
const (
	EventVerdict = "agent_tag.verdict"
	EventFinding = "agent_tag.finding"
)

// Attribute keys of the records agent-tag writes. gen_ai.agent.id and
// gen_ai.agent.name are the GenAI conventions' (semantic-conventions-genai
// v0.1.0, registry gen-ai); process.* and host.name are the stable resource
// conventions; agent_tag.* is agent-tag's own namespace.
const (
	KeyAgentID      = "gen_ai.agent.id"
	KeyAgentName    = "gen_ai.agent.name"
	KeyVerdict      = "agent_tag.verdict"
	KeyReason       = "agent_tag.reason"
	KeyMine         = "agent_tag.mine"
	KeyClaimedTag   = "agent_tag.claimed_tag_id"
	KeyClaimsMyKey  = "agent_tag.claims_my_key"
	KeyOwner        = "agent_tag.owner"
	KeyKID          = "agent_tag.kid"
	KeyLaunchID     = "agent_tag.launch_id"
	KeyLaunch       = "agent_tag.launch"
	KeyLapse        = "agent_tag.lapse"
	KeyCatalogAgent = "agent_tag.catalog_agent"
	KeyFinding      = "agent_tag.finding"
	KeyDetail       = "agent_tag.detail"
	KeyCalls        = "agent_tag.calls"
	// KeyFrameworks holds the MITRE ATLAS and OWASP ids of the record, space
	// separated (rules/frameworks.json, docs/threat-model.md).
	KeyFrameworks = "agent_tag.frameworks"
)

// OTLP severity numbers the records use.
const (
	severityInfo  = 9
	severityWarn  = 13
	severityError = 17
)

// Verdict is the verdict of one agent process, as reconcile and the fleet
// report decide it.
type Verdict struct {
	// Time is when the verdict was decided; Started is when the agent
	// process started (zero when unknown).
	Time, Started time.Time
	Device        string
	PID           int
	Image         string
	// Verdict is verified, other-owner, claim-invalid or untagged.
	Verdict, Reason string
	Mine            bool
	// ClaimsMyKey marks a claim that names one of the caller's keys and does
	// not hold.
	ClaimsMyKey  bool
	TagID, KID   string
	Owner, Agent string
	// LaunchID and Launch say how the agent was launched (run, wrap or
	// attach:<kind>).
	LaunchID, Launch string
	CatalogAgent     string
	// Lapse is why the tag no longer holds while the agent runs.
	Lapse string
	// Frameworks are the threat framework ids of the verdict, space separated.
	Frameworks string
}

// Finding is something about the audit inputs that does not add up
// (unknown-launch, tag-mismatch, host-mismatch, unaudited-session).
type Finding struct {
	Time     time.Time
	Device   string
	Finding  string
	LaunchID string
	TagID    string
	Detail   string
	Calls    int
	// Frameworks are the threat framework ids of the finding, space separated.
	Frameworks string
}

// The members of the OTLP JSON encoding that are written. The order of the
// members is the order of the struct fields, so the output does not change
// from run to run.
type (
	outRequest struct {
		ResourceLogs []outResourceLogs `json:"resourceLogs"`
	}
	outResourceLogs struct {
		Resource  outResource    `json:"resource"`
		ScopeLogs []outScopeLogs `json:"scopeLogs"`
	}
	outResource struct {
		Attributes []outKV `json:"attributes"`
	}
	outScopeLogs struct {
		Scope      outScope       `json:"scope"`
		LogRecords []outLogRecord `json:"logRecords"`
	}
	outScope struct {
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
	}
	outLogRecord struct {
		TimeUnixNano         string  `json:"timeUnixNano"`
		ObservedTimeUnixNano string  `json:"observedTimeUnixNano"`
		SeverityNumber       int     `json:"severityNumber"`
		SeverityText         string  `json:"severityText"`
		Body                 outBody `json:"body"`
		Attributes           []outKV `json:"attributes"`
		EventName            string  `json:"eventName"`
	}
	outBody struct {
		StringValue string `json:"stringValue"`
	}
	outKV struct {
		Key   string `json:"key"`
		Value outAny `json:"value"`
	}
	// outAny is an AnyValue with one member set.
	outAny struct {
		StringValue *string `json:"stringValue,omitempty"`
		IntValue    *string `json:"intValue,omitempty"`
		BoolValue   *bool   `json:"boolValue,omitempty"`
	}
)

func kvString(k, v string) outKV { return outKV{Key: k, Value: outAny{StringValue: &v}} }

// kvInt writes an integer the way the protobuf JSON mapping does: as a
// decimal string.
func kvInt(k string, n int) outKV {
	s := strconv.Itoa(n)
	return outKV{Key: k, Value: outAny{IntValue: &s}}
}

func kvBool(k string, b bool) outKV { return outKV{Key: k, Value: outAny{BoolValue: &b}} }

// attrs collects the attributes that have a value.
type attrs []outKV

func (a *attrs) str(k, v string) {
	if v != "" {
		*a = append(*a, kvString(k, v))
	}
}

func nano(t time.Time) string {
	if t.IsZero() {
		return "0"
	}
	return strconv.FormatInt(t.UnixNano(), 10)
}

func severity(v Verdict) (int, string) {
	switch {
	case v.Verdict == "claim-invalid":
		return severityError, "ERROR"
	case v.Verdict == "untagged", v.Lapse != "":
		return severityWarn, "WARN"
	}
	return severityInfo, "INFO"
}

func (v Verdict) record() outLogRecord {
	var a attrs
	if v.Verdict == "claim-invalid" {
		// The tag id of a claim that does not hold is the claimer's word, not
		// the agent's identity: it must not appear as gen_ai.agent.id.
		a.str(KeyClaimedTag, v.TagID)
	} else {
		a.str(KeyAgentID, v.TagID)
		a.str(KeyAgentName, v.Agent)
	}
	a.str(KeyVerdict, v.Verdict)
	a.str(KeyReason, v.Reason)
	if v.Verdict == "claim-invalid" {
		a = append(a, kvBool(KeyClaimsMyKey, v.ClaimsMyKey))
	} else {
		a = append(a, kvBool(KeyMine, v.Mine))
		a.str(KeyOwner, v.Owner)
		a.str(KeyKID, v.KID)
	}
	a.str(KeyLaunchID, v.LaunchID)
	a.str(KeyLaunch, v.Launch)
	a.str(KeyLapse, v.Lapse)
	a.str(KeyCatalogAgent, v.CatalogAgent)
	a.str(KeyFrameworks, v.Frameworks)
	if v.PID > 0 {
		a = append(a, kvInt("process.pid", v.PID))
	}
	a.str("process.executable.path", v.Image)
	if !v.Started.IsZero() {
		a.str("process.creation.time", v.Started.UTC().Format(time.RFC3339))
	}
	num, text := severity(v)
	body := "agent-tag verdict: " + v.Verdict
	if v.Agent != "" && v.Verdict != "claim-invalid" {
		body = "agent-tag verdict for " + v.Agent + ": " + v.Verdict
	}
	if v.Reason != "" {
		body += " (" + v.Reason + ")"
	}
	return outLogRecord{
		TimeUnixNano: nano(v.Time), ObservedTimeUnixNano: nano(v.Time), SeverityNumber: num, SeverityText: text,
		Body: outBody{body}, Attributes: a, EventName: EventVerdict,
	}
}

func (f Finding) record() outLogRecord {
	var a attrs
	a.str(KeyAgentID, f.TagID)
	a.str(KeyFinding, f.Finding)
	a.str(KeyLaunchID, f.LaunchID)
	a.str(KeyDetail, f.Detail)
	a.str(KeyFrameworks, f.Frameworks)
	if f.Calls > 0 {
		a = append(a, kvInt(KeyCalls, f.Calls))
	}
	return outLogRecord{
		TimeUnixNano: nano(f.Time), ObservedTimeUnixNano: nano(f.Time), SeverityNumber: severityWarn, SeverityText: "WARN",
		Body: outBody{"agent-tag finding: " + f.Finding}, Attributes: a, EventName: EventFinding,
	}
}

// WriteLogs writes the verdicts and findings as one OTLP JSON logs export
// request on one line, the format the OpenTelemetry Collector's file exporter
// writes and its otlpjsonfile receiver reads. Records are grouped by device
// into one resource each (host.name, service.name agent-tag), in the order of
// the devices' first appearance sorted by name; within a device verdicts come
// first, in the order given. version is agent-tag's version.
func WriteLogs(w io.Writer, version string, verdicts []Verdict, findings []Finding) error {
	g := newGroups()
	for _, v := range verdicts {
		g.add(v.Device, v.record())
	}
	for _, f := range findings {
		g.add(f.Device, f.record())
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(g.request(version))
}

// groups collects log records by the device they are about.
type groups struct {
	byDevice map[string][]outLogRecord
	devices  []string
}

func newGroups() *groups { return &groups{byDevice: map[string][]outLogRecord{}} }

func (g *groups) add(device string, rec outLogRecord) {
	if _, ok := g.byDevice[device]; !ok {
		g.devices = append(g.devices, device)
	}
	g.byDevice[device] = append(g.byDevice[device], rec)
}

// request builds the export request: one resource per device, sorted by name.
func (g *groups) request(version string) outRequest {
	sort.Strings(g.devices)
	req := outRequest{ResourceLogs: []outResourceLogs{}}
	for _, d := range g.devices {
		var res attrs
		res = append(res, kvString("service.name", "agent-tag"))
		res.str("service.version", version)
		res.str("host.name", d)
		scope := outScopeLogs{Scope: outScope{Name: ScopeName, Version: version}, LogRecords: g.byDevice[d]}
		req.ResourceLogs = append(req.ResourceLogs, outResourceLogs{Resource: outResource{Attributes: res}, ScopeLogs: []outScopeLogs{scope}})
	}
	return req
}
