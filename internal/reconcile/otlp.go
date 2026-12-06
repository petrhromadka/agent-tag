package reconcile

import (
	"io"
	"time"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/otel"
)

// OTLPVerdict is the verdict of an agent row in the form the OTLP writer
// takes. now is when the verdict was decided.
func (row *Row) OTLPVerdict(now time.Time) otel.Verdict {
	started, _ := telemetry.ParseTime(row.Start)
	return otel.Verdict{
		Time: now, Started: started, Device: row.Device, PID: row.PID, Image: row.Image,
		Verdict: row.Verdict, Reason: row.Reason, Mine: row.Mine, ClaimsMyKey: row.ClaimsMyKey,
		TagID: row.TagID, KID: row.KID, Owner: row.Owner, Agent: row.Agent,
		LaunchID: row.LaunchID, Launch: row.Launch, CatalogAgent: row.CatalogAgent, Lapse: row.Lapse,
		Frameworks: frameworksCell(row.Frameworks),
	}
}

// OTLP is the finding in the form the OTLP writer takes.
func (f ActionFinding) OTLP(now time.Time) otel.Finding {
	return otel.Finding{Time: now, Device: f.Device, Finding: f.Finding, LaunchID: f.LaunchID, TagID: f.TagID, Detail: f.Detail, Calls: f.Calls, Frameworks: frameworksCell(f.Frameworks)}
}

// WriteOTLP writes the verdicts of the agents, and the findings of the action
// correlation, as OpenTelemetry log records in the OTLP JSON encoding (one
// export request on one line, which the OpenTelemetry Collector's
// otlpjsonfile receiver reads). See package otel for the attributes; the
// GenAI attribute names are the Development conventions of
// semantic-conventions-genai v0.1.0.
func (rep *Report) WriteOTLP(w io.Writer, version string, now time.Time) error {
	var verdicts []otel.Verdict
	for i := range rep.Processes {
		if row := &rep.Processes[i]; row.Role == RoleAgent {
			verdicts = append(verdicts, row.OTLPVerdict(now))
		}
	}
	var findings []otel.Finding
	if rep.Actions != nil {
		for _, f := range rep.Actions.Findings {
			findings = append(findings, f.OTLP(now))
		}
	}
	return otel.WriteLogs(w, version, verdicts, findings)
}
