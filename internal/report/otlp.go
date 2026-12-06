package report

import (
	"io"

	"github.com/petrhromadka/agent-tag/internal/telemetry/otel"
)

// WriteOTLP writes the agents' verdicts, and the findings of the tool-call
// section, as OpenTelemetry log records in the OTLP JSON encoding: one export
// request on one line, the format the OpenTelemetry Collector's otlpjsonfile
// receiver reads. The records are timed at the time of the report. version is
// agent-tag's version. See package otel for the attributes.
func (r *Report) WriteOTLP(w io.Writer, version string) error {
	var verdicts []otel.Verdict
	for i := range r.Agents {
		verdicts = append(verdicts, r.Agents[i].Row.OTLPVerdict(r.Generated))
	}
	var findings []otel.Finding
	if r.ToolCalls != nil {
		for _, f := range r.ToolCalls.Findings {
			findings = append(findings, f.OTLP(r.Generated))
		}
	}
	return otel.WriteLogs(w, version, verdicts, findings)
}
