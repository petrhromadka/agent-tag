package report

import (
	"io"

	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// Events returns the report as SIEM events, timed at the time of the report:
// the verdict and the findings of every agent, and the findings of the gateway
// traffic and of the tool-call section.
func (r *Report) Events() []siemfmt.Event {
	var out []siemfmt.Event
	for i := range r.Agents {
		out = append(out, r.Agents[i].Row.Events(r.Generated)...)
	}
	if r.Traffic != nil {
		for _, f := range r.Traffic.Findings {
			out = append(out, f.Event(r.Generated))
		}
	}
	if r.ToolCalls != nil {
		for _, f := range r.ToolCalls.Findings {
			out = append(out, f.Event(r.Generated))
		}
	}
	return out
}

// WriteSIEM writes the report as SIEM events in the format (report --ocsf).
func (r *Report) WriteSIEM(w io.Writer, f siemfmt.Format, version string) error {
	return siemfmt.Write(w, f, r.Events(), siemfmt.Options{Version: version})
}
