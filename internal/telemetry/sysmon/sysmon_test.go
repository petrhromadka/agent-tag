package sysmon_test

import (
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry/sysmon"
)

// The fixtures are synthetic Sysmon event 1 exports of the reconcile
// scenario (cases 1 to 8 and 10), with other event ids and unrelated
// processes mixed in. Sysmon records the account name but no SID and no code
// signature: the user binding of T1 (user:EXAMPLE\builder) verifies by name.

// TestGoldenXML reads the XML that 'wevtutil qe ... /f:xml' writes: Event
// elements without a root, CRLF line ends.
func TestGoldenXML(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "sysmon", Path: "testdata/sysmon-events.xml", Read: sysmon.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "sysmon-xml")
}

// TestGoldenJSONL reads the JSON lines that 'evtx_dump -o jsonl' writes.
func TestGoldenJSONL(t *testing.T) {
	rep := scenario.Run(t, scenario.Input{Format: "sysmon", Path: "testdata/sysmon-events.jsonl", Read: sysmon.Read})
	scenario.Check(t, rep)
	scenario.Golden(t, rep, "sysmon-jsonl")
}
