// Package launches reads the agent-tag launch log (launches.jsonl, spec
// section 7.5) as reconcile input, format name "launchlog".
//
// The launcher writes the log about itself, so every event this package
// emits is self-reported: the reconciler uses it to learn the tag id of a
// launch whose command line names a tag file, the launch id, and the script
// of a script launch, and to place launches the EDR export missed. It never
// counts as evidence that a launcher is genuine or that a binding holds.
package launches

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Source is the source name of the events.
const Source = "launchlog"

// Read reads launch log lines and emits the events of each record (see
// Events).
func Read(r io.Reader, emit func(telemetry.ProcessEvent) error) error {
	return telemetry.EachLine(r, func(n int, line []byte) error {
		rec, err := Decode(line)
		if err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		for _, e := range Events(rec) {
			if err := emit(e); err != nil {
				return err
			}
		}
		return nil
	})
}

// Decode parses one launch log line of a supported record version.
func Decode(line []byte) (launchlog.Record, error) {
	var rec launchlog.Record
	if err := json.Unmarshal(line, &rec); err != nil {
		return rec, fmt.Errorf("not a launch log record: %w", err)
	}
	if rec.V != launchlog.Version {
		return rec, fmt.Errorf("unsupported launch log record version %d", rec.V)
	}
	return rec, nil
}

// Events returns the processes a launch log record describes. A start
// record yields the launcher and the launched process; a refused record
// yields the launcher, which claimed the tag although it started nothing;
// an attach record yields the attach process and the agent it names, linked
// only by the launch id (the attach process is the agent's descendant, and
// only telemetry can show that); a config-findings record yields the
// launcher with what the configuration gate found. Stop records, and the observations of
// 'agent-tag watch', add nothing: they describe no launch claim.
func Events(rec launchlog.Record) []telemetry.ProcessEvent {
	if rec.Event != launchlog.Start && rec.Event != launchlog.Refused && rec.Event != launchlog.Attach && rec.Event != launchlog.ConfigFindings {
		return nil
	}
	at, _ := telemetry.ParseTime(rec.Time)
	var acc *telemetry.Account
	if rec.User != nil {
		acc = &telemetry.Account{ID: rec.User.ID, Name: rec.User.Name, UPN: rec.User.UPN}
	}
	launch := rec.Launch
	if launch == "" {
		launch = launchlog.LaunchRun
	}
	launcherStart, _ := parse(rec.LauncherStart)
	out := []telemetry.ProcessEvent{{
		Source: Source, SelfReported: true, Time: at, Device: rec.Host,
		PID: rec.LauncherPID, Start: launcherStart, Account: acc,
		TagID: rec.TagID, LaunchID: rec.LaunchID, Launch: launch,
	}}
	if rec.Event == launchlog.Start {
		out[0].Gateway = rec.Gateway
		out[0].Receipt, out[0].Chain, out[0].ChainDepth, out[0].SubAgent, out[0].Receipts = rec.Receipt, rec.Chain, rec.ChainDepth, rec.SubAgent, rec.Receipts
	}
	if rec.Event == launchlog.Start || rec.Event == launchlog.Attach {
		out[0].Link, out[0].LinkID, out[0].LinkProfile, out[0].LinkProblem = rec.Link, rec.LinkID, rec.LinkProfile, rec.LinkProblem
	}
	if rec.Event == launchlog.ConfigFindings && rec.ConfigTotal+len(rec.Config) > 0 {
		out[0].Config = &telemetry.ConfigGate{Mode: rec.Gate, Total: max(rec.ConfigTotal, len(rec.Config))}
		for _, c := range rec.Config {
			out[0].Config.Artifacts = append(out[0].Config.Artifacts, telemetry.ConfigArtifact{Kind: c.Kind, Agent: c.Agent, Scope: c.Scope, Name: c.Name, Source: c.Source, Hash: c.Hash})
		}
		return out
	}
	if rec.Event == launchlog.Attach {
		if rec.AgentPID <= 0 || rec.LaunchID == "" {
			return out
		}
		agentStart, _ := parse(rec.AgentStart)
		return append(out, telemetry.ProcessEvent{
			Source: Source, SelfReported: true, Time: at, Device: rec.Host,
			PID: rec.AgentPID, Start: agentStart, Image: rec.ExePath, SHA256: rec.ExeSHA256,
			Account: acc, AttachID: rec.LaunchID,
		})
	}
	if rec.Event != launchlog.Start || rec.ChildPID <= 0 {
		return out
	}
	childStart, _ := parse(rec.ChildStart)
	child := telemetry.ProcessEvent{
		Source: Source, SelfReported: true, Time: at, Device: rec.Host,
		PID: rec.ChildPID, Start: childStart, PPID: rec.LauncherPID, ParentStart: launcherStart,
		Image: rec.ExePath, SHA256: rec.ExeSHA256, Account: acc, LaunchID: rec.LaunchID,
		ScriptPath: rec.ScriptPath, ScriptSHA256: rec.ScriptSHA256,
	}
	if rec.ExeSigner != "" {
		child.Signature = &telemetry.Signature{Status: telemetry.SigValid, Publisher: rec.ExeSigner}
	}
	return append(out, child)
}

func parse(s string) (t time.Time, err error) {
	if s == "" {
		return t, nil
	}
	return telemetry.ParseTime(s)
}
