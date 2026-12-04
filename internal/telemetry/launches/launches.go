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

// Read reads launch log lines. A start record yields the launcher and the
// launched process; a refused record yields the launcher, which claimed the
// tag although it started nothing; an attach record yields the attach
// process and the agent it names, linked only by the launch id (the attach
// process is the agent's descendant, and only telemetry can show that).
// Stop records add nothing.
func Read(r io.Reader, emit func(telemetry.ProcessEvent) error) error {
	return telemetry.EachLine(r, func(n int, line []byte) error {
		var rec launchlog.Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return fmt.Errorf("line %d: not a launch log record: %w", n, err)
		}
		if rec.V != launchlog.Version {
			return fmt.Errorf("line %d: unsupported launch log record version %d", n, rec.V)
		}
		if rec.Event != launchlog.Start && rec.Event != launchlog.Refused && rec.Event != launchlog.Attach {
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
		launcher := telemetry.ProcessEvent{
			Source: Source, SelfReported: true, Time: at, Device: rec.Host,
			PID: rec.LauncherPID, Start: launcherStart, Account: acc,
			TagID: rec.TagID, LaunchID: rec.LaunchID, Launch: launch,
		}
		if err := emit(launcher); err != nil {
			return err
		}
		if rec.Event == launchlog.Attach {
			if rec.AgentPID <= 0 || rec.LaunchID == "" {
				return nil
			}
			agentStart, _ := parse(rec.AgentStart)
			agent := telemetry.ProcessEvent{
				Source: Source, SelfReported: true, Time: at, Device: rec.Host,
				PID: rec.AgentPID, Start: agentStart, Image: rec.ExePath, SHA256: rec.ExeSHA256,
				Account: acc, AttachID: rec.LaunchID,
			}
			return emit(agent)
		}
		if rec.Event != launchlog.Start || rec.ChildPID <= 0 {
			return nil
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
		return emit(child)
	})
}

func parse(s string) (t time.Time, err error) {
	if s == "" {
		return t, nil
	}
	return telemetry.ParseTime(s)
}
