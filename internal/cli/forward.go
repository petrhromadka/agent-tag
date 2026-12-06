package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/all"
	"github.com/petrhromadka/agent-tag/internal/forward"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
)

// forwardOptions are the flags of 'agent-tag forward'.
type forwardOptions struct {
	to, connectors            string
	launch, action, gateway   string
	once                      bool
	interval                  time.Duration
	batch                     int
	fromNow, reset, acceptBrk bool
}

// forward runs 'agent-tag forward': it follows the launch, action and gateway
// logs and sends their records to an event target of the connector
// configuration, resuming from a cursor.
func (a *App) forward(args []string) int {
	fl, home := a.flags("forward")
	var o forwardOptions
	fl.StringVar(&o.to, "to", "", "the event target of the connector configuration to send to (types splunk-hec, sentinel-logs, syslog, otlp-http)")
	fl.StringVar(&o.connectors, "connectors", "", "the connector configuration (default: connectors.json in the state directory)")
	fl.StringVar(&o.launch, "launch-log", "", "the launch log (default: launches.jsonl in the state directory)")
	fl.StringVar(&o.action, "action-log", "", "the action log (default: actions.jsonl next to the launch log)")
	fl.StringVar(&o.gateway, "gateway-log", "", "a gateway log to forward as well (a gateway has no default location)")
	fl.BoolVar(&o.once, "once", false, "send what is new and exit, for cron or a timer (default: keep following the logs until stopped)")
	fl.DurationVar(&o.interval, "interval", 5*time.Second, "how often to look for new records when following")
	fl.IntVar(&o.batch, "batch", forward.DefaultBatch, "log records read and sent at a time")
	fl.BoolVar(&o.fromNow, "from-now", false, "a log that has no cursor yet starts at its end: only records written from now on are sent")
	fl.BoolVar(&o.reset, "reset", false, "forget the cursors first: every record of the logs is sent again from the start")
	fl.BoolVar(&o.acceptBrk, "accept-break", false, "go on past a chain break (and a cursor whose line is gone) after you have looked at it with 'audit verify'; the break stays in the state and in doctor")
	asJSON := a.jsonFlag(fl)
	pos, code, ok := a.parse(fl, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || o.to == "" {
		fl.Usage()
		return exitUsage
	}
	if o.batch < 1 || o.batch > 100_000 {
		a.errorf("--batch %d: want 1 to 100000", o.batch)
		return exitUsage
	}
	if o.interval < 100*time.Millisecond {
		a.errorf("--interval %s: want at least 100ms", o.interval)
		return exitUsage
	}
	if *asJSON && !o.once {
		a.errorf("--json prints the result of one run: add --once")
		return exitUsage
	}
	if err := forward.ValidName(o.to); err != nil {
		a.errorf("--to: %v", err)
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}

	red := &connector.Redactor{}
	app := *a
	app.Stdout, app.Stderr = red.Writer(a.Stdout), red.Writer(a.Stderr)
	path := o.connectors
	if path == "" {
		path = filepath.Join(s.Root, connectorsFile)
	}
	file, err := connector.Load(path)
	if errors.Is(err, fs.ErrNotExist) {
		app.errorf("no connector configuration at %s: write one (see docs/connectors.md) or pass --connectors <file>", path)
		return exitInvalid
	}
	if err != nil {
		app.errorf("%v", err)
		return exitInvalid
	}
	env := connector.Env{
		UserAgent: "agent-tag/" + a.Version, Version: a.Version, Redactor: red, Now: time.Now,
		Logf: func(format string, args ...any) { app.errorf(format, args...) },
	}
	nt, err := file.EventTarget(o.to, all.Registry(), env)
	if err != nil {
		app.errorf("%v", err)
		return exitInvalid
	}
	if c, ok := nt.Target.(io.Closer); ok {
		defer c.Close()
	}

	dir, err := marker.Dir()
	if err != nil {
		app.errorf("%v", err)
		return exitInvalid
	}
	logs := forwardLogs(dir, o)
	f := &forward.Forwarder{
		Root: s.Root, Name: nt.Name, Type: nt.Type, Config: nt.Hash, Target: nt.Target, Logs: logs,
		Batch: o.batch, AcceptBreak: o.acceptBrk, FromNow: o.fromNow,
		Logf: func(format string, args ...any) { app.errorf(format, args...) },
	}
	unlock, err := forward.Lock(s.Root, nt.Name)
	if err != nil {
		app.errorf("%v", err)
		return exitInvalid
	}
	defer unlock()
	if err := f.Open(); err != nil {
		app.errorf("%v", err)
		return exitInvalid
	}
	if o.reset {
		if err := f.Reset(); err != nil {
			app.errorf("%v", err)
			return exitInvalid
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if o.once {
		res, err := f.Pump(ctx)
		return app.forwardReport(nt, f, res, err, *asJSON)
	}
	app.errorf("forwarding to %s (%s) every %s until stopped", nt.Name, nt.Type, o.interval)
	for {
		res, err := f.Pump(ctx)
		var be *forward.BreakError
		switch {
		case err == nil:
			if res.Sent+res.Dropped > 0 {
				app.errorf("sent %d events to %s%s", res.Sent, nt.Name, droppedNote(res.Dropped))
			}
		case errors.As(err, &be):
			app.errorf("%v", err)
			return exitInvalid
		case ctx.Err() != nil:
			app.errorf("stopped")
			return exitOK
		default:
			if res.Sent > 0 {
				app.errorf("sent %d events to %s", res.Sent, nt.Name)
			}
			app.errorf("%s: %s; trying again in %s", nt.Name, connector.Describe(nt.Name, err), o.interval)
		}
		if err := connector.SleepContext(ctx, o.interval); err != nil {
			app.errorf("stopped")
			return exitOK
		}
	}
}

func droppedNote(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" (%d too large for the target were dropped)", n)
}

// forwardLogs lists the logs to follow: the launch log and the action log of
// this account, and a gateway log when one is named.
func forwardLogs(dir string, o forwardOptions) []forward.Log {
	launch, action := launchlog.Path(dir), audit.Path(dir)
	if o.launch != "" {
		launch = o.launch
	}
	if o.action != "" {
		action = o.action
	}
	logs := []forward.Log{
		{Name: "launch", Path: launch, Decode: decodeLaunchLine},
		{Name: "action", Path: action, Decode: decodeActionLine},
	}
	if o.gateway != "" {
		logs = append(logs, forward.Log{Name: "gateway", Path: o.gateway, Decode: decodeGatewayLine})
	}
	return logs
}

// forwardReport prints the result of a run with --once.
func (a *App) forwardReport(nt connector.NamedEventTarget, f *forward.Forwarder, res forward.Result, err error, asJSON bool) int {
	st := f.State()
	if asJSON {
		out := map[string]any{
			"target": nt.Name, "type": nt.Type, "sent": res.Sent, "dropped": res.Dropped,
			"skipped_lines": res.Skipped, "per_log": res.PerLog, "ok": err == nil,
		}
		if err != nil {
			out["error"] = connector.Describe(nt.Name, err)
		}
		if st.Break != nil {
			out["break"] = st.Break
		}
		a.printJSON(out)
		if err != nil {
			return exitInvalid
		}
		return exitOK
	}
	if res.Sent > 0 || err == nil {
		fmt.Fprintf(a.Stdout, "sent %d events to %s", res.Sent, nt.Name)
		if len(res.PerLog) > 0 {
			first := true
			for _, name := range []string{"launch", "action", "gateway"} {
				if n := res.PerLog[name]; n > 0 {
					sep := ", "
					if first {
						sep, first = " (", false
					}
					fmt.Fprintf(a.Stdout, "%s%s %d", sep, name, n)
				}
			}
			if !first {
				fmt.Fprint(a.Stdout, ")")
			}
		}
		fmt.Fprintln(a.Stdout, droppedNote(res.Dropped))
	}
	if res.Skipped > 0 {
		a.errorf("note: %d lines were no records of their log and were skipped", res.Skipped)
	}
	if err != nil {
		a.errorf("%s", connector.Describe(nt.Name, err))
		return exitInvalid
	}
	return exitOK
}
