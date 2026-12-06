package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/all"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// Defaults of the connector files, relative to the state directory.
const (
	connectorsFile = "connectors.json"
	connectorState = "connector-state"
)

// connectorOptions are the flags of reconcile --from and --push.
type connectorOptions struct {
	from, push        []string
	file, state       string
	lookback, overlap time.Duration
	interval          time.Duration
	// since and until set an explicit window: pulled once, without
	// checkpoints or spool.
	since, until time.Time
}

// reconcileConnectors runs reconcile with sources and targets of the
// connector configuration: once, or every interval until it is stopped.
// Everything it prints goes through the redactor of the secrets the
// connectors resolved.
func (a *App) reconcileConnectors(job *reconcileJob, o connectorOptions) int {
	red := &connector.Redactor{}
	app := *a
	app.Stdout, app.Stderr = red.Writer(a.Stdout), red.Writer(a.Stderr)
	job.a = &app

	path := o.file
	if path == "" {
		path = filepath.Join(job.s.Root, connectorsFile)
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
		UserAgent: "agent-tag/" + a.Version, Redactor: red, Now: time.Now,
		Logf: func(format string, args ...any) { app.errorf(format, args...) },
	}
	reg := all.Registry()
	runner := &connector.Runner{Lookback: o.lookback, Overlap: o.overlap, Logf: env.Logf}
	seen := map[string]bool{}
	for _, name := range o.from {
		if seen["from "+name] {
			app.errorf("--from %s is given twice", name)
			return exitUsage
		}
		seen["from "+name] = true
		s, err := file.Source(name, reg, env)
		if err != nil {
			app.errorf("%v", err)
			return exitInvalid
		}
		if s.Inventory != nil {
			runner.Inventories = append(runner.Inventories, s)
			continue
		}
		runner.Sources = append(runner.Sources, s)
	}
	for _, name := range o.push {
		if seen["push "+name] {
			app.errorf("--push %s is given twice", name)
			return exitUsage
		}
		seen["push "+name] = true
		t, err := file.Target(name, reg, env)
		if err != nil {
			app.errorf("%v", err)
			return exitInvalid
		}
		runner.Targets = append(runner.Targets, t)
	}
	explicit := !o.since.IsZero()
	if explicit && len(runner.Targets) > 0 {
		app.errorf("note: --since: the targets get the verdicts of this window only, in place of the lookback the scheduled runs push")
	}
	if !explicit && len(runner.Sources) > 0 {
		dir := o.state
		if dir == "" {
			dir = filepath.Join(job.s.Root, connectorState)
		}
		runner.State = &connector.State{Dir: dir}
		unlock, err := runner.State.Lock()
		if err != nil {
			app.errorf("%v", err)
			return exitInvalid
		}
		defer unlock()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if o.interval == 0 {
		if !job.cycle(ctx, runner, o, false) {
			return exitInvalid
		}
		return exitOK
	}
	app.errorf("running every %s until stopped", o.interval)
	for {
		start := time.Now()
		job.cycle(ctx, runner, o, true)
		next := start.Add(o.interval)
		if err := connector.SleepContext(ctx, time.Until(next)); err != nil {
			app.errorf("stopped")
			return exitOK
		}
	}
}

// cycle pulls, reconciles and pushes once, and reports whether every step
// succeeded. When a source fails, the verdicts are still written to --out
// and stdout, but not pushed: the targets keep the lookup of the last
// complete run, which is stale but not wrong, instead of one that lacks the
// failed source's processes (on a first run or with --since, all of them).
func (j *reconcileJob) cycle(ctx context.Context, runner *connector.Runner, o connectorOptions, brief bool) bool {
	a := j.a
	now := time.Now().UTC().Truncate(time.Second)
	ok := true
	var more func(r *reconcile.Reconciler) error
	if o.since.IsZero() {
		for _, res := range runner.Pull(ctx, now) {
			ok = ok && res.Err == nil
		}
		cutoff := runner.Cutoff(now)
		more = func(r *reconcile.Reconciler) error {
			for _, s := range runner.Sources {
				if err := runner.State.Events(s.Name, cutoff, r.AddInput(s.Type, "connector "+s.Name, j.device)); err != nil {
					return fmt.Errorf("the pulled events of %s: %w", s.Name, err)
				}
			}
			return nil
		}
	} else {
		w := connector.Window{From: o.since, To: o.until}
		bufs := make([]*connector.Buffer, len(runner.Sources))
		for i, s := range runner.Sources {
			bufs[i] = &connector.Buffer{}
			if err := connector.PullInto(ctx, s.Source, w, bufs[i]); err != nil {
				a.errorf("source %s: %s", s.Name, connector.Describe(s.Name, err))
				ok = false
			} else {
				a.errorf("source %s: %d events from %s", s.Name, len(bufs[i].Events), w)
			}
		}
		more = func(r *reconcile.Reconciler) error {
			for i, s := range runner.Sources {
				emit := r.AddInput(s.Type, "connector "+s.Name, j.device)
				for _, e := range bufs[i].Events {
					if err := emit(e); err != nil {
						return err
					}
				}
			}
			return nil
		}
	}
	// An inventory is a snapshot of now, with or without an explicit window.
	// A part of one that failed is left out of the report: it would make
	// every agent of the missing part look not inventoried.
	if invs := runner.PullInventories(ctx); len(invs) > 0 {
		for _, res := range invs {
			if res.Err != nil {
				ok = false
				a.errorf("source %s: its inventory is left out of the report, which would otherwise list agents it did not read as not inventoried", res.Name)
			}
		}
		prev := more
		more = func(r *reconcile.Reconciler) error {
			if prev != nil {
				if err := prev(r); err != nil {
					return err
				}
			}
			for _, res := range invs {
				if res.Err != nil {
					continue
				}
				add := r.AddInventory(res.Type, "connector "+res.Name, j.device)
				for _, agent := range res.Agents {
					if err := add(agent); err != nil {
						return err
					}
				}
			}
			return nil
		}
	}
	if ctx.Err() != nil {
		return false
	}
	cfg, err := j.config(now)
	if err != nil {
		a.errorf("%v", err)
		return false
	}
	rep, err := j.reconcile(cfg, more)
	if err != nil {
		a.errorf("%v", err)
		return false
	}
	pulled := ok
	if err := j.write(rep, brief); err != nil {
		a.errorf("%v", err)
		ok = false
	}
	if len(runner.Targets) > 0 && !pulled {
		a.errorf("not pushing: a source failed, so the targets keep the verdicts of the last complete run")
	}
	if len(runner.Targets) > 0 && pulled {
		v, err := connector.NewVerdicts(rep, now)
		if err != nil {
			a.errorf("%v", err)
			return false
		}
		for _, res := range runner.Push(ctx, v) {
			ok = ok && res.Err == nil
		}
	}
	if !ok {
		a.errorf("the run had errors (see above)")
	}
	return ok
}
