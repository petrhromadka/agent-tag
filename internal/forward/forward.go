package forward

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// DefaultBatch is the number of log records read and sent at a time.
const DefaultBatch = 200

// BreakError is a chain break the forwarder refused to go on past.
type BreakError struct{ Break Break }

func (e *BreakError) Error() string {
	b := e.Break
	where := b.Log + " log"
	if b.File != "" {
		where = b.File
	}
	if b.Seq > 0 {
		return fmt.Sprintf("chain break in %s at seq %d: %s; nothing after it was forwarded (look at it with 'agent-tag audit verify', then continue with --accept-break)", where, b.Seq, b.Detail)
	}
	return fmt.Sprintf("chain break in %s: %s; nothing after it was forwarded (look at it with 'agent-tag audit verify', then continue with --accept-break)", where, b.Detail)
}

// Forwarder sends the records of the logs to one event target.
type Forwarder struct {
	// Root is the state directory ($AGENT_TAG_HOME); the cursors live in its
	// forward/ directory.
	Root string
	// Name is the target's name in the connector configuration, Type its type
	// and Config the hash of its configuration.
	Name, Type, Config string
	Target             connector.EventTarget
	Logs               []Log
	// Batch is the log records read and sent at a time (DefaultBatch).
	Batch int
	// AcceptBreak goes on past a chain break (and a cursor whose line is gone)
	// instead of stopping at it.
	AcceptBreak bool
	// FromNow starts a log that has no cursor yet at its end instead of its
	// beginning.
	FromNow bool
	// Logf reports what the forwarder did that is not an error.
	Logf func(format string, args ...any)
	Now  func() time.Time

	st *State
}

func (f *Forwarder) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func (f *Forwarder) logf(format string, args ...any) {
	if f.Logf != nil {
		f.Logf(format, args...)
	}
}

// Open reads the state of the target, or starts one.
func (f *Forwarder) Open() error {
	if err := ValidName(f.Name); err != nil {
		return err
	}
	st, ok, err := Load(f.Root, f.Name)
	if err != nil {
		return err
	}
	if !ok {
		st = &State{Target: f.Name, Logs: map[string]*LogState{}}
	}
	if ok && st.Config != "" && f.Config != "" && st.Config != f.Config {
		f.logf("note: the configuration of target %s changed since the cursors were written; they are kept, so only what is new is sent (--reset sends everything again)", f.Name)
	}
	st.Type, st.Config = f.Type, f.Config
	for _, l := range f.Logs {
		ls := st.Logs[l.Name]
		if ls == nil {
			ls = &LogState{}
			st.Logs[l.Name] = ls
		}
		if ls.Path != "" && ls.Path != l.Path && !ls.Fresh() {
			f.logf("note: the %s log is now %s, it was %s; the cursor is kept and finds its line in the new file or reports a chain break", l.Name, l.Path, ls.Path)
		}
		ls.Path = l.Path
	}
	f.st = st
	if !ok {
		return Save(f.Root, st)
	}
	return nil
}

// State returns the forwarder's state (valid after Open).
func (f *Forwarder) State() *State { return f.st }

// Reset forgets the cursors: the next run sends every log from its start.
func (f *Forwarder) Reset() error {
	for _, ls := range f.st.Logs {
		ls.Position, ls.Sent = Position{}, 0
	}
	f.st.Break, f.st.Dropped = nil, 0
	return Save(f.Root, f.st)
}

// Result is what a pump delivered.
type Result struct {
	// Sent is the events the target accepted, Dropped those it could not send,
	// Skipped the lines of the logs that were no records.
	Sent, Dropped, Skipped int
	// Records is the lines read that made events.
	Records int
	PerLog  map[string]int
}

// Pump sends every record the target has not accepted, from every log, until
// the logs are caught up. It returns the target's first error, or, when the
// target accepted everything it was given, a *BreakError for the first log whose
// chain does not link (the other logs have been sent by then).
func (f *Forwarder) Pump(ctx context.Context) (Result, error) {
	res := Result{PerLog: map[string]int{}}
	batch := f.Batch
	if batch <= 0 {
		batch = DefaultBatch
	}
	var brk *BreakError
	for _, log := range f.Logs {
		ls := f.st.Logs[log.Name]
		for {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			sc, err := read(log, ls, batch, f.AcceptBreak, f.FromNow)
			if err != nil {
				return res, f.failed(fmt.Errorf("%s log: %w", log.Name, err))
			}
			res.Skipped += sc.skipped
			if sc.accepted != nil {
				f.st.Break = sc.accepted
				f.logf("note: going on past a chain break (--accept-break): %s log: %s", log.Name, sc.accepted.Detail)
			}
			sent, dropped, err := f.deliver(ctx, log, ls, sc)
			res.Sent += sent
			res.Dropped += dropped
			res.PerLog[log.Name] += sent
			if err != nil {
				return res, f.failed(err)
			}
			if sc.brk != nil {
				// the other logs go on; the break is reported when they are done
				sc.brk.At = f.now().UTC().Truncate(time.Second)
				if brk == nil {
					brk = &BreakError{Break: *sc.brk}
					f.st.Break = sc.brk
					f.st.LastError, f.st.LastErrorAt = brk.Error(), sc.brk.At
					if err := Save(f.Root, f.st); err != nil {
						return res, err
					}
				}
				break
			}
			if sc.eof {
				break
			}
		}
	}
	if brk != nil {
		return res, brk
	}
	return res, nil
}

// failed records an error in the state and returns it.
func (f *Forwarder) failed(err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	f.st.LastError, f.st.LastErrorAt = err.Error(), f.now().UTC().Truncate(time.Second)
	_ = Save(f.Root, f.st)
	return err
}

// ref says which line and which of its events an event of the batch came
// from.
type ref struct{ line, sub, n int }

// deliver sends the events of a scan and moves the cursor over what the
// target accepted. It returns the events accepted and dropped.
func (f *Forwarder) deliver(ctx context.Context, log Log, ls *LogState, sc *scan) (sent, dropped int, err error) {
	var events []siemfmt.Event
	var refs []ref
	skip := ls.Skip
	for i, r := range sc.recs {
		evs := r.events
		first := 0
		if i == 0 && skip > 0 {
			first = min(skip, len(evs))
		}
		for j := first; j < len(evs); j++ {
			events = append(events, evs[j])
			refs = append(refs, ref{line: i, sub: j, n: len(evs)})
		}
	}
	if len(sc.recs) == 0 {
		if sc.moved {
			return 0, 0, Save(f.Root, f.st)
		}
		return 0, 0, nil
	}
	last := sc.recs[len(sc.recs)-1].after
	if len(events) == 0 {
		ls.Position = last
		return 0, 0, Save(f.Root, f.st)
	}
	d, sendErr := f.Target.Send(ctx, events)
	done := min(max(d.Done, 0), len(events))
	if done > 0 {
		if done == len(events) {
			ls.Position = last
		} else if rf := refs[done-1]; rf.sub == rf.n-1 {
			// the cursor goes after the last line whose events were all
			// accepted ...
			ls.Position = sc.recs[rf.line].after
		} else {
			// ... or, when the batch ended inside a line, before that line, with
			// the events of it that were accepted
			before := sc.start
			if rf.line > 0 {
				before = sc.recs[rf.line-1].after
			}
			ls.Position = before
			ls.Skip = rf.sub + 1
		}
		sent = done - d.Dropped
		dropped = d.Dropped
		ls.Sent += uint64(max(sent, 0))
		f.st.Dropped += uint64(max(dropped, 0))
	}
	if sendErr == nil && done < len(events) {
		sendErr = fmt.Errorf("the target accepted %d of %d events and reported no error", done, len(events))
	}
	if sendErr != nil {
		f.st.LastError, f.st.LastErrorAt = sendErr.Error(), f.now().UTC().Truncate(time.Second)
		if err := Save(f.Root, f.st); err != nil {
			return sent, dropped, err
		}
		return sent, dropped, fmt.Errorf("%s log: %w", log.Name, sendErr)
	}
	f.st.LastSuccess = f.now().UTC().Truncate(time.Second)
	f.st.LastError, f.st.LastErrorAt = "", time.Time{}
	return sent, dropped, Save(f.Root, f.st)
}
