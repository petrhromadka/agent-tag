package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/all"
	"github.com/petrhromadka/agent-tag/internal/forward"
)

// sinkProbeTimeout bounds the reachability check of one event target.
const sinkProbeTimeout = 10 * time.Second

// lagGrace is how long a forwarder may leave records behind before doctor and
// top call the sink lagging: a forwarder that follows the logs is a poll
// behind all the time.
const lagGrace = time.Minute

// sink is the state of one event target as doctor and top show it.
type sink struct {
	Name, Type string
	// Started says a forward has written a cursor.
	Started bool
	// Behind is the records not yet accepted, over every log; Capped says the
	// count stopped at forward.MaxBehindCount; Lost says a cursor's line is not
	// in its log any more.
	Behind int
	Capped bool
	Lost   []string
	// LastSuccess is when the target last accepted events; LastError the last
	// failure not followed by a success.
	LastSuccess time.Time
	LastError   string
	Updated     time.Time
	Break       *forward.Break
	Dropped     uint64
}

// sinkStates reads the state of every target that has a cursor or is
// configured as an event target in the connector configuration.
func sinkStates(root string) (sinks []sink, file *connector.File, ferr error) {
	names := map[string]string{}
	reg := all.Registry()
	file, ferr = connector.Load(filepath.Join(root, connectorsFile))
	if ferr == nil {
		for _, n := range file.EventTargets(reg) {
			typ, _ := file.TargetType(n)
			names[n] = typ
		}
	}
	for _, n := range forward.Targets(root) {
		if _, ok := names[n]; !ok {
			names[n] = ""
		}
	}
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	for _, n := range list {
		s := sink{Name: n, Type: names[n]}
		st, ok, err := forward.Load(root, n)
		if err != nil {
			s.LastError = err.Error()
			sinks = append(sinks, s)
			continue
		}
		if ok {
			s.Started = true
			if s.Type == "" {
				s.Type = st.Type
			}
			s.LastSuccess, s.Updated, s.Break, s.Dropped = st.LastSuccess, st.Updated, st.Break, st.Dropped
			if st.LastError != "" {
				s.LastError = st.LastError
			}
			logs := make([]string, 0, len(st.Logs))
			for name := range st.Logs {
				logs = append(logs, name)
			}
			sort.Strings(logs)
			for _, name := range logs {
				ls := st.Logs[name]
				n, capped, err := forward.Behind(ls.Path, ls)
				switch {
				case errors.Is(err, forward.ErrCursorLost):
					s.Lost = append(s.Lost, name)
				case err != nil:
					s.LastError = err.Error()
				default:
					s.Behind += n
					s.Capped = s.Capped || capped
				}
			}
		}
		sinks = append(sinks, s)
	}
	return sinks, file, ferr
}

// lagging reports whether the sink has records behind it that nothing is
// working off.
func (s sink) lagging(now time.Time) bool {
	if s.Behind == 0 {
		return false
	}
	last := s.LastSuccess
	if s.Updated.After(last) {
		last = s.Updated
	}
	return last.IsZero() || now.Sub(last) > lagGrace
}

func (s sink) behindText() string {
	if s.Capped {
		return fmt.Sprintf("%d+", s.Behind)
	}
	return strconv.Itoa(s.Behind)
}

// forwarding checks the event targets: that a forward has run, how long ago it
// last succeeded, how far it is behind, and that the sink answers.
func (r *doctorRun) forwarding() {
	sinks, file, ferr := sinkStates(r.s.Root)
	if len(sinks) == 0 {
		return
	}
	r.section = "Event forwarding"
	reg := all.Registry()
	for _, s := range sinks {
		name := "sink " + s.Name
		if s.Type != "" {
			name += " (" + s.Type + ")"
		}
		fix := "agent-tag forward --to " + s.Name
		var problems []string
		status := checkPass
		switch {
		case s.Break != nil && !s.Break.Accepted:
			r.fail(name, "look at the log with 'agent-tag audit verify', then continue with 'agent-tag forward --to "+s.Name+" --accept-break'", "stopped at a chain break in the %s log: %s", s.Break.Log, s.Break.Detail)
			continue
		case len(s.Lost) > 0:
			r.fail(name, "the log was replaced or rotated away after it was forwarded; look at it with 'agent-tag audit verify', then 'agent-tag forward --to "+s.Name+" --accept-break'", "the cursor's line is not in the %s log any more", strings.Join(s.Lost, ", "))
			continue
		case !s.Started:
			r.warn(name, "run '"+fix+"' (--once from cron, or without it as a service)", "configured, but no forward has run: its cursor does not exist yet")
			continue
		}
		detail := "last success " + sinceText(r.now, s.LastSuccess)
		if s.Behind > 0 {
			detail += fmt.Sprintf(", %s records behind", s.behindText())
		} else {
			detail += ", caught up"
		}
		if s.Break != nil {
			detail += fmt.Sprintf("; went on past a chain break in the %s log (accepted)", s.Break.Log)
		}
		if s.Dropped > 0 {
			detail += fmt.Sprintf("; %d events too large for the target were dropped", s.Dropped)
		}
		if s.LastError != "" {
			status = checkWarn
			problems = append(problems, "the last attempt failed: "+s.LastError)
		}
		if s.lagging(r.now) {
			status = checkWarn
			problems = append(problems, "records are waiting and nothing is sending them")
		}
		reach := ""
		if !r.offline && file != nil && ferr == nil && file.Targets[s.Name] != nil {
			if err := probeSink(r, file, reg, s.Name); err == nil {
				reach = "reachable"
			} else if errors.Is(err, connector.ErrUnverifiable) {
				reach = "not checkable (UDP)"
			} else {
				status = checkWarn
				problems = append(problems, "not reachable: "+err.Error())
			}
		}
		if reach != "" {
			detail += ", " + reach
		}
		if len(problems) > 0 {
			detail += " - " + strings.Join(problems, "; ")
		}
		fixText := ""
		if status != checkPass {
			fixText = "check the sink and the credentials, then '" + fix + " --once'"
		}
		r.add(status, name, detail, fixText)
	}
}

// probeSink builds the target of the configuration and checks it.
func probeSink(r *doctorRun, file *connector.File, reg connector.Registry, name string) error {
	red := &connector.Redactor{}
	env := connector.Env{UserAgent: "agent-tag/" + r.a.Version, Version: r.a.Version, Redactor: red, Now: time.Now}
	nt, err := file.EventTarget(name, reg, env)
	if err != nil {
		return errors.New(red.Redact(connector.Describe(name, err)))
	}
	ctx, cancel := context.WithTimeout(context.Background(), sinkProbeTimeout)
	defer cancel()
	err = nt.Target.Check(ctx)
	if c, ok := nt.Target.(interface{ Close() error }); ok {
		_ = c.Close()
	}
	if err != nil {
		if errors.Is(err, connector.ErrUnverifiable) {
			return err
		}
		return errors.New(red.Redact(connector.Describe(name, err)))
	}
	return nil
}

// sinceText says how long ago a time was, or "never".
func sinceText(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return ago(now.Sub(t)) + " ago"
}
