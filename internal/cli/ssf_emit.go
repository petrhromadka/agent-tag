package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/all"
	"github.com/petrhromadka/agent-tag/internal/enforce"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/ssf"
	"github.com/petrhromadka/agent-tag/internal/store"
)

// ssfRoot is the Shared Signals home of a store.
func ssfHome(s *store.Store) ssf.Home { return ssf.Home{Root: s.Root} }

// ssfConfig reads the Shared Signals configuration of the store: nil when
// this machine has none (the whole feature is off).
func ssfConfig(s *store.Store) (*ssf.Config, error) {
	return ssf.LoadConfig(ssfHome(s).ConfigPath())
}

// ssfSigner opens the key the transmitter signs with: an owner key for EdDSA,
// an RSA key made by 'keygen --ssf-rsa' for RS256.
func ssfSigner(s *store.Store, cfg *ssf.Config) (*ssf.Signer, error) {
	t := cfg.Transmitter
	if t.Alg != ssf.AlgRS256 {
		priv, err := s.LoadPrivate(t.Key)
		if err != nil {
			return nil, fmt.Errorf("the transmitter's signing key: %w (set \"key\" in %s)", err, ssfHome(s).ConfigPath())
		}
		return ssf.NewEd25519Signer(priv), nil
	}
	path := t.Key
	switch {
	case path == "":
		files, err := safefile.List(ssfHome(s).KeysDir(), "", ".key")
		if err != nil {
			return nil, err
		}
		if len(files) != 1 {
			return nil, fmt.Errorf("RS256 needs one RSA key in %s (make it with 'agent-tag keygen --ssf-rsa'), found %d; name one in \"key\"", ssfHome(s).KeysDir(), len(files))
		}
		path = files[0]
	case !strings.ContainsAny(path, `/\`) && !strings.HasSuffix(path, ".pem") && !strings.HasSuffix(path, ".key"):
		path = filepath.Join(ssfHome(s).KeysDir(), path+".key")
	default:
		path = cfg.Path(path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("the transmitter's RSA key: %w", err)
	}
	k, err := ssf.ParseRSAPrivate(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ssf.NewRSASigner(k), nil
}

// ssfPusher returns the push function of the transmitter: it loads the
// connector configuration the first time a push is needed and builds the
// ssf-push target of each push receiver once.
func (a *App) ssfPusher(s *store.Store, cfg *ssf.Config) ssf.PushFunc {
	var mu sync.Mutex
	var file *connector.File
	var loadErr error
	loaded := false
	targets := map[string]connector.SignalTarget{}
	red := &connector.Redactor{}
	return func(ctx context.Context, st ssf.Stream, set []byte, jti string) error {
		mu.Lock()
		defer mu.Unlock()
		if !loaded {
			loaded = true
			path := cfg.Transmitter.Connectors
			if path == "" {
				path = filepath.Join(s.Root, connectorsFile)
			} else {
				path = cfg.Path(path)
			}
			if file, loadErr = connector.Load(path); errors.Is(loadErr, os.ErrNotExist) {
				loadErr = fmt.Errorf("no connector configuration at %s: the push target %q of receiver %s is defined there (docs/shared-signals.md)", path, st.Target, st.Name)
			}
		}
		if loadErr != nil {
			return loadErr
		}
		t, ok := targets[st.Target]
		if !ok {
			env := connector.Env{
				UserAgent: "agent-tag/" + a.Version, Version: a.Version, Redactor: red, Now: time.Now,
				Logf: func(format string, args ...any) { a.errorf("note: "+format, args...) },
			}
			nt, err := file.SignalTarget(st.Target, all.Registry(), env)
			if err != nil {
				return err
			}
			t = nt.Target
			targets[st.Target] = t
		}
		if err := t.Deliver(ctx, set, jti); err != nil {
			return errors.New(red.Redact(connector.Describe(st.Target, err)))
		}
		return nil
	}
}

// ssfEmitter returns the emitter of the store's configuration, or nil when the
// machine has no transmitter configured (the feature is off). A configuration
// that cannot be read or signed with is reported and also gives nil.
func (a *App) ssfEmitter(s *store.Store) *ssf.Emitter {
	cfg, err := ssfConfig(s)
	if err != nil {
		a.errorf("note: Shared Signals are not sent: %v", err)
		return nil
	}
	if cfg == nil || cfg.Transmitter == nil {
		return nil
	}
	signer, err := ssfSigner(s, cfg)
	if err != nil {
		a.errorf("note: Shared Signals are not sent: %v", err)
		return nil
	}
	return &ssf.Emitter{Home: ssfHome(s), Config: cfg, Signer: signer, Push: a.ssfPusher(s, cfg)}
}

// ssfEmit sends the SETs of an occurrence to every configured receiver and
// records each in the launch log. It returns the deliveries; with no
// transmitter configured it does nothing.
func (a *App) ssfEmit(e *ssf.Emitter, occ ssf.Occurrence) []ssf.Delivery {
	if e == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	ds := e.Emit(ctx, occ)
	a.ssfRecordEmit(occ, ds)
	return ds
}

// ssfRecordEmit appends an ssf-emit record per delivery to the launch log and
// tells the user about the ones that failed.
func (a *App) ssfRecordEmit(occ ssf.Occurrence, ds []ssf.Delivery) {
	dir, err := marker.Dir()
	if err != nil {
		return
	}
	path := launchlog.Path(dir)
	host, _ := os.Hostname()
	for _, d := range ds {
		if d.Outcome == ssf.OutcomeSkipped {
			continue
		}
		detail := fmt.Sprintf("%s to receiver %s as %s, subject %s", d.Event, d.Receiver, d.Delivery, d.Subject)
		if d.Error != "" {
			detail += ": " + oneLine(d.Error)
		}
		rec := launchlog.Record{
			Event: launchlog.SSFEmit, Time: marker.Precise(time.Now()), Host: host, TagID: occ.TagID, LaunchID: occ.LaunchID,
			Reason: d.Event, Action: d.Delivery, Outcome: d.Outcome, Receiver: d.Receiver, JTI: d.JTI, Detail: detail,
		}
		if err := launchlog.Append(path, rec); err != nil {
			a.errorf("cannot write launch log %s: %v", path, err)
		}
		if d.Outcome == ssf.OutcomeFailed {
			a.errorf("ssf: %s to %s failed: %s (the SET is kept in %s; 'agent-tag ssf flush' sends it again)", d.Event, d.Receiver, oneLine(d.Error), d.Path)
		}
	}
}

// ssfOccurrenceOf makes the occurrence of an enforced record: the stop (or
// report) of 'watch --enforce' of one agent. A record whose reason is itself a
// Shared Signals event is not sent on, and report mode sends nothing: no
// session was revoked.
func ssfOccurrenceOf(r launchlog.Record, links map[string]string) (ssf.Occurrence, bool) {
	if r.Event != launchlog.Enforced || enforce.IsSSF(r.Reason) {
		return ssf.Occurrence{}, false
	}
	if r.Outcome != launchlog.OutcomeTerminated && r.Outcome != launchlog.OutcomeKilled {
		return ssf.Occurrence{}, false
	}
	if r.TagID == "" {
		return ssf.Occurrence{}, false
	}
	kind := ssf.KindStop
	if r.Reason == reconcile.ReasonExpired {
		kind = ssf.KindExpiry
	}
	at, _ := time.Parse(time.RFC3339Nano, r.Time)
	return ssf.Occurrence{Kind: kind, TagID: r.TagID, LaunchID: r.LaunchID, Links: links, Reason: r.Reason, Detail: r.Detail, At: at}, true
}

// ssfWatch is the transmitter side of 'watch' and 'enforce': it sends a SET for
// each stop and for each verdict that went from verified to claim-invalid. It
// is nil when this machine sends no signals.
type ssfWatch struct {
	a       *App
	emitter *ssf.Emitter
	// prev is the state before the scan (see remember): a verdict change counts
	// only when the agent was verified before it.
	prev map[watchKey]launchlog.Record
}

// newSSFWatch returns the transmitter side of watch, or nil.
func (a *App) newSSFWatch(s *store.Store) *ssfWatch {
	e := a.ssfEmitter(s)
	if e == nil {
		return nil
	}
	return &ssfWatch{a: a, emitter: e}
}

// remember keeps the verdicts of the state before a scan, so that diffWatch's
// agent-change records can be compared with them.
func (w *ssfWatch) remember(state []watchState) {
	if w == nil {
		return
	}
	w.prev = map[watchKey]launchlog.Record{}
	for _, st := range state {
		w.prev[st.key] = st.rec
	}
}

// emit sends the SETs of the records a pass wrote: the enforced ones (stops),
// and the verdict changes that no enforced record covers.
func (w *ssfWatch) emit(res *scanResult, changes, enforced []launchlog.Record) {
	if w == nil {
		return
	}
	links := map[string]map[string]string{}
	for i := range res.rep.Processes {
		if row := &res.rep.Processes[i]; row.TagID != "" && len(row.Links) > 0 {
			links[row.TagID] = row.Links
		}
	}
	covered := map[watchKey]bool{}
	for _, r := range enforced {
		if start, ok := parseStart(r.AgentStart); ok {
			covered[watchKey{r.AgentPID, start}] = true
		}
		if occ, ok := ssfOccurrenceOf(r, links[r.TagID]); ok {
			w.a.ssfEmit(w.emitter, occ)
		}
	}
	for _, r := range changes {
		if r.Event != launchlog.AgentChange || r.Verdict != reconcile.ClaimInvalid || r.TagID == "" {
			continue
		}
		start, ok := parseStart(r.AgentStart)
		if !ok || covered[watchKey{r.AgentPID, start}] {
			continue
		}
		old, had := w.prev[watchKey{r.AgentPID, start}]
		if !had || old.Verdict != reconcile.Verified {
			continue
		}
		at, _ := time.Parse(time.RFC3339Nano, r.Time)
		w.a.ssfEmit(w.emitter, ssf.Occurrence{Kind: ssf.KindVerdict, TagID: r.TagID, Links: links[r.TagID], Reason: r.Reason, Detail: r.Detail, At: at})
	}
}

// ssfState reads the received SETs that revoke, for the enforcer, on every
// pass. A machine with no receiver configured reads nothing.
func ssfState(s *store.Store) func() ssf.State {
	return func() ssf.State {
		cfg, err := ssfConfig(s)
		if err != nil || cfg == nil || cfg.Receiver == nil {
			return ssf.State{}
		}
		return ssf.ReadState(ssfHome(s), cfg, time.Now())
	}
}

// ssfFinding is the finding for a tagged agent that a received Shared Signals
// event revokes: a session-revoked event for a session that started before it,
// a credential-change that revokes, a credential-compromise.
func ssfFinding(row *reconcile.Row, st ssf.State) (enforce.Finding, bool) {
	if len(st.Entries) == 0 || row.TagID == "" {
		return enforce.Finding{}, false
	}
	start, _ := parseStart(row.Start)
	e := st.For(ssf.Target{TagID: row.TagID, LaunchID: row.LaunchID, Links: row.Links}, start)
	if e == nil {
		return enforce.Finding{}, false
	}
	detail := e.Label()
	if e.Reason != "" {
		detail += ": " + oneLine(e.Reason)
	}
	return enforce.Finding{Reason: enforce.ReasonSSFPrefix + e.Event, Detail: detail, Row: row}, true
}
