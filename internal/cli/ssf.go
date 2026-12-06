package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/ssf"
	"github.com/petrhromadka/agent-tag/internal/store"
)

const ssfUsage = `Usage: agent-tag ssf serve|receive|emit|flush|status|clear|verify|jwks [flags]

  agent-tag ssf serve [--listen 127.0.0.1:8936]
  agent-tag ssf receive [--dir <inbox>] [--listen 127.0.0.1:8935] [--poll <url>] [--once]
  agent-tag ssf emit <tag id> --kind revoke|status-flip|expiry|stop|verdict-change
  agent-tag ssf flush
  agent-tag ssf status
  agent-tag ssf clear [<jti>|--all]
  agent-tag ssf verify <file|->
  agent-tag ssf jwks

The OpenID Shared Signals Framework side of agent-tag (docs/shared-signals.md): the transmitter sends a
Security Event Token (SET) with a CAEP or RISC event when a tag is revoked or a running agent is stopped
or fails its tag, and the receiver turns a SET that revokes a tag, an Entra agent id or a SPIFFE ID into
a revocation that 'watch --enforce' and the gateway honour. serve is the poll endpoint (RFC 8936) of the
transmitter; receive takes SETs in from a directory, a push endpoint (RFC 8935) or a poll; flush sends
again what a push could not deliver. Both sides are configured in ssf.json in the state directory.
Run 'agent-tag help ssf <subcommand>' for the flags.

Example:
  agent-tag ssf status
`

func (a *App) ssfCmd(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, ssfUsage)
		return exitUsage
	}
	switch args[0] {
	case "serve":
		return a.ssfServe(args[1:])
	case "receive":
		return a.ssfReceive(args[1:])
	case "emit":
		return a.ssfEmitCmd(args[1:])
	case "flush":
		return a.ssfFlush(args[1:])
	case "status":
		return a.ssfStatus(args[1:])
	case "clear":
		return a.ssfClear(args[1:])
	case "verify":
		return a.ssfVerify(args[1:])
	case "jwks":
		return a.ssfJWKS(args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(a.Stdout, ssfUsage)
		return exitOK
	}
	a.errorf("ssf: unknown subcommand %q (want serve, receive, emit, flush, status, clear, verify or jwks)", args[0])
	fmt.Fprint(a.Stderr, ssfUsage)
	return exitUsage
}

// ssfOpen opens the store and reads the configuration (--config, else ssf.json
// in the state directory). A missing file is an error here: these commands only
// make sense on a machine that is set up for Shared Signals.
func (a *App) ssfOpen(home, path string) (*store.Store, *ssf.Config, bool) {
	s, ok := a.open(home)
	if !ok {
		return nil, nil, false
	}
	if path == "" {
		path = ssfHome(s).ConfigPath()
	}
	cfg, err := ssf.LoadConfig(path)
	switch {
	case err != nil:
		a.errorf("%v", err)
		return nil, nil, false
	case cfg == nil:
		a.failf("write the configuration (docs/shared-signals.md has an example), or name it with --config", "no Shared Signals configuration at %s", path)
		return nil, nil, false
	}
	return s, cfg, true
}

// ssfSecret resolves an env:NAME or file:PATH reference.
func ssfSecret(ref, dir string) (string, error) {
	sec, err := connector.ResolveSecret(connector.SecretRef(ref), dir)
	if err != nil {
		return "", err
	}
	return sec.Reveal(), nil
}

// ---------------------------------------------------------------- serve

func (a *App) ssfServe(args []string) int {
	fs, home := a.flags("ssf serve")
	cfgPath := fs.String("config", "", "the Shared Signals configuration (default ssf.json in the state directory)")
	listen := fs.String("listen", "127.0.0.1:8936", "loopback address to serve on; put a TLS terminator in front of it to serve a network")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	s, cfg, ok := a.ssfOpen(*home, *cfgPath)
	if !ok {
		return exitInvalid
	}
	if cfg.Transmitter == nil {
		a.errorf("the configuration has no transmitter section: there is nothing to serve")
		return exitInvalid
	}
	signer, err := ssfSigner(s, cfg)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	ln, err := ssf.ListenLoopback(*listen)
	if err != nil {
		a.errorf("--listen: %v", err)
		return exitUsage
	}
	logPath := a.launchLogPath()
	srv := &ssf.Server{
		Home: ssfHome(s), Config: cfg, Signer: signer,
		Bearer: func(st ssf.Stream) (string, error) { return ssfSecret(st.Bearer, cfg.Dir()) },
		Logf:   func(format string, args ...any) { a.errorf(format, args...) },
		OnPoll: func(receiver string, acked []string, errs map[string]ssf.PollErr) {
			host, _ := os.Hostname()
			for _, jti := range acked {
				a.appendLaunch(logPath, launchlog.Record{Event: launchlog.SSFEmit, Time: marker.Precise(time.Now()), Host: host, Action: ssf.DeliverPoll,
					Outcome: "acknowledged", Receiver: receiver, JTI: jti, Detail: "receiver " + receiver + " acknowledged the SET"})
			}
			for jti, e := range errs {
				a.appendLaunch(logPath, launchlog.Record{Event: launchlog.SSFEmit, Time: marker.Precise(time.Now()), Host: host, Action: ssf.DeliverPoll,
					Outcome: ssf.OutcomeFailed, Receiver: receiver, JTI: jti, Reason: e.Err, Detail: "receiver " + receiver + " could not use the SET: " + oneLine(e.Err+" "+e.Description)})
			}
		},
	}
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	polls := 0
	for _, r := range cfg.Transmitter.Receivers {
		if r.Delivery == ssf.DeliverPoll {
			polls++
			fmt.Fprintf(a.Stdout, "poll endpoint of %s: http://%s/ssf/poll/%s\n", r.Name, ln.Addr(), r.Name)
		}
	}
	if polls == 0 {
		a.errorf("note: no receiver of the configuration polls (delivery poll); serving the metadata and the keys only")
	}
	fmt.Fprintf(a.Stdout, "transmitter metadata: http://%s%s\nkeys:                 http://%s/%s\n", ln.Addr(), ssf.WellKnownPath(cfg.Transmitter.Issuer), ln.Addr(), ssf.JWKSName)
	return a.serveUntilSignal(httpSrv, ln)
}

// serveUntilSignal serves until an interrupt or SIGTERM, then shuts down.
func (a *App) serveUntilSignal(srv *http.Server, ln net.Listener) int {
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	stop := watchSignals()
	select {
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.errorf("%v", err)
			return exitInvalid
		}
	case <-stop:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	return exitOK
}

// launchLogPath returns the launch log of this account, or "" when it cannot be
// located.
func (a *App) launchLogPath() string {
	dir, err := marker.Dir()
	if err != nil {
		return ""
	}
	return launchlog.Path(dir)
}

// appendLaunch appends a record to the launch log, reporting a failure once
// per call.
func (a *App) appendLaunch(path string, r launchlog.Record) {
	if path == "" {
		return
	}
	if err := launchlog.Append(path, r); err != nil {
		a.errorf("cannot write launch log %s: %v", path, err)
	}
}

// ---------------------------------------------------------------- receive

// ssfReceiveRecord is the launch log record of what became of a SET.
func ssfReceiveRecord(source string, compact string, acc *ssf.Accepted, err error) launchlog.Record {
	host, _ := os.Hostname()
	r := launchlog.Record{Event: launchlog.SSFReceive, Time: marker.Precise(time.Now()), Host: host, Action: source}
	if set, perr := ssf.ParseSET(compact); perr == nil {
		r.Issuer, r.JTI = set.Issuer, set.JTI
		r.Detail = "subject " + set.Subject.String()
	}
	var rej *ssf.RejectError
	switch {
	case errors.As(err, &rej):
		r.Outcome, r.Reason = launchlog.SSFRejected, rej.Code
		r.Detail = oneLine(strings.TrimSpace(r.Detail + ": " + rej.Detail))
	case err != nil:
		r.Outcome, r.Reason, r.Detail = launchlog.SSFRejected, "error", oneLine(err.Error())
	case acc.Revokes == "":
		r.Outcome, r.Reason = launchlog.SSFIgnored, acc.Event
		r.Detail += ": the event revokes nothing agent-tag acts on"
	default:
		r.Outcome, r.Reason = launchlog.SSFAccepted, acc.Event
		r.Detail += ", revokes the " + acc.Revokes
		// A tag id as the subject names the tag in the record.
		if acc.SET.Subject.Format == ssf.FormatOpaque && strings.HasPrefix(acc.SET.Subject.ID, "agt") {
			r.TagID = acc.SET.Subject.ID
		}
	}
	return r
}

// ssfIntakeLine is what receive prints for one SET.
type ssfIntakeLine struct {
	Source  string `json:"source"`
	Outcome string `json:"outcome"`
	Event   string `json:"event,omitempty"`
	Issuer  string `json:"issuer,omitempty"`
	JTI     string `json:"jti,omitempty"`
	Subject string `json:"subject,omitempty"`
	Revokes string `json:"revokes,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Error   string `json:"error,omitempty"`
}

func lineOf(source string, acc *ssf.Accepted, err error) ssfIntakeLine {
	l := ssfIntakeLine{Source: source}
	var rej *ssf.RejectError
	switch {
	case errors.As(err, &rej):
		l.Outcome, l.Reason, l.Error = launchlog.SSFRejected, rej.Code, rej.Detail
	case err != nil:
		l.Outcome, l.Error = launchlog.SSFRejected, err.Error()
	default:
		l.Outcome, l.Event, l.Issuer, l.JTI = launchlog.SSFAccepted, acc.Event, acc.SET.Issuer, acc.SET.JTI
		l.Subject, l.Revokes = acc.SET.Subject.String(), acc.Revokes
		if acc.Revokes == "" {
			l.Outcome = launchlog.SSFIgnored
		}
	}
	return l
}

func (a *App) ssfReceive(args []string) int {
	fs, home := a.flags("ssf receive")
	cfgPath := fs.String("config", "", "the Shared Signals configuration (default ssf.json in the state directory)")
	dir := fs.String("dir", "", "a directory of SET files (one compact SET per file) to take in; accepted files move to accepted/, refused ones to rejected/")
	listen := fs.String("listen", "", "loopback address of a push endpoint (RFC 8935), POST /ssf/events, for example 127.0.0.1:8935; put a TLS terminator in front of it to serve a network")
	poll := fs.String("poll", "", "URL of a transmitter's poll endpoint (RFC 8936) to take SETs from (https, or http to a loopback address)")
	bearer := fs.String("bearer", "", "env:NAME or file:PATH of the bearer token: the token --poll sends, and the token a push to --listen must carry")
	once := fs.Bool("once", false, "take in what is there once and stop (a push endpoint is not served)")
	interval := fs.Duration("interval", 5*time.Second, "time between looks at --dir and --poll (at least 1s)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || (*dir == "" && *listen == "" && *poll == "") {
		a.failf("name where SETs come from: --dir, --listen or --poll", "ssf receive needs a source")
		return exitUsage
	}
	if *once && *listen != "" {
		a.errorf("--once and --listen exclude each other: a push endpoint serves until stopped")
		return exitUsage
	}
	if *interval < time.Second {
		a.errorf("--interval must be at least 1s")
		return exitUsage
	}
	s, cfg, ok := a.ssfOpen(*home, *cfgPath)
	if !ok {
		return exitInvalid
	}
	if cfg.Receiver == nil {
		a.errorf("the configuration has no receiver section: name the transmitters to trust")
		return exitInvalid
	}
	rx, err := ssf.NewReceiver(ssfHome(s), cfg)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	token := ""
	if *bearer != "" {
		if token, err = ssfSecret(*bearer, ""); err != nil {
			a.errorf("--bearer: %v", err)
			return exitUsage
		}
	}
	logPath := a.launchLogPath()
	var mu sync.Mutex
	report := func(source, how, compact string, acc *ssf.Accepted, err error) {
		mu.Lock()
		defer mu.Unlock()
		a.appendLaunch(logPath, ssfReceiveRecord(how, compact, acc, err))
		l := lineOf(source, acc, err)
		if *asJSON {
			b, _ := json.Marshal(l)
			fmt.Fprintln(a.Stdout, string(b))
			return
		}
		fmt.Fprintln(a.Stdout, describeIntake(l))
	}
	pass := func() int {
		failed := 0
		if *dir != "" {
			res, err := ssf.ScanDir(*dir, rx)
			if err != nil {
				a.errorf("--dir: %v", err)
				failed++
			}
			for _, r := range res {
				report(r.Source, ssf.DeliverFile, r.Compact, r.Accepted, r.Err)
			}
		}
		if *poll != "" {
			p := &ssf.Poller{URL: *poll, Bearer: token, UserAgent: "agent-tag/" + a.Version}
			res, err := p.Poll(context.Background(), rx)
			for _, r := range res {
				report(r.Source, ssf.DeliverPoll, r.Compact, r.Accepted, r.Err)
			}
			if err != nil {
				a.errorf("--poll: %v", err)
				failed++
			}
		}
		rx.PruneSeen()
		return failed
	}
	if *once {
		if pass() > 0 {
			return exitInvalid
		}
		return exitOK
	}
	var httpSrv *http.Server
	var errc chan error
	if *listen != "" {
		ln, err := ssf.ListenLoopback(*listen)
		if err != nil {
			a.errorf("--listen: %v", err)
			return exitUsage
		}
		push := &ssf.Push{Receiver: rx, OnResult: func(compact string, acc *ssf.Accepted, err error) {
			report("push "+*listen, ssf.DeliverPush, compact, acc, err)
		}}
		if *poll == "" {
			push.Bearer = token // with --poll the token is the transmitter's, not the one a push must carry
		}
		mux := http.NewServeMux()
		mux.Handle("/ssf/events", push.Handler())
		httpSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		errc = make(chan error, 1)
		go func() { errc <- httpSrv.Serve(ln) }()
		fmt.Fprintf(a.Stdout, "push endpoint: http://%s/ssf/events\n", ln.Addr())
	}
	stop := watchSignals()
	for {
		if *dir != "" || *poll != "" {
			pass()
		}
		select {
		case <-stop:
			if httpSrv != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = httpSrv.Shutdown(ctx)
				cancel()
			}
			return exitOK
		case err := <-errc:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				a.errorf("%v", err)
				return exitInvalid
			}
			return exitOK
		case <-time.After(*interval):
		}
	}
}

func describeIntake(l ssfIntakeLine) string {
	src := filepath.Base(strings.ReplaceAll(l.Source, `\`, "/"))
	if strings.HasPrefix(l.Source, "push ") || strings.HasPrefix(l.Source, "http") {
		src = l.Source
	}
	switch l.Outcome {
	case launchlog.SSFRejected:
		return fmt.Sprintf("rejected %s (%s): %s", src, l.Reason, oneLine(l.Error))
	case launchlog.SSFIgnored:
		return fmt.Sprintf("ignored %s: %s from %s says nothing agent-tag acts on", src, l.Event, l.Issuer)
	}
	return fmt.Sprintf("accepted %s: %s from %s, subject %s, revokes the %s (jti %s)", src, l.Event, l.Issuer, l.Subject, l.Revokes, l.JTI)
}

// ---------------------------------------------------------------- emit, flush

func (a *App) ssfEmitCmd(args []string) int {
	fs, home := a.flags("ssf emit")
	cfgPath := fs.String("config", "", "the Shared Signals configuration (default ssf.json in the state directory)")
	kind := fs.String("kind", "", "what happened: revoke, status-flip, expiry, stop or verdict-change (required)")
	reason := fs.String("reason", "", "why, in your words; it goes into the event's reason_admin, and a reason that says the credential was compromised sends RISC credential-compromise")
	launch := fs.String("launch", "", "the launch id, for a subject that names the launch too (subject_format complex)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	switch *kind {
	case ssf.KindRevoke, ssf.KindStatusFlip, ssf.KindExpiry, ssf.KindStop, ssf.KindVerdict:
	default:
		a.errorf("--kind: want revoke, status-flip, expiry, stop or verdict-change")
		return exitUsage
	}
	if len(pos) != 1 {
		a.failf("name the tag: 'agent-tag ssf emit <tag id> --kind revoke'", "ssf emit needs one tag id")
		return exitUsage
	}
	s, cfg, ok := a.ssfOpen(*home, *cfgPath)
	if !ok {
		return exitInvalid
	}
	if cfg.Transmitter == nil {
		a.errorf("the configuration has no transmitter section")
		return exitInvalid
	}
	signer, err := ssfSigner(s, cfg)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	em := &ssf.Emitter{Home: ssfHome(s), Config: cfg, Signer: signer, Push: a.ssfPusher(s, cfg)}
	occ := ssf.Occurrence{Kind: *kind, TagID: pos[0], LaunchID: *launch, Reason: *reason, At: time.Now(), Links: tagLinks(s, pos[0])}
	ds := a.ssfEmit(em, occ)
	return a.ssfDeliveries(ds, *asJSON)
}

// tagLinks returns the links of a tag of the store, for a WISE subject.
func tagLinks(s *store.Store, id string) map[string]string {
	tags, err := s.Tags()
	if err != nil {
		return nil
	}
	for _, t := range tags {
		if t.ID == id {
			return t.Links
		}
	}
	return nil
}

// ssfDeliveries prints what became of the SETs of an emit or a flush. It exits
// 1 when a delivery failed.
func (a *App) ssfDeliveries(ds []ssf.Delivery, asJSON bool) int {
	failed := false
	for _, d := range ds {
		failed = failed || d.Outcome == ssf.OutcomeFailed
	}
	if asJSON {
		if ds == nil {
			ds = []ssf.Delivery{}
		}
		if rc := a.printJSON(map[string]any{"deliveries": ds}); rc != exitOK {
			return rc
		}
	} else {
		if len(ds) == 0 {
			fmt.Fprintln(a.Stdout, "nothing to send")
		}
		st := a.outStyle()
		for _, d := range ds {
			word := d.Outcome
			if d.Outcome == ssf.OutcomeFailed {
				word = st.red(word)
			} else if d.Outcome != ssf.OutcomeSkipped {
				word = st.green(word)
			}
			line := fmt.Sprintf("%s %s to %s (%s)", word, d.Event, d.Receiver, d.Delivery)
			if d.JTI != "" {
				line += ", jti " + d.JTI
			}
			if d.Error != "" {
				line += ": " + oneLine(d.Error)
			}
			fmt.Fprintln(a.Stdout, line)
		}
	}
	if failed {
		return exitInvalid
	}
	return exitOK
}

func (a *App) ssfFlush(args []string) int {
	fs, home := a.flags("ssf flush")
	cfgPath := fs.String("config", "", "the Shared Signals configuration (default ssf.json in the state directory)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	s, cfg, ok := a.ssfOpen(*home, *cfgPath)
	if !ok {
		return exitInvalid
	}
	if cfg.Transmitter == nil {
		a.errorf("the configuration has no transmitter section")
		return exitInvalid
	}
	signer, err := ssfSigner(s, cfg)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	em := &ssf.Emitter{Home: ssfHome(s), Config: cfg, Signer: signer, Push: a.ssfPusher(s, cfg)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	return a.ssfDeliveries(em.Flush(ctx), *asJSON)
}

// ---------------------------------------------------------------- status

type ssfStatusJSON struct {
	Config      string             `json:"config"`
	Transmitter *ssfTransmitterOut `json:"transmitter,omitempty"`
	Receiver    *ssfReceiverOut    `json:"receiver,omitempty"`
}

type ssfTransmitterOut struct {
	Issuer    string          `json:"issuer"`
	Alg       string          `json:"alg"`
	KeyID     string          `json:"kid,omitempty"`
	Subject   string          `json:"subject_format"`
	Receivers []ssfReceiverIn `json:"receivers"`
	Problem   string          `json:"problem,omitempty"`
}

type ssfReceiverIn struct {
	Name     string `json:"name"`
	Delivery string `json:"delivery"`
	Profile  string `json:"profile"`
	Audience string `json:"audience"`
	Queued   int    `json:"queued"`
}

type ssfReceiverOut struct {
	Transmitters []string       `json:"transmitters"`
	WISE         bool           `json:"wise"`
	Revocations  []ssfEntryJSON `json:"revocations"`
	Problems     []string       `json:"problems,omitempty"`
}

type ssfEntryJSON struct {
	Event    string `json:"event"`
	Issuer   string `json:"issuer"`
	JTI      string `json:"jti"`
	Subject  string `json:"subject"`
	Revokes  string `json:"revokes"`
	At       string `json:"at"`
	Received string `json:"received,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func (a *App) ssfStatus(args []string) int {
	fs, home := a.flags("ssf status")
	cfgPath := fs.String("config", "", "the Shared Signals configuration (default ssf.json in the state directory)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	s, cfg, ok := a.ssfOpen(*home, *cfgPath)
	if !ok {
		return exitInvalid
	}
	h := ssfHome(s)
	out := ssfStatusJSON{Config: cfg.Dir()}
	if t := cfg.Transmitter; t != nil {
		to := &ssfTransmitterOut{Issuer: t.Issuer, Alg: t.Alg, Subject: t.SubjectFormat}
		if to.Alg == "" {
			to.Alg = ssf.AlgEdDSA
		}
		if to.Subject == "" {
			to.Subject = ssf.FormatOpaque
		}
		if sg, err := ssfSigner(s, cfg); err != nil {
			to.Problem = err.Error()
		} else {
			to.KeyID = sg.KID
		}
		em := &ssf.Emitter{Home: h, Config: cfg}
		for _, r := range t.Receivers {
			files, _ := safefile.List(em.QueueDir(r), "", ".jws")
			p := r.Profile
			if p == "" {
				p = ssf.ProfileCAEP
			}
			to.Receivers = append(to.Receivers, ssfReceiverIn{Name: r.Name, Delivery: r.Delivery, Profile: p, Audience: r.Audience, Queued: len(files)})
		}
		out.Transmitter = to
	}
	if r := cfg.Receiver; r != nil {
		ro := &ssfReceiverOut{WISE: r.WISE, Revocations: []ssfEntryJSON{}}
		for _, t := range r.Transmitters {
			ro.Transmitters = append(ro.Transmitters, t.Issuer)
		}
		st := ssf.ReadState(h, cfg, time.Now())
		for _, e := range st.Entries {
			j := ssfEntryJSON{Event: e.Event, Issuer: e.Issuer, JTI: e.JTI, Subject: e.Subject.String(), Revokes: e.Revokes, At: e.At.UTC().Format(time.RFC3339), Reason: e.Reason}
			if !e.Received.IsZero() {
				j.Received = e.Received.UTC().Format(time.RFC3339)
			}
			ro.Revocations = append(ro.Revocations, j)
		}
		ro.Problems = st.Problems
		out.Receiver = ro
	}
	if *asJSON {
		return a.printJSON(out)
	}
	st := a.outStyle()
	fmt.Fprintf(a.Stdout, "configuration: %s\n", filepath.Join(cfg.Dir(), filepath.Base(h.ConfigPath())))
	if t := out.Transmitter; t != nil {
		fmt.Fprintf(a.Stdout, "\n%s %s\n", st.bold("transmitter"), t.Issuer)
		fields := []field{{"signs with", t.Alg}, {"subject", t.Subject}}
		if t.KeyID != "" {
			fields = append(fields, field{"key id", t.KeyID})
		}
		if t.Problem != "" {
			fields = append(fields, field{"problem", st.red(t.Problem)})
		}
		writeFields(a.Stdout, st, "  ", fields)
		for _, r := range t.Receivers {
			fmt.Fprintf(a.Stdout, "  receiver %s: %s, %s events, aud %s, %d waiting\n", r.Name, r.Delivery, r.Profile, r.Audience, r.Queued)
		}
	}
	if r := out.Receiver; r != nil {
		fmt.Fprintf(a.Stdout, "\n%s from %s\n", st.bold("receiver"), strings.Join(r.Transmitters, ", "))
		if len(r.Revocations) == 0 {
			fmt.Fprintln(a.Stdout, "  no revocation received")
		}
		sort.SliceStable(r.Revocations, func(i, j int) bool { return r.Revocations[i].At > r.Revocations[j].At })
		for _, e := range r.Revocations {
			fmt.Fprintf(a.Stdout, "  %s %s from %s, subject %s, revokes the %s (jti %s)\n", e.At, e.Event, e.Issuer, e.Subject, e.Revokes, e.JTI)
		}
		for _, p := range r.Problems {
			fmt.Fprintf(a.Stdout, "  %s %s\n", st.red("unusable:"), p)
		}
	}
	return exitOK
}

// ---------------------------------------------------------------- clear, verify, jwks

func (a *App) ssfClear(args []string) int {
	fs, home := a.flags("ssf clear")
	cfgPath := fs.String("config", "", "the Shared Signals configuration (default ssf.json in the state directory)")
	all := fs.Bool("all", false, "remove every received revocation")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if *all == (len(pos) == 1) || len(pos) > 1 {
		a.failf("name the SET by its jti ('agent-tag ssf status' lists them), or pass --all", "ssf clear needs one jti or --all")
		return exitUsage
	}
	s, _, ok := a.ssfOpen(*home, *cfgPath)
	if !ok {
		return exitInvalid
	}
	jti := ""
	if len(pos) == 1 {
		jti = pos[0]
	}
	n, err := ssf.Clear(ssfHome(s), jti)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if *asJSON {
		return a.printJSON(map[string]any{"removed": n})
	}
	fmt.Fprintf(a.Stdout, "removed %d received revocation%s\n", n, pluralS(n))
	if n == 0 && jti != "" {
		a.errorf("no received SET has the jti %s", jti)
		return exitInvalid
	}
	return exitOK
}

func (a *App) ssfVerify(args []string) int {
	fs, home := a.flags("ssf verify")
	cfgPath := fs.String("config", "", "the Shared Signals configuration whose transmitters and keys verify the SET (default ssf.json in the state directory)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.failf("name the SET: a file, or - for standard input", "ssf verify needs one SET")
		return exitUsage
	}
	var raw []byte
	var err error
	if pos[0] == "-" {
		raw, err = io.ReadAll(io.LimitReader(a.Stdin, ssf.MaxSETSize+1))
	} else if strings.Count(pos[0], ".") == 2 && !fileExists(pos[0]) {
		raw = []byte(pos[0])
	} else {
		raw, err = os.ReadFile(pos[0])
	}
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	compact := strings.TrimSpace(string(raw))
	set, perr := ssf.ParseSET(compact)
	if perr != nil {
		a.errorf("%v", perr)
		return exitInvalid
	}
	s, cfg, ok := a.ssfOpen(*home, *cfgPath)
	if !ok {
		return exitInvalid
	}
	_ = s
	var verr error
	var acc *ssf.Accepted
	if cfg.Receiver == nil {
		verr = errors.New("the configuration has no receiver section: there are no keys to verify with")
	} else {
		rx, err := ssf.NewReceiver(ssfHome(s), cfg)
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		acc, verr = rx.Verify(compact)
	}
	uri, payload, _ := set.Single()
	if *asJSON {
		res := map[string]any{"valid": verr == nil, "issuer": set.Issuer, "audience": set.Audience, "jti": set.JTI, "subject": set.Subject.String(),
			"event": ssf.ShortName(uri), "event_uri": uri, "issued_at": set.IssuedAt.UTC().Format(time.RFC3339), "alg": set.Header.Alg, "kid": set.Header.KID}
		if verr != nil {
			res["error"] = verr.Error()
		}
		if acc != nil {
			res["revokes"] = acc.Revokes
		}
		if rc := a.printJSON(res); rc != exitOK {
			return rc
		}
	} else {
		st := a.outStyle()
		verdict := st.green("valid")
		if verr != nil {
			verdict = st.red("not valid") + ": " + oneLine(verr.Error())
		}
		writeFields(a.Stdout, st, "", []field{
			{"signature", verdict}, {"issuer", set.Issuer}, {"audience", strings.Join(set.Audience, ", ")}, {"jti", set.JTI},
			{"subject", set.Subject.String()}, {"event", ssf.ShortName(uri)}, {"payload", oneLine(string(payload))},
			{"issued", set.IssuedAt.UTC().Format(time.RFC3339)}, {"alg", set.Header.Alg + " (kid " + set.Header.KID + ")"},
		})
		if acc != nil {
			what := "nothing agent-tag acts on"
			if acc.Revokes != "" {
				what = "the " + acc.Revokes + " of the subject"
			}
			fmt.Fprintf(a.Stdout, "revokes:  %s\n", what)
		}
	}
	if verr != nil {
		return exitInvalid
	}
	return exitOK
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func (a *App) ssfJWKS(args []string) int {
	fs, home := a.flags("ssf jwks")
	cfgPath := fs.String("config", "", "the Shared Signals configuration (default ssf.json in the state directory)")
	out := fs.String("out", "", "write the key set to this file instead of standard output")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	s, cfg, ok := a.ssfOpen(*home, *cfgPath)
	if !ok {
		return exitInvalid
	}
	if cfg.Transmitter == nil {
		a.errorf("the configuration has no transmitter section")
		return exitInvalid
	}
	signer, err := ssfSigner(s, cfg)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	b, err := ssf.JWKS(signer)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if *out != "" {
		if err := os.WriteFile(*out, b, 0o644); err != nil { //nolint:gosec // a public key set, which a receiver is meant to read
			a.errorf("%v", err)
			return exitInvalid
		}
		return exitOK
	}
	_, _ = a.Stdout.Write(b)
	return exitOK
}

// ssfKeygen makes the RSA key of 'keygen --ssf-rsa'.
func (a *App) ssfKeygen(s *store.Store, asJSON bool) int {
	k, err := ssf.GenerateRSAKey()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	pemKey, err := ssf.EncodeRSAPrivate(k)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	signer := ssf.NewRSASigner(k)
	h := ssfHome(s)
	priv, pub := filepath.Join(h.KeysDir(), signer.KID+".key"), filepath.Join(h.KeysDir(), signer.KID+".jwk")
	jwk, _ := json.Marshal(signer.JWK())
	if err := safefile.Write(priv, pemKey, 0o600); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if err := safefile.Write(pub, append(jwk, '\n'), 0o644); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if asJSON {
		return a.printJSON(map[string]any{"kind": "ssf-rsa", "key_id": signer.KID, "alg": ssf.AlgRS256, "private_key": priv, "public_key": pub})
	}
	st := a.outStyle()
	fmt.Fprintf(a.Stdout, "%s RS256 key %s for Shared Signals\n\n", st.green("created"), st.bold(signer.KID))
	writeFields(a.Stdout, st, "  ", []field{
		{"key id", signer.KID},
		{"private key", priv + st.dim("  (keep it secret)")},
		{"public key", pub + "  (a JWK: the receiver's key file)"},
	})
	fmt.Fprintf(a.Stdout, "\nThe CAEP Interoperability Profile requires RS256 of a transmitter. Set \"alg\": \"RS256\" and \"key\": %q in the\n", signer.KID)
	fmt.Fprintf(a.Stdout, "transmitter section of %s, and give the receiver the public key.\n", h.ConfigPath())
	return exitOK
}
