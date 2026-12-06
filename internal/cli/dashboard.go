package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/dashboard"
	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// dashboardOptions are the flags of 'agent-tag dashboard'.
type dashboardOptions struct {
	listen      string
	allowRemote bool
	token       string // from --token-file, "" for a random one
	open        bool
	report      string
	gatewayLog  string
	fleet       string
	staleAfter  time.Duration
	approvals   string // the approvals directory ("": the default)
}

func (a *App) dashboard(args []string) int {
	fs, home := a.flags("dashboard")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag dashboard [--listen 127.0.0.1:0] [--report reconcile.json] [--gateway-log gateway.jsonl] [--fleet dir] [flags]\n\n"+
			"Serves a read-only web dashboard of this machine: the agents running now with their verdicts (as\n"+
			"'agent-tag scan'), the tags and revocations it knows, the launch log, and from files you name, a\n"+
			"reconcile report and a gateway log, and with --fleet the reports of many hosts with their history. It\n"+
			"prints a URL with a random access token; open it in a\n"+
			"browser. The dashboard listens on the loopback interface only, needs the token for every request,\n"+
			"loads nothing from the network, and never changes a tag, a key or a process.\n"+
			"Stop it with Ctrl+C.\n\nFlags:\n")
		a.endUsage(fs)
	}
	var o dashboardOptions
	fs.StringVar(&o.listen, "listen", "127.0.0.1:0", "address to listen on; port 0 picks a free port. Only loopback addresses are accepted without --allow-remote")
	fs.BoolVar(&o.allowRemote, "allow-remote", false, "accept a --listen address that is not on the loopback interface; needs --token-file. The dashboard speaks plain HTTP: put TLS in front of it, or use an SSH tunnel")
	tokenFile := fs.String("token-file", "", "read the access token from this file (at least 22 characters of letters, digits and - _ . ~; not readable by other accounts) instead of making a random one")
	fs.BoolVar(&o.open, "open", false, "open the URL in the default browser")
	fs.StringVar(&o.report, "report", "", "show this reconcile report (JSON: 'agent-tag reconcile --format json', 'scan --json') on the Reconcile page; it is read again when it changes")
	fs.StringVar(&o.gatewayLog, "gateway-log", "", "show this gateway log (JSON lines of 'agent-tag gateway --log') on the Gateway page; it is read again when it changes")
	fs.StringVar(&o.fleet, "fleet", "", "show this directory of reports that hosts drop (snapshots from 'agent-tag snapshot', scan and reconcile JSON, gateway logs) on the Fleet, Hosts and Changes pages; it is read again when it changes")
	fs.StringVar(&o.approvals, "approvals", "", "approvals directory to show on the Approvals page (default $AGENT_TAG_APPROVALS or approvals/ next to the action log)")
	fs.DurationVar(&o.staleAfter, "stale-after", 48*time.Hour, "with --fleet: a host that has not reported for this long is silent (it is late after half of it)")
	tf := addTrackerFlags(fs, home)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	if o.allowRemote && *tokenFile == "" {
		a.errorf("--allow-remote needs --token-file: a dashboard that other machines can reach must not depend on a token printed to a terminal")
		return exitUsage
	}
	if *tokenFile != "" {
		tok, err := readTokenFile(*tokenFile)
		if err != nil {
			a.errorf("--token-file: %v", err)
			return exitUsage
		}
		o.token = tok
	}
	for _, f := range []struct{ flag, path string }{{"--report", o.report}, {"--gateway-log", o.gatewayLog}} {
		if f.path == "" {
			continue
		}
		if fi, err := os.Stat(f.path); err != nil || fi.IsDir() {
			a.errorf("%s: cannot read %s", f.flag, f.path)
			return exitUsage
		}
	}
	if o.fleet != "" {
		if fi, err := os.Stat(o.fleet); err != nil || !fi.IsDir() {
			a.errorf("--fleet: %s is not a directory", o.fleet)
			return exitUsage
		}
	}
	if o.staleAfter < time.Hour {
		a.errorf("--stale-after must be at least 1h: hosts report at most every few minutes, and a shorter window calls every host silent")
		return exitUsage
	}
	ln, err := dashboard.Listen(o.listen, o.allowRemote)
	if err != nil {
		a.errorf("%v", err)
		if errors.Is(err, dashboard.ErrNotLoopback) || errors.Is(err, dashboard.ErrBadAddress) {
			return exitUsage
		}
		return exitInvalid
	}
	t, code, ok := a.newTracker(tf)
	if !ok {
		ln.Close()
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return a.serveDashboard(ctx, ln, t, o)
}

// serveDashboard serves the dashboard on ln until ctx ends.
func (a *App) serveDashboard(ctx context.Context, ln net.Listener, t *tracker, o dashboardOptions) int {
	defer ln.Close()
	token := o.token
	if token == "" {
		var err error
		if token, err = dashboard.NewToken(); err != nil {
			a.errorf("cannot make an access token: %v", err)
			return exitInvalid
		}
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	var hosts []string
	if dashboard.IsLoopback(ln.Addr()) {
		hosts = dashboard.LoopbackHosts(port)
	}
	srv := dashboard.New(a.dashboardSource(t, o), token, hosts)
	go srv.Warm()
	hs := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	addr := ln.Addr().String()
	link := dashboard.URL(addr, token)
	if !dashboard.IsLoopback(ln.Addr()) {
		host := t.device
		if h, _, err := net.SplitHostPort(addr); err == nil && h != "" && !net.ParseIP(h).IsUnspecified() {
			host = h
		}
		link = "http://" + net.JoinHostPort(host, port) + "/?token=<the contents of your --token-file>"
		a.errorf("warning: listening on %s, beyond the loopback interface, over plain HTTP: the token and everything the dashboard shows cross the network in clear text; put TLS in front of it or use an SSH tunnel", addr)
	}
	fmt.Fprintf(a.Stdout, "agent-tag dashboard %s on %s\n\n", a.Version, t.device)
	fmt.Fprintf(a.Stdout, "  Open         %s\n", link)
	fmt.Fprintf(a.Stdout, "  State        %s\n", t.store.Root)
	if o.report != "" {
		fmt.Fprintf(a.Stdout, "  Report       %s\n", o.report)
	}
	if o.gatewayLog != "" {
		fmt.Fprintf(a.Stdout, "  Gateway log  %s\n", o.gatewayLog)
	}
	if o.fleet != "" {
		fmt.Fprintf(a.Stdout, "  Fleet        %s\n", o.fleet)
	}
	fmt.Fprintf(a.Stdout, "\nRead-only: it never changes a tag, a key or a process. Press Ctrl+C to stop.\n")
	if o.open && dashboard.IsLoopback(ln.Addr()) {
		if err := openBrowser(link); err != nil {
			a.errorf("note: cannot open a browser: %v", err)
		}
	}

	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case err := <-errc:
		a.errorf("%v", err)
		return exitInvalid
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := hs.Shutdown(shut); err != nil {
		hs.Close()
	}
	fmt.Fprintln(a.Stdout, "dashboard stopped")
	return exitOK
}

// actionLogPath is where 'agent-tag hook' writes the action log: next to the
// launch log.
func actionLogPath(launchLog string) string {
	if dir, err := marker.Dir(); err == nil {
		return audit.Path(dir)
	}
	return filepath.Join(filepath.Dir(launchLog), audit.FileName)
}

// currentInventory returns the function the dashboard reads the agents'
// configuration with, for the timeline's drift. It reads the files of the
// account that runs the dashboard, as 'agent-tag inventory' does.
func (a *App) currentInventory() func() (*inventory.Inventory, error) {
	var once sync.Once
	var opt inventory.Options
	var ok bool
	return func() (*inventory.Inventory, error) {
		once.Do(func() {
			fs := flag.NewFlagSet("dashboard inventory", flag.ContinueOnError)
			opt, ok = a.inventoryOptions(addInventoryFlags(fs, false, false))
		})
		if !ok {
			return nil, errors.New("cannot read the agents' configuration")
		}
		o := opt
		o.Now = time.Now()
		return inventory.Collect(o), nil
	}
}

// dashboardSource connects the dashboard to this machine.
func (a *App) dashboardSource(t *tracker, o dashboardOptions) dashboard.Source {
	return dashboard.Source{
		ActionLog:         actionLogPath(t.log.Path),
		Inventory:         a.currentInventory(),
		InventoryBaseline: baselinePath(t.store),
		Version:           a.Version,
		Device:            t.device,
		Home:              t.store.Root,
		Scan: func(context.Context) (*dashboard.ScanResult, error) {
			res, err := t.scan(time.Now())
			if err != nil {
				return nil, err
			}
			ppid := make(map[int]int, len(res.snap.Procs))
			for _, p := range res.snap.Procs {
				ppid[p.PID] = p.PPID
			}
			enforced := map[int]launchlog.Record{}
			for i := range res.rep.Processes {
				if r := &res.rep.Processes[i]; r.Role == reconcile.RoleAgent {
					if start, ok := parseStart(r.Start); ok {
						if rec, ok := res.enforced[watchKey{r.PID, start}]; ok {
							enforced[r.PID] = rec
						}
					}
				}
			}
			return &dashboard.ScanResult{Time: res.snap.Time, Device: t.device, Report: res.rep, PPID: ppid, Notes: res.notes, Enforced: enforced}, nil
		},
		Approvals: a.dashboardApprovals(t.store, o.approvals),
		Tags: func() ([]dashboard.Tag, error) {
			s, v, err := a.freshVerifier(t.store.Root)
			if err != nil {
				return nil, err
			}
			tags, err := collectTags(s, v, time.Now())
			if err != nil {
				return nil, err
			}
			out := make([]dashboard.Tag, len(tags))
			for i, l := range tags {
				out[i] = dashboard.Tag{
					ID: l.ID, KID: l.KID, Owner: l.Owner, Agent: l.Agent, Kind: l.Kind, Purpose: l.Purpose,
					Issued: l.Issued, Expires: l.Expires, Hosts: l.Hosts, Users: l.Users, Exe: l.Exe, Launch: l.Launch, Modes: l.Modes, Listen: l.Listen, Identities: l.Identities, Repos: l.Repos, Requesters: l.Requesters, Config: l.Config, Identity: l.IdentityBinding, Scope: l.Scope, Links: l.Links, Status: l.Status, Source: l.Source,
				}
			}
			return out, nil
		},
		Revoked: func() ([]dashboard.Revoked, error) {
			_, v, err := a.freshVerifier(t.store.Root)
			if err != nil {
				return nil, err
			}
			revoked := collectRevoked(v)
			out := make([]dashboard.Revoked, len(revoked))
			for i, r := range revoked {
				out[i] = dashboard.Revoked{ID: r.ID, KID: r.KID, RevokedAt: r.RevokedAt, Reason: oneLine(r.Reason)}
			}
			return out, nil
		},
		LaunchLog:  t.log.Path,
		Report:     o.report,
		GatewayLog: o.gatewayLog,
		Fleet:      o.fleet, FleetWindow: o.staleAfter,
	}
}

// freshVerifier reads the store, the registries and the revocation lists
// again, so the pages follow 'issue', 'revoke' and 'pull' while the
// dashboard runs.
func (a *App) freshVerifier(root string) (*store.Store, *verifier, error) {
	s, err := store.Open(root)
	if err != nil {
		return nil, nil, err
	}
	v, err := a.loadVerifier(s, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	return s, v, nil
}

// readTokenFile reads an access token. On systems with file modes the file
// must not be readable by other accounts, as for the keys of the store.
func readTokenFile(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s is readable by other accounts (mode %04o); run: chmod 600 %s", path, fi.Mode().Perm(), path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(data))
	if err := dashboard.CheckToken(tok); err != nil {
		return "", err
	}
	return tok, nil
}

// openBrowser asks the desktop to open url in the default browser.
func openBrowser(url string) error {
	name, args := "xdg-open", []string{url}
	switch runtime.GOOS {
	case "darwin":
		name = "open"
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	}
	return exec.CommandContext(context.Background(), name, args...).Start() //nolint:gosec // the program is one of three fixed names and the argument is the URL this process built
}

// dashboardApprovals reads the approvals directory for the Approvals page: the
// requests that wait for a person and the approvals in force, with the command
// that approves each. It reads only.
func (a *App) dashboardApprovals(s *store.Store, dirFlag string) dashboard.ApprovalsFunc {
	approvers := cachedApprovers(s)
	return func(now time.Time) (*dashboard.ApprovalsPayload, error) {
		dir, err := approvalDir(dirFlag)
		if err != nil {
			return nil, err
		}
		p := &dashboard.ApprovalsPayload{Dir: dir}
		trust, err := approvers()
		if err != nil {
			p.Notes = append(p.Notes, "approver keys: "+err.Error()+" (no approval counts as in force)")
			trust = tag.TrustSet{}
		}
		entries, err := approval.Scan(dir, now, trust)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			r := e.Request
			ap := dashboard.Approval{Request: r.ID, Surface: r.Surface, State: e.State, Tool: r.Tool, Class: r.Class, Detail: r.Detail, Rule: r.Rule,
				Message: r.Message, TagID: r.Tag, Kind: r.Kind, Host: r.Host, Launch: r.Launch, Session: r.Session, Count: r.Count,
				Created: r.Created, Last: r.Last, Previous: e.Previous, Command: r.Command()}
			if e.Approval != nil {
				ap.Expires, ap.Once, ap.ApprovedBy = e.Approval.Expires().UTC().Format(time.RFC3339), e.Approval.Once, tag.ShortKeyID(e.Approval.KID)
			}
			p.Requests = append(p.Requests, ap)
		}
		return p, nil
	}
}
