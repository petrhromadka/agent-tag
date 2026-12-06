package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/otelenv"
	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/sidecar"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// HeaderName is the HTTP header that carries the tag for proxies.
const HeaderName = "X-Agent-Tag"

// injected environment variable names; any inherited value is replaced or,
// for the token variables when the token is not exported, removed.
var envNames = []string{
	"AGENT_TAG_ID", "AGENT_TAG_KID", "AGENT_TAG_OWNER", "AGENT_TAG_AGENT",
	"AGENT_TAG_EXPIRES", "AGENT_TAG_MARKER", "AGENT_TAG_LAUNCH_ID",
	"AGENT_TAG_TOKEN", "AGENT_TAG_HEADER", "AGENT_TAG_RECEIPT", "AGENT_TAG_CHAIN", "AGENT_TAG_SUBAGENT",
}

// requestedMode returns the permission mode the command to launch asks for
// (the catalog's unsafe flags on its command line, and the unsafe environment
// variables the launcher passes on) and the flags that ask for it. A command
// the catalog does not recognize is interactive: nothing says otherwise.
func requestedMode(t *tag.Tag, cmdArgs []string, x *binding.Exe) (mode, why string) {
	ag := launchAgent(catalog.Default(), t, cmdArgs, x)
	if ag == nil {
		return catalog.ModeInteractive, ""
	}
	hits := append(ag.UnsafeOnArgs(cmdArgs[1:]), ag.UnsafeOnEnv(os.Environ())...)
	return binding.ModeFacts(hits)
}

// launchAgent returns the catalog agent a command to launch is: by the names
// of the command, the script it runs and the image the OS runs, else the
// agent the tag is for; nil when the catalog knows none.
func launchAgent(cat *catalog.Catalog, t *tag.Tag, cmdArgs []string, x *binding.Exe) *catalog.Agent {
	names := []string{filepath.Base(cmdArgs[0]), filepath.Base(x.ScriptPath), filepath.Base(x.Path)}
	for _, n := range names {
		if n == "." || n == "" {
			continue
		}
		if ag, _ := cat.Match(n, "", strings.Join(cmdArgs, " ")); ag != nil {
			return ag
		}
	}
	return cat.Kind(t.Kind)
}

func (a *App) run(args []string) int { return a.launch(marker.LaunchRun, args) }

// wrap is run for agent products' process wrapper settings, such as the
// Claude Code extension's claudeCode.claudeProcessWrapper: the product calls
// the wrapper with the agent binary's path and arguments, which wrap starts
// unchanged. The tag defaults to the machine policy's default_tags.
func (a *App) wrap(args []string) int { return a.launch(marker.LaunchWrap, args) }

// launch implements run and wrap: verify the tag and its bindings, write the
// marker and the launch log, and start the agent as a child.
func (a *App) launch(mode string, args []string) int {
	fs, home := a.flags(mode)
	refHelp := "tag to launch under: a tag id from the store, a tag file, or the token (required)"
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag run --tag <id|file|token> [flags] -- <command> [args...]\n       agent-tag run --receipt <id|file|token> [flags] -- <command> [args...]\n\n"+proxyUsage+"Flags:\n")
		a.endUsage(fs)
	}
	if mode == marker.LaunchWrap {
		refHelp = "tag to launch under: a tag id, a tag file or the token (default: the machine policy's default_tags for the agent and this account)"
		fs.Usage = func() {
			fmt.Fprint(a.Stderr, "Usage: agent-tag wrap [--tag <id|file|token>] [flags] [--] <agent binary> [args...]\n\n"+
				"Starts the agent binary with its arguments unchanged, under a tag, the way 'run' does,\n"+
				"for agent products that call a process wrapper with the binary they would start.\n\n"+proxyUsage+"Flags:\n")
			a.endUsage(fs)
		}
	}
	ref := fs.String("tag", "", refHelp)
	receiptRef := fs.String("receipt", "", "launch a sub-agent under this delegation receipt (an id from the store, a chain file, or the token): the whole chain is checked, the tag at its root is the tag, and the launch log and the gateway carry the chain hash")
	var pub, revs repeated
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable)")
	fs.Var(&revs, "revocations", "also read this revocation list file (repeatable)")
	exportToken := fs.Bool("export-token", false, "also give the agent the full signed tag in AGENT_TAG_TOKEN and AGENT_TAG_HEADER (a replayable credential)")
	headerEnv := fs.String("header-env", "", "also set this environment variable to \""+HeaderName+": <token>\" for tools that read custom headers from the environment (implies --export-token)")
	noOTel := fs.Bool("no-otel", false, "do not add the tag to "+otelenv.Var)
	gateValue := addGateFlag(fs)
	pf := addProxyFlags(fs)
	idf := addIdentityFlags(fs)
	if code, ok := a.parseFlags(fs, args); !ok {
		return code
	}
	if err := checkGateFlag(*gateValue); err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	if err := idf.check(); err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	proxy, err := pf.options(fs)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 || (*ref == "" && *receiptRef == "" && mode == marker.LaunchRun) {
		fs.Usage()
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitLauncher
	}
	host, _ := os.Hostname()
	user := proc.CurrentUser()
	launcherStart, err := proc.StartTime(os.Getpid())
	if err != nil {
		a.errorf("note: cannot read this process's start time (%v); 'agent-tag list' will show the agent as unverified", err)
	}
	if *ref == "" && *receiptRef == "" {
		kind := ""
		if ag, _ := catalog.Default().Match(filepath.Base(cmdArgs[0]), "", ""); ag != nil {
			kind = ag.Kind
		}
		if *ref, err = defaultTag(kind, user); err != nil {
			a.errorf("refusing to %s: %v", mode, err)
			return exitLauncher
		}
	}
	var (
		t     *tag.Tag
		v     *verifier
		chain *tag.Chain
	)
	if *receiptRef != "" {
		var leaf *tag.Receipt
		t, v, chain, leaf, err = a.verifyReceiptRef(s, *receiptRef, *ref, pub, revs, host)
		if err != nil {
			rec := launchlog.Record{Host: host, User: &user, LauncherPID: os.Getpid(), LauncherStart: preciseOrEmpty(launcherStart), Launch: mode}
			if leaf != nil {
				rec.Receipt, rec.Chain, rec.SubAgent = leaf.ID, tag.ChainHash(leaf.Token), leaf.Agent
			}
			a.logRefusal(rec, *ref, t, err)
			a.errorf("refusing to %s: %v", mode, err)
			return exitLauncher
		}
		*ref = t.ID
	} else {
		t, v, _, err = a.verifyRef(s, *ref, pub, revs, host)
		if err != nil {
			a.logRefused(mode, *ref, t, host, user, launcherStart, err)
			a.errorf("refusing to %s: %v", mode, err)
			return exitLauncher
		}
	}
	if e := haltState(s).For(t.ID); e != nil {
		err := fmt.Errorf("halted (%s): %s", e.ID(), haltWhy(e))
		a.logRefused(mode, *ref, t, host, user, launcherStart, err)
		a.failf("a person clears the halt with 'agent-tag halt --clear' ('agent-tag halt --status' shows it)", "refusing to %s: %v", mode, err)
		return exitLauncher
	}
	if err := a.authzenLaunch(t, mode, cmdArgs[0], host); err != nil {
		a.logRefused(mode, *ref, t, host, user, launcherStart, err)
		a.errorf("refusing to %s: %v", mode, err)
		return exitLauncher
	}
	if note := v.registryNote(t, time.Now()); note != "" {
		a.errorf("note: %s", note)
	}
	switch {
	case *receiptRef != "":
		if isReceiptRef(*receiptRef) && tag.IsReceiptToken(*receiptRef) {
			a.errorf("note: the full signed receipt is on this command line, where other local users and EDR can read and replay it; pass --receipt %s instead", chain.Leaf().ID)
		} else if !tag.IsReceiptID(*receiptRef) {
			a.errorf("note: the receipt id is not on this command line, so EDR command-line telemetry will not show it; pass --receipt %s to include it", chain.Leaf().ID)
		}
	case tag.IsToken(*ref):
		a.errorf("note: the full signed tag is on this command line, where other local users and EDR can read and replay it; pass --tag %s instead", t.ID)
	case !tag.IsID(*ref):
		a.errorf("note: the tag id is not on this command line, so EDR command-line telemetry will not show it; pass --tag %s to include it", t.ID)
	}
	bin, err := exec.LookPath(cmdArgs[0])
	if err != nil {
		a.errorf("%v", err)
		if errors.Is(err, exec.ErrNotFound) {
			return exitNotFound
		}
		return exitNoExec
	}
	cmdPath, err := filepath.Abs(bin)
	if err != nil {
		cmdPath = bin
	}
	// The tag's bindings are checked against what the OS will run: the
	// executable image (for a script, its interpreter, plus the script).
	x, err := binding.InspectExe(cmdPath, binding.NeedsSignature(t))
	if err != nil {
		if len(t.Exe) > 0 {
			err = fmt.Errorf("cannot check the tag's executable binding: %w", err)
			a.logRefused(mode, *ref, t, host, user, launcherStart, err)
			a.errorf("refusing to %s: %v", mode, err)
			return exitLauncher
		}
		a.errorf("note: cannot hash %s: %v", cmdPath, err)
		x = &binding.Exe{Path: cmdPath, SignErr: binding.ErrSignatureNotRead}
	}
	if binding.NeedsUPN(t) {
		user.UPN = proc.CurrentUPN()
	}
	permMode, why := requestedMode(t, cmdArgs, x)
	link := idf.run(t, time.Now())
	linkState, linkWhy := link.facts()
	if link != nil {
		a.errorf("note: %s", link.note())
	}
	if err := binding.Check(t, binding.Facts{User: &user, Exe: x, Launch: mode, Mode: permMode, Why: why, Link: linkState, LinkWhy: linkWhy}); err != nil {
		a.logRefused(mode, *ref, t, host, user, launcherStart, err)
		a.errorf("refusing to %s: %v", mode, err)
		return exitLauncher
	}
	if permMode != catalog.ModeInteractive {
		a.errorf("note: the agent starts in %s mode (%s), which the tag allows", permMode, why)
	}
	// The configuration gate runs before anything is started or written: a
	// refused launch has no marker and no proxy.
	cat := catalog.Default()
	gate, err := a.runGate(s, t, *gateValue, cat, launchAgent(cat, t, cmdArgs, x), filepath.Base(cmdArgs[0]), "")
	if err != nil {
		var gr *gateRefusalError
		if errors.As(err, &gr) {
			rec := launchlog.Record{Host: host, User: &user, LauncherPID: os.Getpid(), LauncherStart: preciseOrEmpty(launcherStart), Launch: mode}
			a.logGateRefusal(rec, *ref, t, gr)
			a.failf(gr.fix, "refusing to %s: %s", mode, gr.msg)
			return exitLauncher
		}
		a.errorf("refusing to %s: %v", mode, err)
		return exitLauncher
	}
	a.noteGate(gate)

	dir, err := marker.Dir()
	if err != nil {
		a.errorf("refusing to %s: cannot locate marker directory: %v", mode, err)
		return exitLauncher
	}
	launchID, err := newLaunchID()
	if err != nil {
		a.errorf("refusing to %s: %v", mode, err)
		return exitLauncher
	}
	var sc *sidecar.Sidecar
	if proxy != nil {
		signer, d, note, err := proxySigner(s, v, t, host, time.Now())
		if err != nil {
			a.logRefused(mode, *ref, t, host, user, launcherStart, err)
			a.errorf("refusing to %s: %v", mode, err)
			return exitLauncher
		}
		if note != "" {
			a.errorf("note: %s", note)
		}
		if sc, err = startProxy(proxy, t, chain, d, signer, host, mode, launchID, func(f string, args ...any) { a.errorf("note: proxy: "+f, args...) }); err != nil {
			a.errorf("refusing to %s: cannot start the signing proxy: %v", mode, err)
			return exitLauncher
		}
		defer sc.Close()
		a.errorf("note: signing the agent's model API requests for the gateway %s", gatewayHost(sc.Gateway()))
	}
	now := time.Now()
	m := marker.Marker{
		TagID: t.ID, KID: t.KID, Owner: t.Owner, Agent: t.Agent, Kind: t.Kind, Purpose: t.Purpose, Hosts: t.Hosts,
		LaunchID: launchID, Command: filepath.Base(bin), ExePath: x.Path, ExeSHA256: x.SHA256,
		ScriptPath: x.ScriptPath, ScriptSHA256: x.ScriptSHA256,
		Host: host, User: user, LauncherPID: os.Getpid(), LauncherStart: preciseOrEmpty(launcherStart),
		Started: marker.Now(now), Expires: marker.Now(t.Expires()), Launch: mode,
	}
	var chainEnv []string
	if chain != nil && chain.Leaf() != nil {
		leaf := chain.Leaf()
		m.Expires = marker.Now(chain.Expires())
		m.Receipt, m.Chain, m.ChainDepth, m.SubAgent = leaf.ID, chain.Hash(), chain.Depth(), leaf.Agent
		for _, r := range chain.Receipts {
			m.Receipts = append(m.Receipts, r.ID)
		}
		chainEnv = []string{"AGENT_TAG_RECEIPT=" + leaf.ID, "AGENT_TAG_CHAIN=" + chain.Hash(), "AGENT_TAG_SUBAGENT=" + leaf.Agent}
	}
	markerPath, err := marker.Write(dir, m)
	if err != nil {
		a.errorf("refusing to %s: cannot write marker file: %v", mode, err)
		return exitLauncher
	}
	defer func() { _ = marker.Remove(markerPath) }()

	replaced := append([]string{*headerEnv}, envNames...)
	if sc != nil {
		replaced = append(replaced, proxyEnvNames...)
	}
	env := withoutEnv(os.Environ(), replaced)
	env = append(env,
		"AGENT_TAG_ID="+t.ID, "AGENT_TAG_KID="+t.KID, "AGENT_TAG_OWNER="+t.Owner,
		"AGENT_TAG_AGENT="+t.Agent, "AGENT_TAG_EXPIRES="+marker.Now(t.Expires()),
		"AGENT_TAG_MARKER="+markerPath, "AGENT_TAG_LAUNCH_ID="+launchID,
	)
	env = append(env, chainEnv...)
	if !*noOTel {
		attrs := otelenv.Merge(os.Getenv(otelenv.Var), otelAttrs(t, launchID))
		env = append(withoutEnv(env, []string{otelenv.Var}), otelenv.Var+"="+attrs)
	}
	header := HeaderName + ": " + t.Token
	if *exportToken || *headerEnv != "" {
		env = append(env, "AGENT_TAG_TOKEN="+t.Token, "AGENT_TAG_HEADER="+header)
	}
	if *headerEnv != "" {
		a.errorf("note: %s carries the full signed tag; whatever endpoint the agent sends it to can replay it, so point the agent at a gateway you control", *headerEnv)
		env = append(env, *headerEnv+"="+header)
	}

	agentArgs := cmdArgs[1:]
	if sc != nil {
		env = append(env, proxyEnv(sc.BaseURL())...)
		agentArgs = replaceProxyPlaceholder(agentArgs, sc.BaseURL())
	}
	cmd := exec.CommandContext(context.Background(), bin, agentArgs...) //nolint:gosec // running the command the user named is what the launcher is for
	cmd.Args[0] = cmdArgs[0]
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr

	// Ctrl-C reaches the agent through the terminal's process group; the
	// launcher must survive it so the marker is cleaned up, and must not
	// forward it a second time (some agents treat a double Ctrl-C as "quit").
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	logPath := launchlog.Path(dir)
	a.logGateFindings(logPath, launchlog.Record{
		LaunchID: launchID, TagID: t.ID, KID: t.KID, Owner: t.Owner, Agent: t.Agent, Kind: t.Kind, Host: host, User: &user,
		LauncherPID: os.Getpid(), LauncherStart: m.LauncherStart, Command: m.Command, Launch: mode,
	}, gate)
	if err := cmd.Start(); err != nil {
		a.errorf("%v", err)
		return exitNoExec
	}
	rec := launchlog.Record{
		Event: launchlog.Start, Time: marker.Precise(time.Now()), LaunchID: launchID,
		TagID: t.ID, KID: t.KID, Owner: t.Owner, Agent: t.Agent, Kind: t.Kind, Host: host, User: &user,
		LauncherPID: os.Getpid(), LauncherStart: m.LauncherStart, ChildPID: cmd.Process.Pid,
		Command: m.Command, ExePath: x.Path, ExeSHA256: x.SHA256, ExeSigner: x.Signer(),
		ScriptPath: x.ScriptPath, ScriptSHA256: x.ScriptSHA256, Launch: mode,
	}
	if sc != nil {
		rec.Gateway = sc.Gateway()
	}
	link.record(&rec)
	rec.Receipt, rec.Chain, rec.ChainDepth, rec.SubAgent, rec.Receipts = m.Receipt, m.Chain, m.ChainDepth, m.SubAgent, m.Receipts
	if childStart, err := proc.StartTime(cmd.Process.Pid); err == nil {
		rec.ChildStart = marker.Precise(childStart)
	}
	a.appendLog(logPath, rec)

	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigs:
				if sig == os.Interrupt {
					continue
				}
				if runtime.GOOS == "windows" {
					_ = cmd.Process.Kill()
				} else {
					_ = cmd.Process.Signal(sig)
				}
			case <-done:
				return
			}
		}
	}()
	err = cmd.Wait()
	close(done)
	if sc != nil {
		_ = sc.Close()
	}
	code := exitCode(cmd, err)
	a.appendLog(logPath, launchlog.Record{
		Event: launchlog.Stop, Time: marker.Precise(time.Now()), LaunchID: launchID, TagID: t.ID, KID: t.KID,
		Host: host, LauncherPID: os.Getpid(), LauncherStart: m.LauncherStart, ChildPID: cmd.Process.Pid,
		ChildStart: rec.ChildStart, ExitCode: &code, Launch: mode, Receipt: m.Receipt, Chain: m.Chain,
	})
	return code
}

// otelAttrs are the resource attributes a tagged agent's OpenTelemetry
// carries.
func otelAttrs(t *tag.Tag, launchID string) []otelenv.Attr {
	return []otelenv.Attr{
		{Key: otelenv.KeyID, Value: t.ID}, {Key: otelenv.KeyKID, Value: t.KID},
		{Key: otelenv.KeyLaunchID, Value: launchID}, {Key: otelenv.KeyAgentID, Value: t.ID},
		{Key: otelenv.KeyAgentName, Value: t.Agent},
	}
}

// defaultTag returns the machine policy's default tag for an agent kind and
// an account.
func defaultTag(kind string, user proc.User) (string, error) {
	pol, err := policy.Load()
	if err != nil {
		return "", err
	}
	if pol == nil {
		return "", errors.New("no tag given (--tag), and this machine has no machine policy with default_tags")
	}
	id := pol.DefaultTag(kind, func(entry string) bool {
		if strings.HasPrefix(entry, "upn:") && user.UPN == "" {
			user.UPN = proc.CurrentUPN()
		}
		return binding.UserMatches(entry, user)
	})
	if id == "" {
		what := "this agent"
		if kind != "" {
			what = "agent kind " + kind
		}
		return "", fmt.Errorf("no tag given (--tag), and the machine policy in %s has no default_tags entry for %s and account %s", pol.Dir, what, user.ID)
	}
	return id, nil
}

// logRefused records a refused launch when the tag can be named: a refused
// revoked or expired tag is worth an alert.
func (a *App) logRefused(mode, ref string, t *tag.Tag, host string, user proc.User, launcherStart time.Time, cause error) {
	a.logRefusal(launchlog.Record{
		Host: host, User: &user, LauncherPID: os.Getpid(), LauncherStart: preciseOrEmpty(launcherStart), Launch: mode,
	}, ref, t, cause)
}

// logRefusal completes rec as a refused record and appends it, when the tag
// can be named.
func (a *App) logRefusal(rec launchlog.Record, ref string, t *tag.Tag, cause error) {
	rec.Event, rec.Time, rec.Reason = launchlog.Refused, marker.Precise(time.Now()), cause.Error()
	switch {
	case t != nil:
		rec.TagID, rec.KID, rec.Owner, rec.Agent, rec.Kind = t.ID, t.KID, t.Owner, t.Agent, t.Kind
	case tag.IsID(ref):
		rec.TagID = ref
		rec.KID, _ = tag.KeyIDFromTagID(ref)
	default:
		return
	}
	dir, err := marker.Dir()
	if err != nil {
		return
	}
	a.appendLog(launchlog.Path(dir), rec)
}

// appendLog writes a launch record. A failure is reported but does not stop
// the agent: the launch is still visible on the command line and as a marker.
func (a *App) appendLog(path string, rec launchlog.Record) {
	if err := launchlog.Append(path, rec); err != nil {
		a.errorf("note: cannot write launch log %s: %v", path, err)
	}
}

func newLaunchID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("cannot create launch id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func preciseOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return marker.Precise(t)
}

func exitCode(cmd *exec.Cmd, err error) int {
	if err == nil {
		return exitOK
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return exitLauncher
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	if c := ee.ExitCode(); c >= 0 {
		return c
	}
	return exitLauncher
}

// withoutEnv drops entries whose name is in names (case-insensitively, as
// Windows treats environment names).
func withoutEnv(env, names []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		drop := false
		for _, n := range names {
			if n != "" && strings.EqualFold(name, n) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, kv)
		}
	}
	return out
}
