// Package cli implements the agent-tag command line.
package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/store"
)

// Exit codes: see exitcodes.go, the one place that documents them.
const (
	exitOK       = 0
	exitInvalid  = 1 // verify: tag is not valid; other commands: failure
	exitUsage    = 2
	exitLauncher = 125
	exitNoExec   = 126
	exitNotFound = 127
)

// App is one invocation of the CLI with injectable streams.
type App struct {
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Version string

	cmd  string // the command being run, for error hints
	json *bool  // the command's --json flag, when it has one

	// Test hooks of doctor: the clock, the user's home directory and the
	// program lookup.
	doctorNow      func() time.Time
	doctorHome     string
	doctorLookPath func(string) (string, error)
	// managedRoot is where doctor, scan and watch look for the managed
	// settings files; tests point it at a temporary directory ("" is the
	// real file system).
	managedRoot string

	// Build is provenance for the version command, such as "commit 1a2b3c4, 2026-12-05, go1.27.3
	// linux/amd64". Empty for development builds. It is not part of Version, which also goes into
	// User-Agent headers.
	Build string

	record func(*flag.FlagSet) // set by cmdFlags to catch a command's flag set

	// now is the clock of approve and of the hook's approval gate (time.Now when nil), so that
	// a test decides when an approval is signed and when it is checked instead of sleeping.
	now func() time.Time
}

// clock returns the time for the approval commands and the hook.
func (a *App) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

const usage = `agent-tag - sign, verify and launch AI agents under an owner tag that EDR can see

Usage:
  agent-tag <command> [flags]

Commands:
  init       first-run setup: owner, key, trust, first tag, agent hooks
  keygen     create an owner key pair
  issue      sign a tag for an agent
  verify     check a tag: signature, expiry, host, revocation
  revoke     revoke a tag, a device delegation or a delegation receipt you issued
  run        verify a tag, then launch an agent command under it; --proxy signs
             its model API requests for a gateway
  wrap       the same for an agent product's process wrapper setting
  attach     bind a tag to a running agent, from the agent's own hook
  hook       record an agent's tool call in the action log, from its tool hooks
  audit      check the hash chain and signed checkpoints of the logs; import OpenTelemetry tool events
  evidence   write and check a signed evidence bundle of the logs, the reconcile output and the tags
  approve    sign a short-lived human approval for a tool call or gateway route that a rule holds
  halt       emergency stop: refuse every tool call, launch and gateway request until cleared
  pdp        serve an AuthZEN 1.0 policy decision point that answers from agent-tag's own policies
  integrate  print the hook and wrapper configuration for an agent
  managed    generate and verify the administrator-owned settings files of Claude Code and Codex
  catalog    list and search the AI agents agent-tag knows, and how each can be attached
  list       show running tagged agents, known tags with --tags, revoked ids with --revoked
  scan       verify the agents running on this machine, from its process table
  inventory  list the MCP servers, skills, hooks and rules files of the agents here, with hashes and drift
  allow      sign an allow-list of the MCP servers, skills, hooks and rules files you approve
  watch      scan every interval and log agents that appear, change or stop; --enforce acts on revoked ones
  enforce    check the running agents against the current revocations once, and optionally end the ones that fail
  top        live full-screen view of the agents on this machine and their verdicts
  trust      trust another owner's public key, or an org key with --org
  publish    write your public key, tags and revocations as a registry
  pull       fetch and verify registries and trust bundles
  bundle     sign an org trust bundle: owner keys to trust, registries to pull
  device     create this device's key and install delegations for it
  delegate   let a device key certify launches of your tags (for run --proxy)
  receipt    sign, list, export and import delegation receipts that narrow a tag for a sub-agent
  gateway    verify signed model API requests and forward them (observe or require)
  export     render a tag as an Agent Passport claim set or a Signature Agent Card, or verify a passport
  card       sign an A2A Agent Card with the owner key, or verify its signatures offline
  token      verify an agent identity token (JWT-SVID, Entra, ID-JAG, Txn-Token) offline against a key file
  ssf        send and receive Shared Signals (CAEP, RISC): a revocation out, a revoked session in
  bom        write and verify the agent's signed bill of materials (CycloneDX, in-toto, DSSE)
  reconcile  verify the agent launches in EDR process telemetry; --from and --push
             pull it from EDR and SIEM APIs and push the verdicts back
  forward    send the launch, action and gateway logs to Splunk, Sentinel, syslog or an OTLP endpoint, resuming from a cursor
  sentinel   write the Azure template for the table the Sentinel logs target sends to
  rules      write the detection content that goes with the event targets: the Splunk add-on
  dashboard  serve a read-only web dashboard of this machine on 127.0.0.1
  snapshot   write a timestamped snapshot of this machine into a fleet directory
  report     build the fleet report (HTML, Markdown, JSON) from scan, reconcile and gateway output
  respond    flag or stop the agent a SIEM alert names (the Wazuh active response)
  doctor     check this machine's setup: keys, trust, registry freshness, hooks, managed settings, launch log, clock
  completion print the completion script of a shell (bash, zsh, fish, powershell)
  man        write the man pages
  version    print the version
  help       'agent-tag help <command>' or 'agent-tag help exit-codes'

New here? 'agent-tag init' sets up this account in one command.
State lives in $AGENT_TAG_HOME (default: your user config dir, agent-tag/).
Run 'agent-tag help <command>' for the flags and an example of a command. Commands that print data take --json.
Colour is used only on a terminal and never when NO_COLOR is set. Exit codes: 'agent-tag help exit-codes'.
`

// Run executes the CLI and returns the process exit code.
func (a *App) Run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, usage)
		return exitUsage
	}
	cmd, rest := args[0], args[1:]
	a.cmd, a.json = cmd, nil
	switch cmd {
	case "init":
		return a.init(rest)
	case "completion":
		return a.completion(rest)
	case "man":
		return a.man(rest)
	case "__complete":
		return a.complete(rest)
	case "keygen":
		return a.keygen(rest)
	case "issue":
		return a.issue(rest)
	case "verify":
		return a.verify(rest)
	case "revoke":
		return a.revoke(rest)
	case "run":
		return a.run(rest)
	case "wrap":
		return a.wrap(rest)
	case "attach":
		return a.attach(rest)
	case "hook":
		return a.hook(rest)
	case "audit":
		return a.audit(rest)
	case "evidence":
		return a.evidenceCmd(rest)
	case "approve":
		return a.approve(rest)
	case "halt":
		return a.halt(rest)
	case "pdp":
		return a.pdp(rest)
	case "integrate":
		return a.integrate(rest)
	case "managed":
		return a.managedCmd(rest)
	case "catalog":
		return a.catalogCmd(rest)
	case "list":
		return a.list(rest)
	case "inventory":
		return a.inventoryCmd(rest)
	case "allow":
		return a.allow(rest)
	case "scan":
		return a.scan(rest)
	case "watch":
		return a.watch(rest)
	case "enforce":
		return a.enforceCmd(rest)
	case "top":
		return a.top(rest)
	case "trust":
		return a.trust(rest)
	case "publish":
		return a.publish(rest)
	case "pull":
		return a.pull(rest)
	case "bundle":
		return a.bundle(rest)
	case "device":
		return a.device(rest)
	case "delegate":
		return a.delegate(rest)
	case "receipt":
		return a.receipt(rest)
	case "gateway":
		return a.gateway(rest)
	case "export":
		return a.export(rest)
	case "token":
		return a.tokenCmd(rest)
	case "ssf":
		return a.ssfCmd(rest)
	case "card":
		return a.card(rest)
	case "bom":
		return a.bomCmd(rest)
	case "reconcile":
		return a.reconcile(rest)
	case "forward":
		return a.forward(rest)
	case "sentinel":
		return a.sentinelCmd(rest)
	case "rules":
		return a.rulesCmd(rest)
	case "doctor":
		return a.doctor(rest)
	case "report":
		return a.fleetReport(rest)
	case "respond":
		return a.respondCmd(rest)
	case "dashboard":
		return a.dashboard(rest)
	case "snapshot":
		return a.snapshot(rest)
	case "version", "--version", "-version":
		return a.version(rest)
	case "help", "-h", "--help", "-help":
		return a.help(rest)
	}
	a.cmd = ""
	a.failf("run 'agent-tag help' for the list of commands", "unknown command %q", cmd)
	return exitUsage
}

// version prints the version, as JSON with --json.
func (a *App) version(args []string) int {
	fs := a.bareFlags("version")
	asJSON := a.jsonFlag(fs)
	if _, code, ok := a.parse(fs, args); !ok {
		return code
	}
	step, hasStep := RoadmapStep(a.Version)
	if *asJSON {
		info := map[string]any{"version": a.Version}
		if hasStep {
			info["roadmap_step"] = step
		}
		if a.Build != "" {
			info["build"] = a.Build
		}
		return a.printJSON(info)
	}
	var details []string
	if hasStep {
		details = append(details, fmt.Sprintf("roadmap step v%d", step))
	}
	if a.Build != "" {
		details = append(details, a.Build)
	}
	if len(details) > 0 {
		fmt.Fprintf(a.Stdout, "agent-tag %s (%s)\n", a.Version, strings.Join(details, "; "))
	} else {
		fmt.Fprintln(a.Stdout, "agent-tag", a.Version)
	}
	return exitOK
}

// RoadmapStep maps a release version to the roadmap step it is the state of. Until 1.0.0 the
// minor number is the highest roadmap step a release includes, so v0.35.0 and its patch releases
// are roadmap step v35 (docs/releasing.md#version-scheme). Anything else has no step: a
// development build, a build between releases such as v0.35.0-3-g1a2b3c4, and every 1.x release.
func RoadmapStep(version string) (int, bool) {
	rest, ok := strings.CutPrefix(strings.TrimPrefix(version, "v"), "0.")
	if !ok {
		return 0, false
	}
	minor, patch, ok := strings.Cut(rest, ".")
	if !ok {
		return 0, false
	}
	step, err := strconv.Atoi(minor)
	if err != nil || step < 1 || strconv.Itoa(step) != minor {
		return 0, false
	}
	if n, err := strconv.Atoi(patch); err != nil || n < 0 || strconv.Itoa(n) != patch {
		return 0, false
	}
	return step, true
}

// help prints the command list, the flags and an example of a command, or
// the exit codes.
func (a *App) help(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stdout, usage)
		return exitOK
	}
	if args[0] == "exit-codes" {
		a.printExitCodes(a.Stdout)
		return exitOK
	}
	name := strings.Join(args, " ")
	if args[0] == "-h" || args[0] == "--help" {
		name = "help"
	}
	d, ok := docOf(name)
	if !ok {
		a.failf("run 'agent-tag help' for the list of commands", "no help for %q", name)
		return exitUsage
	}
	// The command prints its own help, to this command's stdout.
	shown := &App{Stdin: a.Stdin, Stdout: a.Stdout, Stderr: a.Stdout, Version: a.Version}
	switch d.Name {
	case "help":
		fmt.Fprintf(a.Stdout, "Usage: agent-tag %s\n\n%s.\n\nExample:\n  %s\n", usageLine(d, d.Name), capitalize(d.Summary), d.Example)
		return exitOK
	}
	return shown.Run(append(strings.Fields(d.Name), "-h"))
}

// jsonFlag registers --json, the same flag with the same meaning on every
// command that prints data. Errors also switch to JSON (on stderr) when it
// is set.
func (a *App) jsonFlag(fs *flag.FlagSet) *bool {
	a.json = fs.Bool("json", false, "print the result as JSON on stdout (no colour, stable keys); errors then go to stderr as JSON too")
	return a.json
}

// jsonMode reports whether the running command was given --json.
func (a *App) jsonMode() bool { return a.json != nil && *a.json }

// printJSON writes v as indented JSON followed by a newline.
func (a *App) printJSON(v any) int {
	enc := json.NewEncoder(a.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	return exitOK
}

// flags creates a flag set that reports errors to stderr and registers --home.
func (a *App) flags(name string) (*flag.FlagSet, *string) {
	fs := a.bareFlags(name)
	home := fs.String("home", "", "state directory (default $AGENT_TAG_HOME or the user config dir)")
	return fs, home
}

// bareFlags is flags without --home, for the commands that read no state.
func (a *App) bareFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("agent-tag "+name, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	fs.Usage = a.usageOf(fs, name)
	if a.record != nil {
		a.record(fs)
	}
	return fs
}

// parse parses args, allowing flags before and after positional arguments.
// It returns the positional arguments, and ok=false (with the exit code) when
// the caller should return immediately.
func (a *App) parse(fs *flag.FlagSet, args []string) (pos []string, code int, ok bool) {
	for {
		if code, ok := a.parseFlags(fs, args); !ok {
			return nil, code, false
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, 0, true
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// parse is a.parse for a command that has no App at hand: it reports flag
// errors to the flag set's output. Commands written as App methods use a.parse.
func parse(fs *flag.FlagSet, args []string) (pos []string, code int, ok bool) {
	return (&App{Stderr: fs.Output()}).parse(fs, args)
}

// parseFlags runs fs.Parse. A flag error is reported like every other error
// (the problem and a fix line) instead of the flag package's own text and a
// dump of every flag; -h prints the usage and succeeds.
func (a *App) parseFlags(fs *flag.FlagSet, args []string) (code int, ok bool) {
	usageFn, out := fs.Usage, fs.Output()
	fs.Usage = func() {}
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	fs.Usage = usageFn
	fs.SetOutput(out)
	switch {
	case err == nil:
		return exitOK, true
	case errors.Is(err, flag.ErrHelp):
		if usageFn != nil {
			usageFn()
		}
		return exitOK, false
	}
	a.errorf("%v", err)
	return exitUsage, false
}

func (a *App) open(home string) (*store.Store, bool) {
	s, err := store.Open(home)
	if err != nil {
		a.errorf("%v", err)
		return nil, false
	}
	chain.SetStoreRoot(s.Root)
	return s, true
}

// multi is a flag.Value collecting repeated values verbatim; unlike repeated
// it does not split on commas, which publisher names contain.
type multi []string

func (m *multi) String() string { return strings.Join(*m, "; ") }
func (m *multi) Set(v string) error {
	if v = strings.TrimSpace(v); v == "" {
		return errors.New("empty value")
	}
	*m = append(*m, v)
	return nil
}

// repeated is a flag.Value collecting repeated or comma separated values.
type repeated []string

func (r *repeated) String() string { return strings.Join(*r, ",") }
func (r *repeated) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*r = append(*r, p)
		}
	}
	return nil
}

// parseTTL accepts Go durations plus a "d" (days) suffix such as "90d".
func parseTTL(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid ttl %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid ttl %q", s)
	}
	return d, nil
}
