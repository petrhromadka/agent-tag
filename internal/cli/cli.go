// Package cli implements the agent-tag command line.
package cli

import (
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/store"
)

// Exit codes. Launcher failures use 125 so they stay distinct from the exit
// status of the agent being launched (same convention as `docker run`).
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
}

const usage = `agent-tag - sign, verify and launch AI agents under an owner tag that EDR can see

Usage:
  agent-tag <command> [flags]

Commands:
  keygen    create an owner key pair
  issue     sign a tag for an agent
  verify    check a tag: signature, expiry, host, revocation
  revoke    revoke a tag or a device delegation you issued
  run       verify a tag, then launch an agent command under it; --proxy signs
            its model API requests for a gateway
  wrap      the same for an agent product's process wrapper setting
  attach    bind a tag to a running agent, from the agent's own hook
  integrate print the hook and wrapper configuration for an agent
  list      show running tagged agents, known tags with --tags, revoked ids with --revoked
  scan      verify the agents running on this machine, from its process table
  watch     scan every interval and log agents that appear, change or stop
  trust     trust another owner's public key, or an org key with --org
  publish   write your public key, tags and revocations as a registry
  pull      fetch and verify registries and trust bundles
  bundle    sign an org trust bundle: owner keys to trust, registries to pull
  device    create this device's key and install delegations for it
  delegate  let a device key certify launches of your tags (for run --proxy)
  gateway   verify signed model API requests and forward them (observe or require)
  reconcile verify the agent launches in EDR process telemetry; --from and --push
            pull it from EDR and SIEM APIs and push the verdicts back
  version   print the version

State lives in $AGENT_TAG_HOME (default: your user config dir, agent-tag/).
Run 'agent-tag <command> -h' for the flags of a command.
`

// Run executes the CLI and returns the process exit code.
func (a *App) Run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, usage)
		return exitUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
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
	case "integrate":
		return a.integrate(rest)
	case "list":
		return a.list(rest)
	case "scan":
		return a.scan(rest)
	case "watch":
		return a.watch(rest)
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
	case "gateway":
		return a.gateway(rest)
	case "reconcile":
		return a.reconcile(rest)
	case "version", "--version", "-version":
		fmt.Fprintln(a.Stdout, "agent-tag", a.Version)
		return exitOK
	case "help", "-h", "--help", "-help":
		fmt.Fprint(a.Stdout, usage)
		return exitOK
	}
	fmt.Fprintf(a.Stderr, "agent-tag: unknown command %q\n\n%s", cmd, usage)
	return exitUsage
}

func (a *App) errorf(format string, args ...any) {
	fmt.Fprintf(a.Stderr, "agent-tag: "+format+"\n", args...)
}

// flags creates a flag set that reports errors to stderr and registers --home.
func (a *App) flags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet("agent-tag "+name, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	home := fs.String("home", "", "state directory (default $AGENT_TAG_HOME or the user config dir)")
	return fs, home
}

// parse parses args, allowing flags before and after positional arguments.
// It returns the positional arguments, and ok=false (with the exit code) when
// the caller should return immediately.
func parse(fs *flag.FlagSet, args []string) (pos []string, code int, ok bool) {
	for {
		if err := fs.Parse(args); err != nil {
			if err == flag.ErrHelp {
				return nil, exitOK, false
			}
			return nil, exitUsage, false
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, 0, true
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func (a *App) open(home string) (*store.Store, bool) {
	s, err := store.Open(home)
	if err != nil {
		a.errorf("%v", err)
		return nil, false
	}
	return s, true
}

// multi is a flag.Value collecting repeated values verbatim; unlike repeated
// it does not split on commas, which publisher names contain.
type multi []string

func (m *multi) String() string { return strings.Join(*m, "; ") }
func (m *multi) Set(v string) error {
	if v = strings.TrimSpace(v); v == "" {
		return fmt.Errorf("empty value")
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
