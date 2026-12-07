package cli

import (
	"crypto/sha1" //nolint:gosec // EDRs report SHA-1 as well, so the report carries it for matching; nothing here trusts it
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/registry"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/agentsinfo"
	"github.com/petrhromadka/agent-tag/internal/telemetry/defender"
	"github.com/petrhromadka/agent-tag/internal/telemetry/elastic"
	"github.com/petrhromadka/agent-tag/internal/telemetry/falcon"
	"github.com/petrhromadka/agent-tag/internal/telemetry/files"
	gitlog "github.com/petrhromadka/agent-tag/internal/telemetry/git"
	"github.com/petrhromadka/agent-tag/internal/telemetry/github"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
	"github.com/petrhromadka/agent-tag/internal/telemetry/network"
	"github.com/petrhromadka/agent-tag/internal/telemetry/osquery"
	"github.com/petrhromadka/agent-tag/internal/telemetry/sysmon"
)

// inputFormats are the telemetry formats reconcile reads, by --input name.
var inputFormats = map[string]telemetry.Reader{
	"events":    telemetry.ReadEvents,
	"launchlog": launches.Read,
	"defender":  defender.Read,
	"sysmon":    sysmon.Read,
	"falcon":    falcon.Read,
	"osquery":   osquery.Read,
	"elastic":   elastic.Read,
}

// inventoryFormats are the inventory formats reconcile reads, by --input
// name: exports of what an EDR knows is installed, not of process starts.
var inventoryFormats = map[string]telemetry.InventoryReader{
	reconcile.InventoryFormat: agentsinfo.Read,
}

// networkFormats are the network telemetry formats reconcile reads, by --input
// name: connections and DNS queries, joined with the verdicts and the AI
// endpoint catalog (docs/reconcile.md, "AI egress attribution"). "proxy" is
// built from --proxy-columns when the input is opened.
var networkFormats = map[string]network.Reader{
	"sysmon-net":   network.ReadSysmon,
	"defender-net": network.ReadDefender,
	"elastic-net":  network.ReadElastic,
	"zeek":         network.ReadZeek,
	"network":      network.ReadEvents,
}

// fileFormats are the file telemetry formats reconcile reads, by --input name:
// file creations and opens, joined with the process tree and the sensitive path
// classifier (docs/reconcile.md, "Secret access and agent configuration
// writes").
var fileFormats = map[string]files.Reader{
	"sysmon-file":   files.ReadSysmon,
	"defender-file": files.ReadDefender,
	"osquery-file":  files.ReadOSQuery,
	"eslogger":      files.ReadESLogger,
	"files":         files.ReadEvents,
}

// proxyFormat is the --input name of a web proxy CSV.
const proxyFormat = "proxy"

func formatNames() string {
	names := make([]string, 0, len(inputFormats)+len(inventoryFormats)+len(networkFormats)+len(fileFormats)+2)
	names = append(names, proxyFormat)
	for n := range networkFormats {
		names = append(names, n)
	}
	for n := range fileFormats {
		names = append(names, n)
	}
	names = append(names, reconcile.OTelFormat, reconcile.AuditFormat, reconcile.GitFormat)
	for n := range inputFormats {
		names = append(names, n)
	}
	for n := range inventoryFormats {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// Output files written by reconcile --out.
const (
	outJSON = "reconcile.json"
	outCSV  = "lookup.csv"
	outMD   = "summary.md"
	// outOTLP is written with --format otlp: the verdicts as OTLP JSON log records.
	outOTLP = "reconcile.otlp.json"
)

// input is one --input.
type input struct {
	format, file string
	read         telemetry.Reader
	// inventory reads an inventory export (read is nil then).
	inventory telemetry.InventoryReader
	// otel marks an OTLP JSON logs file of an agent's own OpenTelemetry
	// export, which joins the action records instead of the process tree.
	otel bool
	// cloud marks a cloud agent input: the audit log export of a GitHub
	// organisation (github-audit:<file>) or a repository (git:<path>).
	cloud bool
	// network reads network telemetry (connections and DNS queries) instead
	// of process events.
	network network.Reader
	// files reads file telemetry (file creations and opens) instead of
	// process events.
	files files.Reader
}

// reconcileJob is what one reconciliation needs besides the telemetry: the
// parsed flags that decide what claims are verified against.
type reconcileJob struct {
	a                        *App
	s                        *store.Store
	pub, revs, registries    []string
	me, signers              []string
	launchSHA256, launchSHA1 map[string]bool
	aliases                  map[string]string
	cat                      *catalog.Catalog
	device, out, format      string
	jsonl                    string
	// frameworks adds the framework ids column to the CSV lookup table.
	frameworks bool
	ins        []input
	// gateways are the --gateway-log files, read again on every run.
	gateways []string
	// actionLogs are the --action-log files, read again on every run.
	actionLogs []string
	// endpoints is the --endpoints catalog (nil: the built-in one), dnsWindow
	// the --dns-window and clients the --client-map pairs (address, device).
	endpoints *catalog.Endpoints
	dnsWindow time.Duration
	clients   [][2]string
	// notesShown is set after the first run printed its notes, so a long
	// --interval run does not repeat them every time.
	notesShown bool
}

func (a *App) reconcile(args []string) int {
	fs, home := a.flags("reconcile")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: agent-tag reconcile --input <format>:<file> [--input ...] [flags]\n"+
			"       agent-tag reconcile --from <source> [--from ...] [--push <target> ...] [--interval <duration>] [flags]\n\n"+
			"Verifies the agent launches that process telemetry shows: which processes run under a valid tag\n"+
			"of yours or of another trusted owner, which claim a tag they have no right to, and which known\n"+
			"agents run untagged. --input reads exported files (formats: %s);\n"+
			"--from pulls from the sources of the connector configuration (EDR and SIEM APIs, osquery\n"+
			"logs) and --push sends the verdicts to its targets (see docs/connectors.md).\n\nFlags:\n", formatNames())
		a.endUsage(fs)
	}
	var inputs, registries, me, launchers, signers, hashFiles, from, push, gateways, actionLogs multi
	var pub, revs repeated
	fs.Var(&inputs, "input", "telemetry to read, as <format>:<file> ('-' reads stdin) (repeatable); sysmon-net, defender-net, elastic-net, zeek, proxy and network read network telemetry (Sysmon events 3 and 22, DeviceNetworkEvents, ECS network and dns events, Zeek dns.log and conn.log, a proxy CSV, normalized events) and join it with the AI endpoint catalog (docs/reconcile.md); sysmon-file, defender-file, osquery-file, eslogger and files read file telemetry (Sysmon event 11, DeviceFileEvents and the SensitiveFileRead of DeviceEvents, osquery process_file_events, eslogger open, create, write and rename events, normalized events) and report secret-access and agent-config-written (docs/reconcile.md); otel:<file> reads an agent's OTLP JSON log file (tool events of Claude Code and Codex) as action records; github-audit:<file> reads the audit log export of a GitHub enterprise or organisation and judges the sessions of cloud agents (docs/cloud-agents.md); git:<directory> reads the commits of a repository and judges the agents they name")
	var clientMaps multi
	proxyCols := fs.String("proxy-columns", "", "with --input proxy:<file>: which column of the proxy CSV is which, as role=name pairs separated by commas (roles: time, host, user, url, bytes, client; default: columns of those names), e.g. time=ts,host=cs-host,user=cs-username,url=cs-uri,client=c-ip")
	endpointsFile := fs.String("endpoints", "", "AI endpoint catalog file for the network inputs (default: the built-in catalog, catalog/endpoints.json)")
	dnsWindow := fs.String("dns-window", "5m", "with a network input: how long a DNS answer names the address it holds for the connections of the same client")
	fs.Var(&clientMaps, "client-map", "with a network input that names no device (Zeek, a proxy): the device that has this client address, as <address>=<device> (repeatable)")
	fs.Var(&gateways, "gateway-log", "join this gateway log (JSON lines of 'agent-tag gateway --log') with the launches, to show the LLM usage of each (repeatable; '-' reads stdin)")
	fs.Var(&actionLogs, "action-log", "join this action log (JSON lines of 'agent-tag hook', actions.jsonl) with the launches, to show the tool calls of each (repeatable; '-' reads stdin)")
	fs.Var(&from, "from", "pull telemetry from this source of the connector configuration (repeatable)")
	fs.Var(&push, "push", "push the verdicts to this target of the connector configuration (repeatable)")
	fs.Var(&registries, "registry", "also read this registry or trust bundle (URL, directory or .jws), verified like 'pull' but not cached (repeatable)")
	fs.Var(&me, "me", "count tags of this key as mine: a fingerprint or short key id (repeatable; default: the owner keys in your store)")
	fs.Var(&launchers, "launcher", "accept this agent-tag build as a genuine launcher: a file or sha256:<hex> (repeatable)")
	fs.Var(&signers, "launcher-signer", "accept launchers with a valid code signature of this publisher (repeatable)")
	fs.Var(&hashFiles, "hash-file", "learn the SHA-1 of this file, so that telemetry that records only SHA-1 matches its SHA-256 (repeatable)")
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable; not allowed under a machine policy)")
	fs.Var(&revs, "revocations", "also read this revocation list file (repeatable)")
	catalogFile := fs.String("catalog", "", "agent catalog file (default: the built-in catalog, catalog/agents.json)")
	device := fs.String("device", "", "device name for events that name none (osqueryi output, an eslogger file)")
	out := fs.String("out", "", "write "+outJSON+", "+outCSV+" and "+outMD+" into this directory")
	jsonl := fs.String("jsonl", "", "append one agent-verdict record per agent of every run (JSON lines, the format of the launch log) to this file, for a log shipper such as the Wazuh agent; '-' prints them on stdout instead of the report")
	format := fs.String("format", "md", "what to print on stdout without --out: md, json, csv, otlp (the verdicts as OpenTelemetry log records), or "+siemfmt.Formats+" (one SIEM event per agent and per finding, docs/siem-formats.md); --json is --format json")
	conns := fs.String("connectors", "", "connector configuration file (default: connectors.json in the state directory)")
	stateDir := fs.String("state", "", "where --from keeps checkpoints and pulled events (default: connector-state in the state directory)")
	lookback := fs.String("lookback", "24h", "with --from: how much telemetry history the verdicts cover (e.g. 24h, 7d)")
	overlap := fs.String("overlap", "15m", "with --from: pull again this far before the last checkpoint, for records that arrive late")
	interval := fs.String("interval", "", "with --from: run again every interval (e.g. 1h) until stopped; without it, run once")
	since := fs.String("since", "", "with --from: pull exactly the window from this time (RFC 3339), without checkpoints")
	until := fs.String("until", "", "with --since: the end of the window (RFC 3339; default: now)")
	frameworks := fs.Bool("frameworks", false, "add a frameworks column (MITRE ATLAS and OWASP ids, space separated) to the CSV lookup table; the JSON always has them")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if *asJSON {
		formatSet := false
		fs.Visit(func(f *flag.Flag) { formatSet = formatSet || f.Name == "format" })
		if formatSet && *format != "json" {
			a.failf("drop --json, or use --format json", "--json and --format %s exclude each other", *format)
			return exitUsage
		}
		*format = "json"
	}
	connectorMode := len(from) > 0 || len(push) > 0
	if len(pos) != 0 || (len(inputs) == 0 && len(from) == 0) {
		fs.Usage()
		return exitUsage
	}
	if *format != "md" && *format != "json" && *format != "csv" && *format != "otlp" && !siemfmt.Is(*format) {
		a.errorf("--format must be md, json, csv, otlp, or %s", siemfmt.Formats)
		return exitUsage
	}
	if *jsonl == "-" && (*format == "json" || *format == "otlp" || siemfmt.Is(*format) || *out != "") {
		a.failf("write the records to a file with --jsonl <file>", "--jsonl - prints on stdout, as --json does, and cannot go with --out either")
		return exitUsage
	}
	if *conns != "" && !connectorMode {
		a.errorf("--connectors needs --from or --push")
		return exitUsage
	}
	pullFlagSet := *stateDir != "" || *interval != "" || *since != "" || *until != "" || flagSet(fs, "lookback") || flagSet(fs, "overlap")
	if pullFlagSet && len(from) == 0 {
		a.errorf("--state, --lookback, --overlap, --interval, --since and --until need --from")
		return exitUsage
	}
	job := &reconcileJob{a: a, pub: pub, revs: revs, registries: registries, signers: signers,
		launchSHA256: map[string]bool{}, launchSHA1: map[string]bool{}, aliases: map[string]string{},
		device: *device, out: *out, format: *format, jsonl: *jsonl, frameworks: *frameworks}
	stdin := 0
	var proxyRead network.Reader
	if *proxyCols != "" || inputsHave(inputs, proxyFormat) {
		cols, err := network.ParseProxyColumns(*proxyCols)
		if err != nil {
			a.errorf("--proxy-columns: %v", err)
			return exitUsage
		}
		proxyRead = network.ProxyReader(cols)
	}
	if *proxyCols != "" && !inputsHave(inputs, proxyFormat) {
		a.errorf("--proxy-columns needs --input proxy:<file>")
		return exitUsage
	}
	for _, in := range inputs {
		f, file, ok := strings.Cut(in, ":")
		read, inv, net, fl := inputFormats[f], inventoryFormats[f], networkFormats[f], fileFormats[f]
		if f == proxyFormat {
			net = proxyRead
		}
		isOTel := f == reconcile.OTelFormat
		isCloud := f == reconcile.AuditFormat || f == reconcile.GitFormat
		if !ok || file == "" || (read == nil && inv == nil && net == nil && fl == nil && !isOTel && !isCloud) {
			a.errorf("--input %q: want <format>:<file> with a format of %s", in, formatNames())
			return exitUsage
		}
		if f == reconcile.GitFormat && file == "-" {
			a.errorf("--input %q: git reads the commits of a repository, so name its directory", in)
			return exitUsage
		}
		if file == "-" {
			stdin++
		}
		job.ins = append(job.ins, input{format: f, file: file, read: read, inventory: inv, otel: isOTel, cloud: isCloud, network: net, files: fl})
	}
	if *endpointsFile != "" {
		eps, err := catalog.LoadEndpoints(*endpointsFile)
		if err != nil {
			a.errorf("--endpoints: %v", err)
			return exitInvalid
		}
		job.endpoints = eps
	}
	win, err := parseTTL(*dnsWindow)
	if err != nil || win <= 0 {
		a.errorf("--dns-window: want a duration such as 5m")
		return exitUsage
	}
	job.dnsWindow = win
	for _, m := range clientMaps {
		addr, dev, ok := strings.Cut(m, "=")
		if !ok || strings.TrimSpace(addr) == "" || strings.TrimSpace(dev) == "" {
			a.errorf("--client-map %q: want <address>=<device>", m)
			return exitUsage
		}
		job.clients = append(job.clients, [2]string{addr, dev})
	}
	for _, g := range gateways {
		if g == "" {
			a.errorf("--gateway-log needs a file")
			return exitUsage
		}
		if g == "-" {
			stdin++
		}
	}
	job.gateways = gateways
	for _, g := range actionLogs {
		if g == "" {
			a.errorf("--action-log needs a file")
			return exitUsage
		}
		if g == "-" {
			stdin++
		}
	}
	job.actionLogs = actionLogs
	if stdin > 1 {
		a.errorf("only one --input, --gateway-log or --action-log can read stdin")
		return exitUsage
	}
	if stdin > 0 && *interval != "" {
		a.errorf("--interval cannot read an --input, --gateway-log or --action-log from stdin")
		return exitUsage
	}
	for _, l := range launchers {
		if h, ok := strings.CutPrefix(l, "sha256:"); ok {
			h = strings.ToLower(h)
			if !isHex(h, 64) {
				a.errorf("--launcher %s: want sha256:<64 hex>", l)
				return exitUsage
			}
			job.launchSHA256[h] = true
			continue
		}
		h256, h1, err := fileHashes(l)
		if err != nil {
			a.errorf("--launcher: %v", err)
			return exitUsage
		}
		job.launchSHA256[h256], job.launchSHA1[h1] = true, true
		job.aliases[h1] = h256
	}
	for _, f := range hashFiles {
		h256, h1, err := fileHashes(f)
		if err != nil {
			a.errorf("--hash-file: %v", err)
			return exitUsage
		}
		job.aliases[h1] = h256
	}
	for _, k := range me {
		k = strings.ToLower(k)
		if !isHex(k, 12) && !isHex(k, 32) {
			a.errorf("--me %s: want a key fingerprint (32 hex) or short key id (12 hex)", k)
			return exitUsage
		}
		job.me = append(job.me, k)
	}
	job.cat = catalog.Default()
	if *catalogFile != "" {
		var err error
		if job.cat, err = catalog.Load(*catalogFile); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	job.s = s
	if connectorMode {
		opts := connectorOptions{from: from, push: push, file: *conns, state: *stateDir}
		var err error
		if opts.lookback, err = parseTTL(*lookback); err != nil {
			a.errorf("--lookback: %v", err)
			return exitUsage
		}
		if opts.overlap, err = parseTTL(*overlap); err != nil {
			a.errorf("--overlap: %v", err)
			return exitUsage
		}
		if *interval != "" {
			if opts.interval, err = parseTTL(*interval); err != nil {
				a.errorf("--interval: %v", err)
				return exitUsage
			}
		}
		if *until != "" && *since == "" {
			a.errorf("--until needs --since")
			return exitUsage
		}
		if *since != "" {
			if opts.interval > 0 {
				a.errorf("--since pulls one fixed window; it cannot be combined with --interval")
				return exitUsage
			}
			if opts.since, err = parseInstant(*since); err != nil {
				a.errorf("--since: %v", err)
				return exitUsage
			}
			opts.until = time.Now().UTC()
			if *until != "" {
				if opts.until, err = parseInstant(*until); err != nil {
					a.errorf("--until: %v", err)
					return exitUsage
				}
			}
			if !opts.since.Before(opts.until) {
				a.errorf("--since must be before --until")
				return exitUsage
			}
		}
		return a.reconcileConnectors(job, opts)
	}

	now := time.Now()
	cfg, err := job.config(now)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	rep, err := job.reconcile(cfg, nil)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if err := job.write(rep, false); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	return exitOK
}

// inputsHave reports whether one of the --input values is of the format.
func inputsHave(inputs []string, format string) bool {
	for _, in := range inputs {
		if f, _, _ := strings.Cut(in, ":"); f == format {
			return true
		}
	}
	return false
}

// flagSet reports whether a flag was given on the command line.
func flagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

// parseInstant reads an RFC 3339 time.
func parseInstant(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	if err != nil {
		return time.Time{}, errors.New("want an RFC 3339 time such as 2026-12-01T00:00:00Z")
	}
	return t.UTC(), nil
}

// config builds what claims are verified against, for a run at now. It
// reads the store, the registries and the revocation lists again on every
// call, so a long --interval run follows revocations.
func (j *reconcileJob) config(now time.Time) (reconcile.Config, error) {
	a := j.a
	cfg, notes, err := a.reconcileConfig(j.s, j.pub, j.revs, j.registries, now)
	if err != nil {
		return cfg, err
	}
	cfg.Catalog, cfg.Now = j.cat, now
	for h := range j.launchSHA256 {
		cfg.Launchers.SHA256[h] = true
	}
	for h := range j.launchSHA1 {
		cfg.Launchers.SHA1[h] = true
	}
	cfg.HashAliases = j.aliases
	cfg.Endpoints, cfg.DNSWindow = j.endpoints, j.dnsWindow
	cfg.Launchers.Signers = j.signers
	if len(j.me) > 0 {
		cfg.Me = append([]string(nil), j.me...)
	}
	if !j.notesShown {
		for _, n := range notes {
			a.errorf("note: %s", n)
		}
		if len(cfg.Launchers.SHA256) == 0 && len(cfg.Launchers.SHA1) == 0 && len(cfg.Launchers.ByKey) == 0 && len(j.signers) == 0 {
			a.errorf("note: no genuine agent-tag launcher builds are known, so no launch can be verified; pass --launcher <agent-tag binary>, or publish your registry with --launcher")
		}
		j.notesShown = true
	}
	return cfg, nil
}

// reconcile reads the --input files, and what more adds, into a new
// reconciler.
func (j *reconcileJob) reconcile(cfg reconcile.Config, more func(r *reconcile.Reconciler) error) (*reconcile.Report, error) {
	r := reconcile.New(cfg)
	for _, c := range j.clients {
		r.MapClient(c[0], c[1])
	}
	for _, in := range j.ins {
		if err := j.readInput(r, in); err != nil {
			return nil, err
		}
	}
	for _, g := range j.gateways {
		if err := j.readGateway(r, g); err != nil {
			return nil, err
		}
	}
	for _, g := range j.actionLogs {
		if err := j.readActionLog(r, g); err != nil {
			return nil, err
		}
	}
	if more != nil {
		if err := more(r); err != nil {
			return nil, err
		}
	}
	return r.Finish(), nil
}

func (j *reconcileJob) readInput(r *reconcile.Reconciler, in input) error {
	if in.cloud && in.format == reconcile.GitFormat {
		return j.readGit(r, in)
	}
	var rd = j.a.Stdin
	name := "stdin"
	if in.file != "-" {
		f, err := os.Open(in.file)
		if err != nil {
			return err
		}
		defer f.Close()
		rd, name = f, filepath.Base(in.file)
	}
	rd, err := telemetry.Decompress(rd, 0)
	if err != nil {
		return fmt.Errorf("%s %s: %w", in.format, in.file, err)
	}
	switch {
	case in.cloud:
		ci := r.AddCloud(in.format, name)
		var st telemetry.CloudStats
		st, err = github.Read(rd, ci.Add)
		ci.Done(st, "")
	case in.otel:
		err = r.ReadOTel(rd, name)
	case in.network != nil:
		err = in.network(rd, r.AddNetwork(in.format, name, j.device))
	case in.files != nil:
		err = in.files(rd, r.AddFiles(in.format, name, j.device))
	case in.inventory != nil:
		err = in.inventory(rd, r.AddInventory(in.format, name, j.device))
	default:
		err = in.read(rd, r.AddInput(in.format, name, j.device))
	}
	if err != nil {
		return fmt.Errorf("%s %s: %w", in.format, in.file, err)
	}
	return nil
}

// readGit reads the commits of the repository at in.file.
func (j *reconcileJob) readGit(r *reconcile.Reconciler, in input) error {
	ci := r.AddCloud(in.format, in.file)
	st, err := gitlog.Read(in.file, ci.Add)
	note := ""
	if st.Truncated {
		note = fmt.Sprintf("git %s: only the newest %d commits were read", in.file, gitlog.MaxCommits)
	}
	ci.Done(st.CloudStats, note)
	if err != nil {
		return fmt.Errorf("%s %s: %w", in.format, in.file, err)
	}
	if st.Repo == "" {
		r.Problem("git %s: the repository has no origin remote that names a hosted repository, so its commits are in no repository of a tag's repos claim", in.file)
	}
	return nil
}

func (j *reconcileJob) readGateway(r *reconcile.Reconciler, file string) error {
	var rd = j.a.Stdin
	name := "stdin"
	if file != "-" {
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		rd, name = f, filepath.Base(file)
	}
	rd, err := telemetry.Decompress(rd, 0)
	if err != nil {
		return fmt.Errorf("%s %s: %w", reconcile.GatewayFormat, file, err)
	}
	if err := r.ReadGatewayLog(rd, name); err != nil {
		return fmt.Errorf("%s %s: %w", reconcile.GatewayFormat, file, err)
	}
	return nil
}

func (j *reconcileJob) readActionLog(r *reconcile.Reconciler, file string) error {
	rd := j.a.Stdin
	name := "stdin"
	if file != "-" {
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		rd, name = f, filepath.Base(file)
	}
	rd, err := telemetry.Decompress(rd, 0)
	if err != nil {
		return fmt.Errorf("%s %s: %w", reconcile.ActionFormat, file, err)
	}
	if err := r.ReadActionLog(rd, name); err != nil {
		return fmt.Errorf("%s %s: %w", reconcile.ActionFormat, file, err)
	}
	return nil
}

// write prints the report on stdout, or writes the three files into --out
// and prints the counts. brief prints only the counts on stdout (every run
// of --interval).
func (j *reconcileJob) write(rep *reconcile.Report, brief bool) error {
	a := j.a
	c := rep.Counts
	counts := fmt.Sprintf("%d agents: %d verified (%d mine), %d other owner, %d claim invalid, %d untagged",
		c.Agents, c.Verified, c.Mine, c.OtherOwner, c.ClaimInvalid, c.Untagged)
	if cl := rep.Cloud; cl != nil {
		line := fmt.Sprintf("%d cloud agent sessions: %d verified (%d mine), %d other owner, %d claim invalid, %d untagged",
			cl.Counts.Sessions, cl.Counts.Verified, cl.Counts.Mine, cl.Counts.OtherOwner, cl.Counts.ClaimInvalid, cl.Counts.Untagged)
		if cl.Counts.Commits > 0 {
			line += fmt.Sprintf("; %d commits of agents: %d verified, %d other owner, %d claim invalid, %d untagged", cl.Counts.Commits,
				cl.Counts.CommitsVerified, cl.Counts.CommitsOther, cl.Counts.CommitsInvalid, cl.Counts.CommitsUntagged)
		}
		if c.Events == 0 {
			counts = line
		} else {
			counts += "\n" + line
		}
	}
	if eg := rep.Egress; eg != nil {
		line := fmt.Sprintf("%d AI egress findings: %d unattributed, %d outside scope, %d relay candidates", eg.Counts.Unattributed+eg.Counts.OutsideScope+eg.Counts.Relay,
			eg.Counts.Unattributed, eg.Counts.OutsideScope, eg.Counts.Relay)
		if c.Events == 0 && rep.Cloud == nil {
			counts = line
		} else {
			counts += "\n" + line
		}
	}
	if fl := rep.Files; fl != nil {
		line := fmt.Sprintf("%d file findings: %d secret-access, %d agent-config-written", fl.Counts.SecretAccess+fl.Counts.ConfigWritten,
			fl.Counts.SecretAccess, fl.Counts.ConfigWritten)
		if c.Events == 0 && rep.Cloud == nil && rep.Egress == nil {
			counts = line
		} else {
			counts += "\n" + line
		}
	}
	if j.jsonl != "" {
		if err := a.writeVerdictRecords(j.jsonl, rep, launchlog.SourceReconcile, "", time.Now()); err != nil {
			return fmt.Errorf("--jsonl: %w", err)
		}
		if j.jsonl == "-" {
			return nil
		}
	}
	if j.out == "" {
		if brief {
			fmt.Fprintln(a.Stdout, counts)
			return nil
		}
		switch j.format {
		case "json":
			return rep.WriteJSON(a.Stdout)
		case "csv":
			return rep.WriteCSVWith(a.Stdout, j.frameworks)
		case "otlp":
			return rep.WriteOTLP(a.Stdout, a.Version, time.Now())
		}
		if f, err := siemfmt.ParseFormat(j.format); err == nil {
			return rep.WriteSIEM(a.Stdout, f, time.Now(), a.Version)
		}
		return rep.WriteMarkdown(a.Stdout)
	}
	if err := os.MkdirAll(j.out, 0o755); err != nil { //nolint:gosec // the report directory is meant to be handed on: to a ticket, a colleague or a web server
		return err
	}
	writers := []struct {
		name  string
		write func(io.Writer) error
	}{{outJSON, rep.WriteJSON}, {outCSV, func(w io.Writer) error { return rep.WriteCSVWith(w, j.frameworks) }}, {outMD, rep.WriteMarkdown}}
	files := []string{outJSON, outCSV, outMD}
	if j.format == "otlp" {
		writers = append(writers, struct {
			name  string
			write func(io.Writer) error
		}{outOTLP, func(w io.Writer) error { return rep.WriteOTLP(w, a.Version, time.Now()) }})
		files = append(files, outOTLP)
	}
	if f, err := siemfmt.ParseFormat(j.format); err == nil {
		writers = append(writers, struct {
			name  string
			write func(io.Writer) error
		}{f.FileName(), func(w io.Writer) error { return rep.WriteSIEM(w, f, time.Now(), a.Version) }})
		files = append(files, f.FileName())
	}
	for _, w := range writers {
		if err := writeOutput(filepath.Join(j.out, w.name), w.write); err != nil {
			return err
		}
	}
	if a.jsonMode() {
		line, _ := json.Marshal(map[string]any{"counts": c, "dir": j.out, "files": files})
		fmt.Fprintln(a.Stdout, string(line))
		return nil
	}
	fmt.Fprintln(a.Stdout, counts)
	fmt.Fprintf(a.Stdout, "wrote %s and %s in %s\n", strings.Join(files[:len(files)-1], ", "), files[len(files)-1], j.out)
	return nil
}

func writeOutput(path string, write func(io.Writer) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// reconcileConfig loads what claims are verified against: the trusted keys,
// pulled registries and the ones given with --registry (fetched into a
// temporary cache that is removed afterwards), revocation lists, the
// launcher hashes of the machine policy and of each owner's registry, and
// the store's own keys as "mine".
func (a *App) reconcileConfig(s *store.Store, pub, revFiles, sources []string, now time.Time) (reconcile.Config, []string, error) {
	var notes []string
	cfg := reconcile.Config{Launchers: reconcile.Launchers{SHA256: map[string]bool{}, SHA1: map[string]bool{}, ByKey: map[string]map[string]bool{}}}
	roots, err := loadRoots(s, pub)
	if err != nil {
		return cfg, nil, err
	}
	caches := roots.caches()
	if len(sources) > 0 {
		tmp, err := os.MkdirTemp("", "agent-tag-reconcile-")
		if err != nil {
			return cfg, nil, err
		}
		defer os.RemoveAll(tmp)
		target := &registry.Cache{Dir: tmp, Mode: 0o600}
		seen, err := s.RevocationSeqs()
		if err != nil {
			return cfg, nil, err
		}
		statusSeen, err := s.StatusSeqs()
		if err != nil {
			return cfg, nil, err
		}
		p := &registry.Puller{
			Fetch: registry.NewFetcher("agent-tag/" + a.Version), Target: target, Others: caches,
			Base: roots.base, Orgs: roots.orgs, Now: now,
			RevocationSeen: func(short string) int64 { return seen[short] },
			StatusSeen:     func(short string) int64 { return statusSeen[short] },
		}
		results, err := p.Pull(sources)
		if err != nil {
			return cfg, nil, err
		}
		var failed []string
		for _, r := range results {
			if r.Err != nil {
				failed = append(failed, fmt.Sprintf("%s: %v", r.Source, r.Err))
			}
		}
		if len(failed) > 0 {
			return cfg, nil, fmt.Errorf("--registry: %s", strings.Join(failed, "; "))
		}
		caches = append(caches, target)
	}
	regs, err := registry.Load(caches, registry.LoadOptions{Base: roots.base, Orgs: roots.orgs, Now: now})
	if err != nil {
		return cfg, nil, err
	}
	var lists []store.RevocationSource
	for _, r := range regs.Indexes {
		if rl := r.Revocations(); rl != "" {
			lists = append(lists, store.RevocationSource{Name: "revocation list of the registry " + r.Source, Token: rl})
		}
		if r.Expired(now) {
			notes = append(notes, fmt.Sprintf("the registry of key %s (%s) expired at %s: its launcher hashes no longer count; run 'agent-tag pull'",
				r.Short(), r.Source, time.Unix(r.Index.ExpiresAt, 0).UTC().Format(time.RFC3339)))
			continue
		}
		for _, h := range r.Index.LauncherHashes {
			if cfg.Launchers.ByKey[r.Short()] == nil {
				cfg.Launchers.ByKey[r.Short()] = map[string]bool{}
			}
			cfg.Launchers.ByKey[r.Short()][h] = true
		}
	}
	// Reconcile is an analysis: it refuses lists older than this machine has
	// seen, but does not record the ones --registry brought for this run.
	revFiles, stFiles, err := splitListFiles(revFiles)
	if err != nil {
		return cfg, nil, err
	}
	revs, err := s.CheckRevocations(regs.Trust, append(roots.files, revFiles...), lists...)
	if err != nil {
		return cfg, nil, err
	}
	statuses, err := s.CheckStatusLists(regs.Trust, append(roots.stFiles, stFiles...), statusSources(regs)...)
	if err != nil {
		return cfg, nil, err
	}
	if roots.policy != nil {
		for _, h := range roots.policy.LauncherHashes {
			cfg.Launchers.SHA256[h] = true
		}
	}
	own, err := s.OwnKeys()
	if err != nil {
		return cfg, nil, err
	}
	for _, k := range own {
		cfg.Me = append(cfg.Me, tag.Fingerprint(k))
	}
	sort.Strings(cfg.Me)
	cfg.Trust, cfg.Revocations, cfg.Statuses = regs.Trust, revs, statuses
	cfg.Tags = func() []reconcile.TagSource {
		var out []reconcile.TagSource
		if tags, err := s.Tags(); err == nil {
			for _, t := range tags {
				out = append(out, reconcile.TagSource{Token: t.Token, Source: "store"})
			}
		}
		shorts := make([]string, 0, len(regs.Indexes))
		for short := range regs.Indexes {
			shorts = append(shorts, short)
		}
		sort.Strings(shorts)
		for _, short := range shorts {
			r := regs.Indexes[short]
			for _, tok := range r.Tags() {
				out = append(out, reconcile.TagSource{Token: tok, Source: r.Source})
			}
		}
		return out
	}
	cfg.Tag = func(id string) (string, string, bool) {
		if tok, err := s.Resolve(id, nil); err == nil {
			return tok, "store", true
		} else if !errors.Is(err, store.ErrTagNotFound) {
			return "", "", false
		}
		if tok, r := regs.Tag(id); r != nil {
			return tok, r.Source, true
		}
		return "", "", false
	}
	return cfg, notes, nil
}

// fileHashes returns the SHA-256 and SHA-1 of a file.
func fileHashes(path string) (h256, h1 string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	a, b := sha256.New(), sha1.New() //nolint:gosec // see the import: an identifier EDRs print, not a security check
	if _, err := io.Copy(io.MultiWriter(a, b), f); err != nil {
		return "", "", err
	}
	return hex.EncodeToString(a.Sum(nil)), hex.EncodeToString(b.Sum(nil)), nil
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
