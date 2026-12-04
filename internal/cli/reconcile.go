package cli

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/registry"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/defender"
	"github.com/petrhromadka/agent-tag/internal/telemetry/elastic"
	"github.com/petrhromadka/agent-tag/internal/telemetry/falcon"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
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

func formatNames() string {
	names := make([]string, 0, len(inputFormats))
	for n := range inputFormats {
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
)

func (a *App) reconcile(args []string) int {
	fs, home := a.flags("reconcile")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: agent-tag reconcile --input <format>:<file> [--input ...] [flags]\n\n"+
			"Verifies the agent launches that exported process telemetry shows: which processes run under a\n"+
			"valid tag of yours or of another trusted owner, which claim a tag they have no right to, and\n"+
			"which known agents run untagged. Formats: %s.\n\nFlags:\n", formatNames())
		fs.PrintDefaults()
	}
	var inputs, registries, me, launchers, signers, hashFiles multi
	var pub, revs repeated
	fs.Var(&inputs, "input", "telemetry to read, as <format>:<file> ('-' reads stdin) (repeatable, required)")
	fs.Var(&registries, "registry", "also read this registry or trust bundle (URL, directory or .jws), verified like 'pull' but not cached (repeatable)")
	fs.Var(&me, "me", "count tags of this key as mine: a fingerprint or short key id (repeatable; default: the owner keys in your store)")
	fs.Var(&launchers, "launcher", "accept this agent-tag build as a genuine launcher: a file or sha256:<hex> (repeatable)")
	fs.Var(&signers, "launcher-signer", "accept launchers with a valid code signature of this publisher (repeatable)")
	fs.Var(&hashFiles, "hash-file", "learn the SHA-1 of this file, so that telemetry that records only SHA-1 matches its SHA-256 (repeatable)")
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable; not allowed under a machine policy)")
	fs.Var(&revs, "revocations", "also read this revocation list file (repeatable)")
	catalogFile := fs.String("catalog", "", "agent catalog file (default: the built-in catalog, catalog/agents.json)")
	device := fs.String("device", "", "device name for events that name none (osqueryi output)")
	out := fs.String("out", "", "write "+outJSON+", "+outCSV+" and "+outMD+" into this directory")
	format := fs.String("format", "md", "what to print on stdout without --out: md, json or csv")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || len(inputs) == 0 {
		fs.Usage()
		return exitUsage
	}
	if *format != "md" && *format != "json" && *format != "csv" {
		a.errorf("--format must be md, json or csv")
		return exitUsage
	}
	type input struct {
		format, file string
		read         telemetry.Reader
	}
	var ins []input
	stdin := 0
	for _, in := range inputs {
		f, file, ok := strings.Cut(in, ":")
		read := inputFormats[f]
		if !ok || file == "" || read == nil {
			a.errorf("--input %q: want <format>:<file> with a format of %s", in, formatNames())
			return exitUsage
		}
		if file == "-" {
			stdin++
		}
		ins = append(ins, input{f, file, read})
	}
	if stdin > 1 {
		a.errorf("only one --input can read stdin")
		return exitUsage
	}
	cat := catalog.Default()
	if *catalogFile != "" {
		var err error
		if cat, err = catalog.Load(*catalogFile); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	now := time.Now()
	cfg, notes, err := a.reconcileConfig(s, pub, revs, registries, now)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	cfg.Catalog, cfg.Now = cat, now
	aliases := map[string]string{}
	for _, l := range launchers {
		if h, ok := strings.CutPrefix(l, "sha256:"); ok {
			h = strings.ToLower(h)
			if !isHex(h, 64) {
				a.errorf("--launcher %s: want sha256:<64 hex>", l)
				return exitUsage
			}
			cfg.Launchers.SHA256[h] = true
			continue
		}
		h256, h1, err := fileHashes(l)
		if err != nil {
			a.errorf("--launcher: %v", err)
			return exitUsage
		}
		cfg.Launchers.SHA256[h256], cfg.Launchers.SHA1[h1] = true, true
		aliases[h1] = h256
	}
	for _, f := range hashFiles {
		h256, h1, err := fileHashes(f)
		if err != nil {
			a.errorf("--hash-file: %v", err)
			return exitUsage
		}
		aliases[h1] = h256
	}
	cfg.HashAliases = aliases
	cfg.Launchers.Signers = signers
	if len(me) > 0 {
		cfg.Me = nil
		for _, k := range me {
			k = strings.ToLower(k)
			if !isHex(k, 12) && !isHex(k, 32) {
				a.errorf("--me %s: want a key fingerprint (32 hex) or short key id (12 hex)", k)
				return exitUsage
			}
			cfg.Me = append(cfg.Me, k)
		}
	}
	for _, n := range notes {
		a.errorf("note: %s", n)
	}
	if len(cfg.Launchers.SHA256) == 0 && len(cfg.Launchers.SHA1) == 0 && len(cfg.Launchers.ByKey) == 0 && len(signers) == 0 {
		a.errorf("note: no genuine agent-tag launcher builds are known, so no launch can be verified; pass --launcher <agent-tag binary>, or publish your registry with --launcher")
	}

	r := reconcile.New(cfg)
	for _, in := range ins {
		var rd io.Reader = a.Stdin
		name := "stdin"
		if in.file != "-" {
			f, err := os.Open(in.file)
			if err != nil {
				a.errorf("%v", err)
				return exitInvalid
			}
			defer f.Close()
			rd, name = f, filepath.Base(in.file)
		}
		if err := in.read(rd, r.AddInput(in.format, name, *device)); err != nil {
			a.errorf("%s %s: %v", in.format, in.file, err)
			return exitInvalid
		}
	}
	rep := r.Finish()
	if *out == "" {
		var err error
		switch *format {
		case "json":
			err = rep.WriteJSON(a.Stdout)
		case "csv":
			err = rep.WriteCSV(a.Stdout)
		default:
			err = rep.WriteMarkdown(a.Stdout)
		}
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		return exitOK
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	writers := []struct {
		name  string
		write func(io.Writer) error
	}{{outJSON, rep.WriteJSON}, {outCSV, rep.WriteCSV}, {outMD, rep.WriteMarkdown}}
	for _, w := range writers {
		if err := writeOutput(filepath.Join(*out, w.name), w.write); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	c := rep.Counts
	fmt.Fprintf(a.Stdout, "%d agents: %d verified (%d mine), %d other owner, %d claim invalid, %d untagged\n",
		c.Agents, c.Verified, c.Mine, c.OtherOwner, c.ClaimInvalid, c.Untagged)
	fmt.Fprintf(a.Stdout, "wrote %s, %s and %s in %s\n", outJSON, outCSV, outMD, *out)
	return exitOK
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
		p := &registry.Puller{
			Fetch: registry.NewFetcher("agent-tag/" + a.Version), Target: target, Others: caches,
			Base: roots.base, Orgs: roots.orgs, Now: now,
			RevocationSeen: func(short string) int64 { return seen[short] },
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
	revs, err := s.CheckRevocations(regs.Trust, append(roots.files, revFiles...), lists...)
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
	cfg.Trust, cfg.Revocations = regs.Trust, revs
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
	a, b := sha256.New(), sha1.New()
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
