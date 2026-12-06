package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/evidence"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
)

const evidenceUsage = `Usage: agent-tag evidence export|verify [flags]

  agent-tag evidence export --out <dir> [--since <time>] [--until <time>] [flags]
  agent-tag evidence verify <dir> [flags]

export writes a bundle of what happened in a time window: the launch, action and gateway log
records with their checkpoints, the reconcile output, the tags used and the keys that verify
them, and a manifest that lists every file with its SHA-256 and is signed with this machine's
device key (or the owner key). verify checks a bundle offline, on any machine, with nothing but
the bundle.
Run 'agent-tag help evidence export' or 'agent-tag help evidence verify' for the flags.

Example:
  agent-tag evidence verify ./bundle
`

// evidenceCmd dispatches 'agent-tag evidence'.
func (a *App) evidenceCmd(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, evidenceUsage)
		return exitUsage
	}
	switch args[0] {
	case "export":
		return a.evidenceExport(args[1:])
	case "verify":
		return a.evidenceVerify(args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(a.Stdout, evidenceUsage)
		return exitOK
	}
	a.errorf("evidence: unknown subcommand %q (want export or verify)", args[0])
	fmt.Fprint(a.Stderr, evidenceUsage)
	return exitUsage
}

func (a *App) evidenceExport(args []string) int {
	fs, home := a.flags("evidence export")
	out := fs.String("out", "", "the directory to write the bundle into; it must not exist or be empty (required)")
	since := fs.String("since", "", "only records from this time on (RFC 3339; default: from the first record)")
	until := fs.String("until", "", "only records up to this time (RFC 3339; default: to the last record)")
	launchLog := fs.String("launch-log", "", "the launch log (default: launches.jsonl in the state directory)")
	actionLog := fs.String("action-log", "", "the action log (default: actions.jsonl next to the launch log)")
	gatewayLog := fs.String("gateway-log", "", "a gateway log to include (a gateway has no default location)")
	keyRef := fs.String("key", "", "owner key to sign the manifest with (default: this machine's device key, else the only owner key)")
	siem := fs.String("format", "", "also write the events of the logs in the window as SIEM events into the bundle (events/): "+siemfmt.Formats+" (docs/siem-formats.md)")
	allowBroken := fs.Bool("allow-broken", false, "export a log whose chain does not verify, marked as broken in the manifest, instead of refusing")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || *out == "" {
		a.errorf("evidence export needs --out <directory>")
		return exitUsage
	}
	var siemFormat siemfmt.Format
	if *siem != "" {
		f, err := siemfmt.ParseFormat(*siem)
		if err != nil {
			a.errorf("--format: %v", err)
			return exitUsage
		}
		siemFormat = f
	}
	var from, to time.Time
	var err error
	if *since != "" {
		if from, err = parseInstant(*since); err != nil {
			a.errorf("--since: %v", err)
			return exitUsage
		}
	}
	if *until != "" {
		if to, err = parseInstant(*until); err != nil {
			a.errorf("--until: %v", err)
			return exitUsage
		}
	}
	if !from.IsZero() && !to.IsZero() && !from.Before(to) {
		a.errorf("--since must be before --until")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	dir, err := marker.Dir()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	ll, al := launchlog.Path(dir), audit.Path(dir)
	if *launchLog != "" {
		ll = *launchLog
	}
	if *actionLog != "" {
		al = *actionLog
	}
	logs := []evidence.Source{{Name: launchlog.ChainName, Path: ll}, {Name: audit.ChainName, Path: al}}
	if *gatewayLog != "" {
		logs = append(logs, evidence.Source{Name: "gateway", Path: *gatewayLog})
	}
	sg, err := chain.SignerOf(s, *keyRef)
	if err != nil {
		a.failf("create a device key with 'agent-tag device init' (or an owner key with 'agent-tag keygen'); the bundle's manifest is signed with it", "nothing to sign the bundle with: %v", err)
		return exitInvalid
	}
	trusted, err := localKeys(s)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	host, _ := os.Hostname()
	job := a.bundleExtras(s, siemFormat)
	m, err := evidence.Export(evidence.ExportOptions{
		Out: *out, Logs: logs, Since: from, Until: to, Signer: sg, Trusted: trusted, AllowBroken: *allowBroken,
		Host: host, Tool: "agent-tag " + a.Version, Now: time.Now(), Extra: job,
	})
	if err != nil {
		if errors.Is(err, evidence.ErrBroken) {
			a.failf("look at what changed with 'agent-tag audit verify'; to keep the log as it is, export it with --allow-broken", "%v", err)
		} else {
			a.errorf("evidence export: %v", err)
		}
		return exitInvalid
	}
	if *asJSON {
		return a.printJSON(m)
	}
	st := a.outStyle()
	fmt.Fprintf(a.Stdout, "%s evidence bundle %s\n\n", st.green("wrote"), st.bold(*out))
	fields := []field{{"signed by", fmt.Sprintf("the %s key %s", m.Signer.Role, m.Signer.Key)}}
	for _, l := range m.Logs {
		detail := fmt.Sprintf("%d records, %s", l.Records, l.Status)
		if l.Chained > 0 {
			detail = fmt.Sprintf("%d records, seq %d to %d, %s", l.Records, l.FirstSeq, l.LastSeq, l.Status)
		}
		fields = append(fields, field{"log " + l.Name, detail})
	}
	fields = append(fields, field{"tags", fmt.Sprintf("%d included, %d not in this store", len(m.Tags), len(m.TagsMissing))}, field{"files", fmt.Sprintf("%d, listed with their SHA-256 in %s", len(m.Files), evidence.ManifestName)})
	writeFields(a.Stdout, st, "  ", fields)
	for _, n := range m.Notes {
		fmt.Fprintf(a.Stdout, "  %s  %s\n", st.dim("note"), n)
	}
	fmt.Fprintf(a.Stdout, "\nCheck it on any machine, with nothing but the directory:\n  agent-tag evidence verify %s --signer %s\n", *out, m.Signer.Key)
	return exitOK
}

// bundleExtras adds the reconcile output, the tags the records name and the
// keys that verify them to a bundle.
func (a *App) bundleExtras(s *store.Store, siem siemfmt.Format) func(dir string, segs map[string]string) ([]string, []string, []string, error) {
	return func(dir string, segs map[string]string) (tags, missing, notes []string, err error) {
		ids := map[string]bool{}
		for _, seg := range segs {
			data, err := os.ReadFile(seg)
			if err != nil {
				return nil, nil, nil, err
			}
			for _, line := range bytes.Split(data, []byte("\n")) {
				var r struct {
					TagID string `json:"tag_id"`
				}
				if json.Unmarshal(line, &r) == nil && tag.IsID(r.TagID) {
					ids[r.TagID] = true
				}
			}
		}
		keys := map[string]ed25519.PublicKey{}
		trust, err := s.Trust()
		if err != nil {
			return nil, nil, nil, err
		}
		own, err := s.OwnKeys()
		if err != nil {
			return nil, nil, nil, err
		}
		for _, set := range []tag.TrustSet{trust, own} {
			for id, k := range set {
				keys[id] = k
			}
		}
		var want []string
		for id := range ids {
			want = append(want, id)
		}
		sort.Strings(want)
		kids := map[string]bool{}
		for _, id := range want {
			token, err := s.Resolve(id, nil)
			if err != nil {
				missing = append(missing, id)
				continue
			}
			if err := evidence.WriteFile(dir, "tags/"+id+".tag", []byte(token+"\n")); err != nil {
				return nil, nil, nil, err
			}
			tags = append(tags, id)
			if kid, ok := tag.KeyIDFromTagID(id); ok {
				kids[tag.ShortKeyID(kid)] = true
			}
		}
		for kid := range kids {
			if k, ok := keys[kid]; ok {
				if err := evidence.WriteFile(dir, "trust/"+tag.Fingerprint(k)+".pub", []byte(tag.EncodePublicKey(k))); err != nil {
					return nil, nil, nil, err
				}
			} else {
				notes = append(notes, fmt.Sprintf("the key %s of some tags is not trusted on this machine: its public key is not in the bundle", kid))
			}
			if tok, err := s.RevocationToken(kid); err == nil && tok != "" {
				if err := evidence.WriteFile(dir, "revocations/"+kid+".rl", []byte(tok+"\n")); err != nil {
					return nil, nil, nil, err
				}
			}
		}
		if len(missing) > 0 {
			notes = append(notes, fmt.Sprintf("%d tags the records name are not in this machine's tag store (tags of other owners)", len(missing)))
		}
		rn, err := a.bundleReconcile(s, dir, segs)
		if err == nil && siem != "" {
			var en []string
			if en, err = a.bundleEvents(dir, segs, siem); err == nil {
				rn = append(rn, en...)
			}
		}
		return tags, missing, append(notes, rn...), err
	}
}

// bundleReconcile reconciles the segments of the bundle and writes the
// report into it.
func (a *App) bundleReconcile(s *store.Store, dir string, segs map[string]string) ([]string, error) {
	job := &reconcileJob{a: a, s: s, launchSHA256: map[string]bool{}, launchSHA1: map[string]bool{}, aliases: map[string]string{}}
	if seg, ok := segs[launchlog.ChainName]; ok {
		job.ins = append(job.ins, input{format: "launchlog", file: seg, read: launches.Read})
	}
	if seg, ok := segs[audit.ChainName]; ok {
		job.actionLogs = append(job.actionLogs, seg)
	}
	if seg, ok := segs["gateway"]; ok {
		job.gateways = append(job.gateways, seg)
	}
	if len(job.ins) == 0 {
		return []string{"no launch log records in the window: the reconcile output is not part of the bundle"}, nil
	}
	cfg, err := job.config(time.Now())
	if err != nil {
		return nil, fmt.Errorf("reconcile: %w", err)
	}
	rep, err := job.reconcile(cfg, nil)
	if err != nil {
		return nil, fmt.Errorf("reconcile: %w", err)
	}
	var js, md bytes.Buffer
	if err := rep.WriteJSON(&js); err != nil {
		return nil, err
	}
	if err := rep.WriteMarkdown(&md); err != nil {
		return nil, err
	}
	if err := evidence.WriteFile(dir, "reconcile/"+outJSON, js.Bytes()); err != nil {
		return nil, err
	}
	return nil, evidence.WriteFile(dir, "reconcile/"+outMD, md.Bytes())
}

// bundleEvents writes the events of the bundle's log segments in a SIEM format
// into the bundle: what 'audit export' writes for the same records.
func (a *App) bundleEvents(dir string, segs map[string]string, f siemfmt.Format) ([]string, error) {
	in := siemInputs{launch: segs[launchlog.ChainName], action: segs[audit.ChainName], gateway: segs["gateway"]}
	events, skipped, err := a.siemEvents(in, nil)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := siemfmt.Write(&buf, f, events, siemfmt.Options{Version: a.Version}); err != nil {
		return nil, err
	}
	if err := evidence.WriteFile(dir, "events/"+f.FileName(), buf.Bytes()); err != nil {
		return nil, err
	}
	var notes []string
	if skipped > 0 {
		notes = append(notes, fmt.Sprintf("%d log lines were no records and are not in events/%s", skipped, f.FileName()))
	}
	return notes, nil
}

// evidenceVerifyJSON is the --json output of evidence verify.
type evidenceVerifyJSON struct {
	OK bool `json:"ok"`
	*evidence.Report
}

func (a *App) evidenceVerify(args []string) int {
	fs := a.bareFlags("evidence verify")
	var keys, pins multi
	fs.Var(&pins, "signer", "require the manifest to be signed by the key with this fingerprint (repeatable); without it the signer is only what the bundle says it is")
	fs.Var(&keys, "key", "also accept checkpoint signatures of this public key file (repeatable)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.errorf("evidence verify takes the bundle directory")
		return exitUsage
	}
	if err := validPins(pins); err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	extra, err := keyFiles(keys)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	var pinList []string
	for _, p := range pins {
		pinList = append(pinList, strings.ToLower(p))
	}
	rep, err := evidence.Verify(pos[0], evidence.VerifyOptions{Pins: pinList, Keys: extra})
	if err != nil {
		a.failf("pass the directory 'agent-tag evidence export' wrote", "%v", err)
		return exitInvalid
	}
	ok = rep.OK()
	if *asJSON {
		if code := a.printJSON(evidenceVerifyJSON{OK: ok, Report: rep}); code != exitOK {
			return code
		}
		if !ok {
			return exitInvalid
		}
		return exitOK
	}
	st := a.outStyle()
	m := rep.Manifest
	fmt.Fprintf(a.Stdout, "%s  %s\n", st.bold(filepath.Clean(pos[0])), map[bool]string{true: st.green("verified"), false: st.red("FAILED")}[ok])
	if m != nil {
		fmt.Fprintf(a.Stdout, "  created %s on %s by %s\n", m.Created, orDash(m.Host), orDash(m.Tool))
	}
	for _, c := range rep.Checks {
		word := st.green("ok")
		if !c.OK {
			word = st.red("fail")
		}
		fmt.Fprintf(a.Stdout, "  %-4s  %s: %s\n", word, c.Name, c.Detail)
	}
	for _, l := range rep.Logs {
		if l.Chain == nil {
			continue
		}
		for _, n := range l.Chain.Notes {
			fmt.Fprintf(a.Stdout, "  %s  %s: %s\n", st.dim("note"), l.Name, n.Detail)
		}
	}
	for _, n := range rep.Notes {
		fmt.Fprintf(a.Stdout, "  %s  %s\n", st.dim("note"), n)
	}
	if !ok {
		a.failf("do not rely on this bundle; export it again from the machine it came from and compare", "the bundle does not verify")
		return exitInvalid
	}
	return exitOK
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
