package cli

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// chainName is the name a log carries in its checkpoints, from its file name
// ("" for a name that is not one of the three logs').
func chainName(path string) string {
	base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	switch {
	case base == launchlog.ChainName, base == audit.ChainName:
		return base
	case strings.HasPrefix(base, "gateway"):
		return "gateway"
	}
	return ""
}

// defaultLogs are the launch log and the action log of this account that
// exist.
func defaultLogs() ([]string, error) {
	dir, err := marker.Dir()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range []string{launchlog.Path(dir), audit.Path(dir)} {
		if len(chain.Discover(p)) > 0 {
			out = append(out, p)
		}
	}
	return out, nil
}

// keyFiles reads public key files.
func keyFiles(files []string) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("--key: %w", err)
		}
		pub, err := tag.ParsePublicKey(string(data))
		if err != nil {
			return nil, fmt.Errorf("--key %s: %w", f, err)
		}
		out = append(out, pub)
	}
	return out, nil
}

// localKeys are the keys that may sign checkpoints on this machine: the
// trusted keys, the owner keys and the device key of the store.
func localKeys(s *store.Store) (map[string]ed25519.PublicKey, error) {
	out := map[string]ed25519.PublicKey{}
	add := func(set tag.TrustSet) {
		for _, k := range set {
			out[tag.Fingerprint(k)] = k
		}
	}
	trust, err := s.Trust()
	if err != nil {
		return nil, err
	}
	add(trust)
	own, err := s.OwnKeys()
	if err != nil {
		return nil, err
	}
	add(own)
	if data, err := os.ReadFile(s.DevicePath(true)); err == nil {
		if pub, err := tag.ParsePublicKey(string(data)); err == nil {
			out[tag.Fingerprint(pub)] = pub
		}
	}
	return out, nil
}

func validPins(pins []string) error {
	for _, p := range pins {
		if !isHex(strings.ToLower(p), 32) {
			return fmt.Errorf("--signer %q: want a key fingerprint (32 hex digits; 'agent-tag device show' prints the device key's)", p)
		}
	}
	return nil
}

// auditLogJSON is one log in the --json output of audit verify.
type auditLogJSON struct {
	Log    string `json:"log"`
	Name   string `json:"name,omitempty"`
	Status string `json:"status"`
	*chain.Result
}

func (a *App) auditVerify(args []string) int {
	fs, home := a.flags("audit verify")
	var cps, keys, pins multi
	fs.Var(&cps, "checkpoints", "the checkpoints file of the log (default: checkpoints/<log file name> next to it); with several logs, one per log in order")
	fs.Var(&keys, "key", "also trust this public key file for checkpoint signatures (repeatable; default: this machine's trusted keys, owner keys and device key)")
	fs.Var(&pins, "signer", "trust only checkpoints signed by the key with this fingerprint, even without its key file (repeatable)")
	noRotated := fs.Bool("no-rotated", false, "check only the file given, not the rotated files (FILE.1, FILE.2 ...) next to it")
	strict := fs.Bool("strict", false, "also fail when records after the last checkpoint are not attested, or there is no checkpoint at all")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if err := validPins(pins); err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	if len(cps) > 0 && len(cps) != len(pos) {
		a.errorf("--checkpoints must be given once for each log file named (%d logs, %d --checkpoints)", len(pos), len(cps))
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	logs := pos
	if len(logs) == 0 {
		var err error
		if logs, err = defaultLogs(); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		if len(logs) == 0 {
			a.failf("pass the log files to check: 'agent-tag audit verify gateway.jsonl'", "this account has no launch log or action log yet")
			return exitInvalid
		}
	}
	extra, err := keyFiles(keys)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	trusted := map[string]ed25519.PublicKey{}
	if len(pins) == 0 {
		if trusted, err = localKeys(s); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	for _, k := range extra {
		trusted[tag.Fingerprint(k)] = k
	}
	var pinList []string
	for _, p := range pins {
		pinList = append(pinList, strings.ToLower(p))
	}

	var results []auditLogJSON
	failed := 0
	for i, p := range logs {
		files := chain.Discover(p)
		if *noRotated {
			files = nil
			if _, err := os.Stat(p); err == nil {
				files = []string{p}
			}
		}
		if len(files) == 0 {
			a.failf("check the path; logs are in the state directory ('agent-tag doctor' shows it)", "%s: no such log", p)
			return exitInvalid
		}
		o := chain.VerifyOptions{Name: chainName(p), Trusted: trusted, Pins: pinList}
		cp := chain.CheckpointPath(p)
		if len(cps) > 0 {
			cp = cps[i]
		}
		o.Checkpoints = []string{cp}
		if _, err := os.Stat(cp); err != nil {
			o.Checkpoints = nil // reported as a note: a log can be checked without its copy
		}
		res, err := chain.Verify(files, o)
		if err != nil {
			a.errorf("%s: %v", p, err)
			return exitInvalid
		}
		if len(res.Breaks) > 0 || (*strict && strictFail(res)) {
			failed++
		}
		results = append(results, auditLogJSON{Log: p, Name: o.Name, Status: res.Status(), Result: res})
	}
	if *asJSON {
		if code := a.printJSON(map[string]any{"ok": failed == 0, "logs": results}); code != exitOK {
			return code
		}
		if failed > 0 {
			return exitInvalid
		}
		return exitOK
	}
	st := a.outStyle()
	for i, r := range results {
		if i > 0 {
			fmt.Fprintln(a.Stdout)
		}
		a.printAuditLog(st, r, *strict)
	}
	if failed > 0 {
		a.failf("a break is an edited, deleted, reordered or cut-off record, or a checkpoint of a key you do not trust; compare with a copy of the log that was shipped elsewhere, and keep this file as evidence (do not rotate it)",
			"%d of %d logs failed verification", failed, len(results))
		return exitInvalid
	}
	return exitOK
}

func strictFail(r *chain.Result) bool {
	for _, n := range r.Notes {
		if n.Kind == chain.KindUnattested || n.Kind == chain.KindNoCheckpoints {
			return true
		}
	}
	return false
}

func (a *App) printAuditLog(st style, r auditLogJSON, strict bool) {
	res := r.Result
	status := res.Status()
	word := map[string]string{"intact": st.green("intact"), "unchained": st.yellow("unchained"), "broken": st.red("BROKEN")}[status]
	if status != "broken" && strict && strictFail(res) {
		word = st.red("not attested")
	}
	fmt.Fprintf(a.Stdout, "%s  %s\n", st.bold(r.Log), word)
	var names []string
	for _, f := range res.Files {
		names = append(names, filepath.Base(f.Path))
	}
	fields := []field{{"files", strings.Join(names, ", ")}}
	if res.Chained > 0 {
		fields = append(fields, field{"records", fmt.Sprintf("%d chained, seq %d to %d", res.Chained, res.FirstSeq, res.LastSeq)})
	}
	if res.Unchained > 0 {
		fields = append(fields, field{"unchained", fmt.Sprintf("%d records without seq and prev", res.Unchained)})
	}
	if res.Checkpoints > 0 {
		fields = append(fields, field{"checkpoints", fmt.Sprintf("%d, covering up to seq %d; signed by %s", res.Checkpoints, res.AttestedSeq, strings.Join(res.Signers, ", "))})
	}
	if res.Chained > 0 && res.Checkpoints > 0 {
		tail := "none: the last record is attested"
		if res.Unattested > 0 {
			tail = fmt.Sprintf("%d records after the last checkpoint are not attested", res.Unattested)
		}
		fields = append(fields, field{"tail", tail})
	}
	writeFields(a.Stdout, st, "  ", fields)
	for _, b := range res.Breaks {
		fmt.Fprintf(a.Stdout, "  %s %s\n", st.red("break"), b)
	}
	for _, n := range res.Notes {
		fmt.Fprintf(a.Stdout, "  %s  %s\n", st.dim("note"), n.Detail)
	}
}

func (a *App) auditSeal(args []string) int {
	fs, home := a.flags("audit seal")
	keyRef := fs.String("key", "", "owner key to sign with (default: this machine's device key, else the only owner key)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	logs := pos
	if len(logs) == 0 {
		var err error
		if logs, err = defaultLogs(); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	sg, err := chain.SignerOf(s, *keyRef)
	if err != nil {
		a.failf("create a device key with 'agent-tag device init' (or an owner key with 'agent-tag keygen')", "nothing to sign checkpoints with: %v", err)
		return exitInvalid
	}
	type sealed struct {
		Log     string `json:"log"`
		Written bool   `json:"written"`
	}
	var out []sealed
	host, _ := os.Hostname()
	for _, p := range logs {
		name := chainName(p)
		if name == "" {
			name = strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
		}
		if name == "gateway" {
			a.failf("a gateway keeps its chain in memory and writes its own checkpoints (--checkpoint-every, --checkpoint-interval)", "%s: seal does not work on a gateway log, because a second writer would fork its chain", p)
			return exitInvalid
		}
		written, err := chain.Seal(p, chain.Options{Name: name, Host: host, Signer: func() (chain.Signer, error) { return sg, nil }})
		if err != nil {
			a.errorf("%s: %v", p, err)
			return exitInvalid
		}
		out = append(out, sealed{p, written})
	}
	if *asJSON {
		return a.printJSON(map[string]any{"logs": out, "signer": sg.Fingerprint(), "role": sg.Role})
	}
	for _, r := range out {
		if r.Written {
			fmt.Fprintf(a.Stdout, "sealed %s with the %s key %s\n", r.Log, sg.Role, sg.Fingerprint())
		} else {
			fmt.Fprintf(a.Stdout, "%s: already ends in a checkpoint\n", r.Log)
		}
	}
	return exitOK
}
