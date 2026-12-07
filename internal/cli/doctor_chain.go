package cli

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
)

// logChains runs the check of 'agent-tag audit verify' on the launch log, the
// action log and the gateway logs doctor was given, and reports for each the
// first broken link, the age of the last checkpoint and a tail no checkpoint
// covers. A log that does not exist is left out (the launch log check says
// when it is not written yet); a gateway log named with --gateway-log must
// exist, because the person named it. Nothing is changed.
func (r *doctorRun) logChains() {
	r.section = "Log chains"
	dir, err := marker.Dir()
	if err != nil {
		return // the launch log check has reported it
	}
	type target struct {
		label, path, name string
		named             bool
	}
	targets := []target{
		{"launch log chain", launchlog.Path(dir), launchlog.ChainName, false},
		{"action log chain", audit.Path(dir), audit.ChainName, false},
	}
	for _, p := range r.gatewayLogs {
		targets = append(targets, target{"gateway log chain " + filepath.Base(p), p, "gateway", true})
	}
	trusted, terr := localKeys(r.s)
	if terr != nil {
		r.warn("log chains", r.a.fixFor(terr.Error()), "checkpoint signers cannot be checked, trust could not be loaded: %v", terr)
		trusted = nil
	}
	for _, t := range targets {
		files := chain.Discover(t.path)
		if len(files) == 0 {
			if t.named {
				r.fail(t.label, "check the path given to --gateway-log: it is the file the gateway writes with 'agent-tag gateway --log'", "%s: no such log", t.path)
			}
			continue
		}
		o := chain.VerifyOptions{Name: t.name, Trusted: trusted}
		if cp := chain.CheckpointPath(t.path); fileExists(cp) {
			o.Checkpoints = []string{cp}
		}
		res, err := chain.Verify(files, o)
		if err != nil {
			r.fail(t.label, fmt.Sprintf("make %s readable for this account", t.path), "%s: %v", t.path, err)
			continue
		}
		r.chainResult(t.label, t.path, t.name, res)
	}
}

// chainResult turns the result of chain.Verify into one check.
func (r *doctorRun) chainResult(label, path, name string, res *chain.Result) {
	verify := fmt.Sprintf("'agent-tag audit verify %s' shows every finding", path)
	if len(res.Breaks) > 0 {
		b := res.Breaks[0]
		where := fmt.Sprintf("%s:%d", filepath.Base(b.File), b.Line)
		if b.File == "" || b.Line == 0 {
			where = filepath.Base(path)
		}
		at := "at " + where
		if b.Seq > 0 {
			at = fmt.Sprintf("at seq %d (%s)", b.Seq, where)
		}
		more := ""
		if n := len(res.Breaks) - 1; n > 0 {
			more = fmt.Sprintf(" (%d more findings)", n)
		}
		r.fail(label, "a break is an edited, deleted, reordered or cut-off record, or a checkpoint of a key you do not trust: keep the file as evidence (do not rotate it), compare it with a copy that was shipped elsewhere; "+verify,
			"chain broken %s: %s: %s%s", at, b.Kind, b.Detail, more)
		return
	}
	if res.Chained == 0 {
		r.pass(label, "%s: %d records written before the chain existed, nothing to check", path, res.Unchained)
		return
	}
	span := fmt.Sprintf("%d records, seq %d to %d, links intact", res.Chained, res.FirstSeq, res.LastSeq)
	if res.Checkpoints == 0 {
		r.warn(label, sealFix(name), "%s: %s, but no checkpoint signs its end: records cut off at the end cannot be told from a log that ends there", path, span)
		return
	}
	age := "unknown age"
	if t := parseChainTime(res.AttestedAt); !t.IsZero() {
		age = ago(r.now.Sub(t)) + " ago"
	}
	if res.Unattested > 0 {
		r.warn(label, sealFix(name), "%s: %s; last checkpoint %s covers seq %d, so the %d records after it are not attested", path, span, age, res.AttestedSeq, res.Unattested)
		return
	}
	r.pass(label, "%s: %s; last checkpoint %s covers the last record", path, span, age)
}

// sealFix is the fix for a tail no checkpoint covers. A gateway keeps its
// chain in memory and writes its own checkpoints, so seal does not apply.
func sealFix(name string) string {
	if name == "gateway" {
		return "a gateway signs its own checkpoints: run it with a device key or one owner key, and with --checkpoint-every or --checkpoint-interval ('agent-tag device init' creates the key)"
	}
	return "run 'agent-tag audit seal' to sign the end of the log (a machine with a device key or one owner key also writes checkpoints on its own)"
}

func parseChainTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}
