package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/fleet"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/report"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// Names of the files 'report --out' writes.
const (
	outHTML    = "report.html"
	outRepMD   = "report.md"
	outRepJSON = "report.json"
)

// fleetReport builds the fleet report from the outputs of scan, reconcile and
// the gateway.
func (a *App) fleetReport(args []string) int {
	fs, home := a.flags("report")
	out := fs.String("out", "", "write "+outHTML+", "+outRepMD+" and "+outRepJSON+" into this directory")
	htmlFile := fs.String("html", "", "write the HTML report to this file ('-' for stdout)")
	mdFile := fs.String("md", "", "write the Markdown report to this file ('-' for stdout)")
	otlpFile := fs.String("otlp", "", "write the verdicts as OpenTelemetry log records (OTLP JSON, one export request on one line) to this file ('-' for stdout)")
	siemFiles := map[siemfmt.Format]*string{
		siemfmt.FormatOCSF: fs.String("ocsf", "", "write the verdicts and findings as OCSF 1.10 events (JSON lines, docs/siem-formats.md) to this file ('-' for stdout)"),
		siemfmt.FormatCEF:  fs.String("cef", "", "write the verdicts and findings as CEF lines to this file ('-' for stdout)"),
		siemfmt.FormatLEEF: fs.String("leef", "", "write the verdicts and findings as LEEF 2.0 lines to this file ('-' for stdout)"),
	}
	format := fs.String("format", "", "what to print on stdout when no file is named: md, html or json (default md; --json is --format json)")
	title := fs.String("title", "Fleet report", "title of the report")
	generated := fs.String("generated-at", "", "time shown as the generation time (RFC 3339; default now), for reproducible output")
	fail := fs.Bool("fail", false, "exit 1 when any agent is untagged, foreign or has an invalid claim")
	compare := fs.String("compare", "", "an earlier report (a scan or reconcile JSON file, or a fleet directory of snapshots): the report then says what changed since: new untagged agents, new foreign tags, tags that started failing, hosts that went silent")
	asJSON := a.jsonFlag(fs)
	tf := addTrackerFlags(fs, home)
	withInv := fs.Bool("inventory", false, "when scanning this machine, also read the agents' MCP servers, skills, hooks and rules files and report what no trusted allow-list approves")
	invf := addInventoryFlags(fs, false, false)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	var err error
	if *asJSON {
		if *format != "" && *format != "json" {
			a.failf("drop one of the two", "--json and --format %s contradict each other", *format)
			return exitUsage
		}
		*format = "json"
	}
	if *format != "" && *format != "md" && *format != "html" && *format != "json" {
		a.failf("use one of md, html or json", "unknown --format %q", *format)
		return exitUsage
	}
	opt := report.Options{Title: *title}
	if *generated != "" {
		t, err := time.Parse(time.RFC3339, *generated)
		if err != nil {
			a.failf("write it like 2026-12-05T09:00:00Z", "--generated-at: %v", err)
			return exitUsage
		}
		opt.Generated = t
	}
	if len(pos) > 0 && (len(tf.me) > 0 || len(tf.launchers) > 0 || *tf.catalog != "") {
		a.failf("give no files to scan this machine, or put the flags on 'scan' or 'reconcile'", "--me, --launcher and --catalog only apply when the report scans this machine")
		return exitUsage
	}

	if len(pos) > 0 && (*withInv || invFlagsSet(fs)) {
		a.failf("give no files, or run 'agent-tag scan --inventory --json' first", "--inventory and its flags only apply when the report scans this machine")
		return exitUsage
	}
	if !*withInv && invFlagsSet(fs) {
		a.failf("add --inventory", "--project, --all-users, --agent, --path and --allow-list only apply with --inventory")
		return exitUsage
	}
	var reports []*reconcile.Report
	var reportNames []string
	var logs [][]gateway.LogRecord
	var logNames []string
	var problems []string
	var inventories []report.InventoryInput
	var newAt time.Time
	if pos, err = expandDirs(pos); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if len(pos) == 0 {
		t, code, ok := a.newTracker(tf)
		if !ok {
			return code
		}
		res, err := t.scan(time.Now())
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		for _, n := range res.notes {
			a.errorf("note: %s", n)
		}
		if *withInv {
			invf.cat = t.cat
			run, ok := a.runInventory(t.store, invf, res.snap.Time)
			if !ok {
				return exitInvalid
			}
			res.rep.Configuration = run.summary
			if res.rep.BOM, err = a.bomSummary(t.store, run.inv); err != nil {
				a.errorf("note: the agent BOMs were not checked: %v", err)
			}
		}
		reports, reportNames = append(reports, res.rep), append(reportNames, "this machine ("+t.device+")")
		newAt = time.Now()
	}
	stdinUsed := false
	for _, name := range pos {
		var data []byte
		var err error
		if name == "-" {
			if stdinUsed {
				a.failf("write the second input to a file", "'-' (stdin) can be given once")
				return exitUsage
			}
			stdinUsed = true
			data, err = io.ReadAll(a.Stdin)
			name = "stdin"
		} else {
			data, err = os.ReadFile(name)
			if fi, serr := os.Stat(name); serr == nil && fi.ModTime().After(newAt) {
				newAt = fi.ModTime()
			}
		}
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		switch report.Sniff(data) {
		case "reconcile":
			rep, err := report.ReadReconcile(name, data)
			if err != nil {
				a.errorf("%v", err)
				return exitInvalid
			}
			reports, reportNames = append(reports, rep), append(reportNames, name)
		case "inventory":
			sum, err := report.ReadInventory(name, data)
			if err != nil {
				a.errorf("%v", err)
				return exitInvalid
			}
			inventories = append(inventories, report.InventoryInput{Name: name, Summary: *sum})
		case "gateway-log":
			recs, probs := report.ReadGatewayLog(name, data)
			problems = append(problems, probs...)
			logs, logNames = append(logs, recs), append(logNames, name)
		default:
			a.failf("give 'agent-tag scan --json' or 'agent-tag reconcile --format json' output, an 'agent-tag inventory --json' file, or a gateway log", "%s is not a reconcile report (reconcile.json, 'scan --json'), an inventory or a gateway log (JSON lines)", name)
			return exitInvalid
		}
	}
	opt.Problems = problems
	opt.Inventories = inventories
	if *compare != "" {
		old, names, oldAt, err := readEarlier(*compare)
		if err != nil {
			a.failf("give 'agent-tag scan --json' or 'agent-tag reconcile --format json' output, or a directory of snapshots", "--compare: %v", err)
			return exitInvalid
		}
		if newAt.IsZero() {
			newAt = time.Now()
		}
		opt.Compare = &report.Comparison{Old: old, OldNames: names, OldAt: oldAt, NewAt: newAt}
	}
	rep := report.Build(opt, reports, reportNames, logs, logNames)

	siem := map[siemfmt.Format]string{}
	for f, p := range siemFiles {
		if *p != "" {
			siem[f] = *p
		}
	}
	code = a.writeReport(rep, *out, *htmlFile, *mdFile, *otlpFile, siem, *format)
	if code == exitOK && *fail && rep.Totals.Attention() > 0 {
		return exitInvalid
	}
	return code
}

func (a *App) writeReport(rep *report.Report, out, htmlFile, mdFile, otlpFile string, siem map[siemfmt.Format]string, format string) int {
	t := rep.Totals
	counts := fmt.Sprintf("%d agents on %d host%s: %d verified, %d other owner, %d claim invalid, %d untagged",
		t.Total, rep.Devices, plurals(rep.Devices), t.Verified, t.Other, t.Invalid, t.Untagged)
	type target struct {
		path  string
		write func(io.Writer) error
	}
	var targets []target
	if out != "" {
		if err := os.MkdirAll(out, 0o755); err != nil { //nolint:gosec // the report directory is meant to be handed on: to a ticket, a colleague or a web server
			a.errorf("%v", err)
			return exitInvalid
		}
		targets = append(targets, target{filepath.Join(out, outHTML), rep.WriteHTML}, target{filepath.Join(out, outRepMD), rep.WriteMarkdown}, target{filepath.Join(out, outRepJSON), rep.WriteJSON})
	}
	if htmlFile != "" {
		targets = append(targets, target{htmlFile, rep.WriteHTML})
	}
	if mdFile != "" {
		targets = append(targets, target{mdFile, rep.WriteMarkdown})
	}
	if otlpFile != "" {
		targets = append(targets, target{otlpFile, func(w io.Writer) error { return rep.WriteOTLP(w, a.Version) }})
	}
	for _, f := range []siemfmt.Format{siemfmt.FormatOCSF, siemfmt.FormatCEF, siemfmt.FormatLEEF} {
		if p, ok := siem[f]; ok {
			targets = append(targets, target{p, func(w io.Writer) error { return rep.WriteSIEM(w, f, a.Version) }})
		}
	}
	if len(targets) == 0 {
		write := rep.WriteMarkdown
		switch format {
		case "html":
			write = rep.WriteHTML
		case "json":
			write = rep.WriteJSON
		}
		if err := write(a.Stdout); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		return exitOK
	}
	toStdout := false
	for _, tg := range targets {
		if tg.path == "-" {
			toStdout = true
			if err := tg.write(a.Stdout); err != nil {
				a.errorf("%v", err)
				return exitInvalid
			}
			continue
		}
		if err := writeOutput(tg.path, tg.write); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	// When a report goes to stdout the summary goes to stderr, so a pipe
	// carries only the report.
	w := a.Stdout
	if toStdout {
		w = a.Stderr
	}
	fmt.Fprintln(w, counts)
	for _, tg := range targets {
		if tg.path != "-" {
			fmt.Fprintf(w, "wrote %s\n", tg.path)
		}
	}
	return exitOK
}

func plurals(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// expandDirs replaces a directory among the inputs by the files that hold the
// newest snapshot of each host in it.
func expandDirs(pos []string) ([]string, error) {
	var out []string
	for _, p := range pos {
		fi, err := os.Stat(p)
		if err != nil || !fi.IsDir() {
			out = append(out, p)
			continue
		}
		files, err := latestSnapshots(p)
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("%s holds no reconcile report or snapshot", p)
		}
		out = append(out, files...)
	}
	return out, nil
}

func latestSnapshots(dir string) ([]string, error) {
	m, err := fleet.NewIndex(dir).Refresh(time.Now())
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range m.LatestFiles() {
		out = append(out, filepath.Join(dir, filepath.FromSlash(f)))
	}
	return out, nil
}

// readEarlier reads the earlier report of --compare: a reconcile report file,
// or a directory, of which the newest snapshot of each host counts. at is the
// file's modification time (the newest of them).
func readEarlier(path string) (reps []*reconcile.Report, names []string, at time.Time, err error) {
	files, err := expandDirs([]string{path})
	if err != nil {
		return nil, nil, at, err
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, nil, at, err
		}
		if report.Sniff(data) != "reconcile" {
			return nil, nil, at, fmt.Errorf("%s is not a reconcile report (reconcile.json, 'scan --json') or a snapshot", f)
		}
		rep, err := report.ReadReconcile(f, data)
		if err != nil {
			return nil, nil, at, err
		}
		if fi, err := os.Stat(f); err == nil && fi.ModTime().After(at) {
			at = fi.ModTime()
		}
		reps, names = append(reps, rep), append(names, filepath.Base(f))
	}
	if len(names) > 3 {
		names = []string{fmt.Sprintf("%d reports in %s", len(names), filepath.Base(path))}
	}
	return reps, names, at, nil
}
