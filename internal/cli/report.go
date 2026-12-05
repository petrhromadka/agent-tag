package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/report"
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
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag report [flags] [file ...]\n\n"+
			"Turns verdicts into one report: the totals, the untagged and foreign agents first, a table per\n"+
			"owner and per host, the timeline of launches and a list of what to do. The files are what\n"+
			"'agent-tag scan --json' and 'agent-tag reconcile --format json' wrote (or reconcile.json from its\n"+
			"--out directory), and gateway logs ('agent-tag gateway --log'); '-' reads stdin. A reconcile run\n"+
			"with --gateway-log adds the model API usage of each launch. Without files, the report scans this\n"+
			"machine.\n\n"+
			"The HTML report is one file with its own styles and charts: it opens offline, prints cleanly and\n"+
			"loads nothing from the network. Without --out, --html and --md, the Markdown report goes to stdout.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	out := fs.String("out", "", "write "+outHTML+", "+outRepMD+" and "+outRepJSON+" into this directory")
	htmlFile := fs.String("html", "", "write the HTML report to this file ('-' for stdout)")
	mdFile := fs.String("md", "", "write the Markdown report to this file ('-' for stdout)")
	format := fs.String("format", "", "what to print on stdout when no file is named: md, html or json (default md; --json is --format json)")
	title := fs.String("title", "Fleet report", "title of the report")
	generated := fs.String("generated-at", "", "time shown as the generation time (RFC 3339; default now), for reproducible output")
	fail := fs.Bool("fail", false, "exit 1 when any agent is untagged, foreign or has an invalid claim")
	asJSON := a.jsonFlag(fs)
	tf := addTrackerFlags(fs, home)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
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

	var reports []*reconcile.Report
	var reportNames []string
	var logs [][]gateway.LogRecord
	var logNames []string
	var problems []string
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
		reports, reportNames = append(reports, res.rep), append(reportNames, "this machine ("+t.device+")")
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
		case "gateway-log":
			recs, probs := report.ReadGatewayLog(name, data)
			problems = append(problems, probs...)
			logs, logNames = append(logs, recs), append(logNames, name)
		default:
			a.failf("give 'agent-tag scan --json' or 'agent-tag reconcile --format json' output, or a gateway log", "%s is not a reconcile report (reconcile.json, 'scan --json') or a gateway log (JSON lines)", name)
			return exitInvalid
		}
	}
	opt.Problems = problems
	rep := report.Build(opt, reports, reportNames, logs, logNames)

	code = a.writeReport(rep, *out, *htmlFile, *mdFile, *format)
	if code == exitOK && *fail && rep.Totals.Attention() > 0 {
		return exitInvalid
	}
	return code
}

func (a *App) writeReport(rep *report.Report, out, htmlFile, mdFile, format string) int {
	t := rep.Totals
	counts := fmt.Sprintf("%d agents on %d host%s: %d verified, %d other owner, %d claim invalid, %d untagged",
		t.Total, rep.Devices, plurals(rep.Devices), t.Verified, t.Other, t.Invalid, t.Untagged)
	type target struct {
		path  string
		write func(io.Writer) error
	}
	var targets []target
	if out != "" {
		if err := os.MkdirAll(out, 0o755); err != nil {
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
