package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/otel"
)

const auditUsage = `Usage: agent-tag audit verify|seal|import [flags]

  agent-tag audit verify [<log>...] [flags]
  agent-tag audit seal [<log>...] [flags]
  agent-tag audit import otel:<file> [flags]
  agent-tag audit export --format ocsf|cef|leef [flags]

verify checks the hash chain and the signed checkpoints of the launch log, the action log and the
gateway log, and reports the first broken link, a missing tail and a checkpoint signed by a key you
do not trust. seal writes a checkpoint now, so that the records written so far are attested without
waiting for the next one. import reads the OTLP JSON log file of an agent that exports OpenTelemetry events (Claude Code, Codex)
and appends its tool decisions, tool results and prompts to the action log, the records 'agent-tag
hook' would have written, marked source otel. Prompt text, tool arguments, tool output and error
messages are never copied. export writes the launch, action and gateway logs and the approvals as SIEM events
(OCSF 1.10, CEF or LEEF 2.0; docs/siem-formats.md). Run 'agent-tag help audit verify', 'audit seal', 'audit import' or
'audit export' for the flags.

Example:
  agent-tag audit verify
`

// audit runs the subcommands of 'agent-tag audit'.
func (a *App) audit(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, auditUsage)
		return exitUsage
	}
	switch args[0] {
	case "verify":
		return a.auditVerify(args[1:])
	case "seal":
		return a.auditSeal(args[1:])
	case "import":
		return a.auditImport(args[1:])
	case "export":
		return a.auditExport(args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(a.Stdout, auditUsage)
		return exitOK
	}
	a.errorf("audit: unknown subcommand %q (want verify, seal, import or export)", args[0])
	fmt.Fprint(a.Stderr, auditUsage)
	return exitUsage
}

// auditImport reads an OTLP JSON logs file of an agent's own OpenTelemetry
// export and appends the tool calls in it to the action log, as the records
// 'agent-tag hook' would have written (marked source otel).
func (a *App) auditImport(args []string) int {
	fs := a.bareFlags("audit import")
	fs.Usage = a.usageOf(fs, "audit import")
	logPath := fs.String("log", "", "the action log to append to, '-' to print the records on stdout instead (default: actions.jsonl next to the launch log, or $AGENT_TAG_ACTION_LOG)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fs.Usage()
		return exitUsage
	}
	format, file, found := strings.Cut(pos[0], ":")
	if !found || file == "" || format != reconcile.OTelFormat {
		a.failf("write it as otel:<file>, a file of OTLP JSON log records ('-' reads stdin)", "audit import: %q is not a source: want otel:<file>", pos[0])
		return exitUsage
	}
	if *asJSON && *logPath == "-" {
		a.errorf("--json and --log - both print on stdout")
		return exitUsage
	}
	rd := a.Stdin
	if file != "-" {
		f, err := os.Open(file)
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		defer f.Close()
		rd = f
	}
	rd, err := telemetry.Decompress(rd, 0)
	if err != nil {
		a.errorf("%s: %v", file, err)
		return exitInvalid
	}
	type item struct {
		at  time.Time
		rec audit.Record
	}
	var items []item
	var problems []string
	st, err := otel.Read(rd, func(n int, err error) {
		problems = append(problems, fmt.Sprintf("line %d: skipped: %v", n, err))
	}, func(ev otel.Event) {
		if ev.Rec != nil {
			items = append(items, item{ev.At, *ev.Rec})
		}
	})
	if err != nil {
		a.errorf("%s: %v", file, err)
		return exitInvalid
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].at.Before(items[j].at) })

	if *logPath == "-" {
		for _, it := range items {
			it.rec.V = audit.Version
			b, err := json.Marshal(it.rec)
			if err != nil {
				a.errorf("%v", err)
				return exitInvalid
			}
			fmt.Fprintln(a.Stdout, string(b))
		}
		for _, p := range problems {
			a.errorf("note: %s", p)
		}
		return exitOK
	}
	path := *logPath
	if path == "" {
		dir, err := marker.Dir()
		if err != nil {
			a.errorf("cannot locate the action log: %v", err)
			return exitInvalid
		}
		path = audit.Path(dir)
	}
	have, err := readLines(path)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	written, dup := 0, 0
	for _, it := range items {
		it.rec.V = audit.Version
		line, err := json.Marshal(it.rec)
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		// The mapping is deterministic, so a record that is already in the log
		// has the same line: importing a file again adds nothing.
		if have[string(line)] {
			dup++
			continue
		}
		if err := audit.Append(path, it.rec); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		have[string(line)] = true
		written++
	}
	for _, p := range problems {
		a.errorf("note: %s", p)
	}
	if st.NoTime > 0 {
		a.errorf("note: %d tool events have no time and were skipped", st.NoTime)
	}
	if *asJSON {
		return a.printJSON(map[string]any{
			"file": file, "log": path, "log_records": st.Records, "imported": written, "already_in_log": dup,
			"other_events": st.Known + st.Other, "no_time": st.NoTime, "skipped_lines": len(problems),
		})
	}
	fmt.Fprintf(a.Stdout, "imported %d action records from %s into %s", written, filepath.Base(file), path)
	if dup > 0 {
		fmt.Fprintf(a.Stdout, " (%d were already there)", dup)
	}
	fmt.Fprintln(a.Stdout)
	if other := st.Known + st.Other; other > 0 {
		fmt.Fprintf(a.Stdout, "%d log records were not tool decisions, tool results or prompts and were left out\n", other)
	}
	return exitOK
}

// readLines returns the set of lines of a file; a missing file is empty.
func readLines(path string) (map[string]bool, error) {
	set := map[string]bool{}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return set, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	err = telemetry.EachLine(f, func(_ int, line []byte) error {
		line = bytes.TrimSpace(line)
		if chain.IsCheckpoint(line) {
			return nil
		}
		// A record is the same record whatever its place in the chain.
		var r audit.Record
		if json.Unmarshal(line, &r) == nil && r.Seq != 0 {
			r.Seq, r.Prev = 0, ""
			if b, err := json.Marshal(r); err == nil {
				line = b
			}
		}
		set[string(line)] = true
		return nil
	})
	return set, err
}
