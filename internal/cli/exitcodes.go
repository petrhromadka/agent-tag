package cli

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// ExitCodeDoc describes one exit status of the agent-tag command. This table
// is the one place that documents them: 'agent-tag help exit-codes' prints
// it and docs/reference/output.md carries the same table (a test keeps the two equal).
type ExitCodeDoc struct {
	Code    int
	Name    string
	Meaning string
}

// ExitCodes lists the exit statuses in numeric order.
var ExitCodes = []ExitCodeDoc{
	{exitOK, "ok", "The command did what was asked. verify: the tag is valid. doctor: no check failed. scan, watch and reconcile: the run finished (a verdict such as untagged is output, not an error). enforce: every agent that fails was reported or stopped."},
	{exitInvalid, "failed", "The command ran and the answer is no, or it could not do its job. verify: the tag is not valid. doctor: a check failed (with --strict, also a warning). enforce: an agent could not be stopped (denied or failed). Everything else: an operation failed; the message says what and ends with a 'fix:' line."},
	{exitUsage, "usage", "The command line is wrong: an unknown command or flag, a missing or surplus argument, flags that exclude each other. Nothing was done. attach under fail-closed also exits 2, and so does hook for a call that a require_approval rule holds (docs/approvals.md) or that an emergency halt refuses (docs/halt.md): agents that can block the hooked event treat it as a block."},
	{exitLauncher, "launch refused", "run and wrap: agent-tag refused or failed to start the agent (tag invalid, revoked, expired, binding not satisfied, configuration gate set to refuse and a hook, MCP server, skill or rules file on no trusted allow-list, an emergency halt in force, marker or signing proxy failed). Distinct from the agent's own status; the refusal is in the launch log."},
	{exitNoExec, "cannot execute", "run and wrap: the agent command was found but could not be executed (not executable, wrong format)."},
	{exitNotFound, "not found", "run and wrap: the agent command was not found on PATH."},
}

// exitCodesNote follows the table in help and in docs/reference/output.md.
const exitCodesNote = "run and wrap exit with the agent's own status once it has started, so any value 0-255 can come from the agent; a signal gives 128 plus its number."

// printExitCodes writes the exit code table as text.
func (a *App) printExitCodes(w io.Writer) {
	st := style{on: colorOn(w)}
	writeHeading(w, st, "Exit codes")
	for _, c := range ExitCodes {
		fmt.Fprintf(w, "\n%s  %s\n", st.bold(fmt.Sprintf("%3d", c.Code)), c.Name)
		fmt.Fprintf(w, "     %s\n", wrapText(c.Meaning, 72, "     "))
	}
	fmt.Fprintf(w, "\n%s\n", wrapText(exitCodesNote, 77, ""))
}

// wrapText breaks text at spaces to at most width columns; continuation
// lines start with indent (which counts toward the width).
func wrapText(text string, width int, indent string) string {
	var b strings.Builder
	col := 0
	for i, word := range strings.Fields(text) {
		n := utf8.RuneCountInString(word)
		switch {
		case i == 0:
		case col+1+n > width:
			b.WriteString("\n" + indent)
			col = 0
		default:
			b.WriteByte(' ')
			col++
		}
		b.WriteString(word)
		col += n
	}
	return b.String()
}
