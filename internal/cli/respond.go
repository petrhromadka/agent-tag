package cli

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/respond"
)

// wazuhARLog is where a Wazuh agent keeps the log of its active responses, and where the script reports
// what it did (a Wazuh decoder reads the lines).
func wazuhARLog() string {
	switch runtime.GOOS {
	case "windows":
		return `C:\Program Files (x86)\ossec-agent\active-response\active-responses.log`
	case "darwin":
		return "/Library/Ossec/logs/active-responses.log"
	}
	return "/var/ossec/logs/active-responses.log"
}

// respondCmd is 'agent-tag respond': the active response script of the Wazuh rules.
func (a *App) respondCmd(args []string) int {
	fs := a.bareFlags("respond")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag respond --wazuh [--action flag|kill] [flags]\n\n"+
			"Acts on an agent that a SIEM alert names. With --wazuh it reads the message Wazuh's active\n"+
			"response gives a script (one JSON line on standard input), takes the process from the alert\n"+
			"(the members of an 'agent-start', 'agent-change' or 'agent-verdict' record) and, only when this\n"+
			"machine has that very process (same id, start time and executable hash) and the agent catalog\n"+
			"knows the program, flags it or stops it. It writes the result to the active response log.\n"+
			"Arguments in the message (the extra_args of the Wazuh command) are read like flags. See\n"+
			"docs/connectors/wazuh.md before you enable it: it ends processes.\n\nFlags:\n")
		a.endUsage(fs)
	}
	wazuh := fs.Bool("wazuh", false, "read a Wazuh active response message from standard input (required)")
	action := fs.String("action", respond.Flag, "flag: record that the agent was found and touch nothing; kill: stop the agent")
	verdicts := fs.String("verdicts", "untagged", "the verdicts to act on, separated by commas: untagged, claim-invalid, other-owner")
	grace := fs.Duration("grace", 5*time.Second, "with --action kill: how long the agent may take to exit before it is killed forcibly")
	logFile := fs.String("log", "", "the active response log of the Wazuh agent; '-' writes the line to standard output only (default: active-responses.log of the Wazuh agent on this system, /var/ossec/logs/ on Linux)")
	catalogFile := fs.String("catalog", "", "agent catalog file (default: the built-in catalog, catalog/agents.json)")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || !*wazuh {
		fs.Usage()
		return exitUsage
	}
	msg, err := respond.ReadMessage(a.Stdin)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	// The command of the Wazuh configuration passes its flags as extra_args.
	var extra []string
	for _, e := range msg.Parameters.ExtraArgs {
		extra = append(extra, strings.Fields(e)...)
	}
	if len(extra) > 0 {
		if _, code, ok := a.parse(fs, extra); !ok {
			return code
		}
	}
	if msg.Command != "add" {
		// A stateless response has nothing to undo ("delete" only comes for commands with a timeout).
		return exitOK
	}
	if *action != respond.Flag && *action != respond.Kill {
		a.failf("use --action flag or --action kill", "unknown action %q", *action)
		return exitUsage
	}
	pol := respond.Policy{Action: *action, Grace: *grace}
	for _, v := range strings.Split(*verdicts, ",") {
		switch v = strings.TrimSpace(v); v {
		case "untagged", "claim-invalid", "other-owner":
			pol.Verdicts = append(pol.Verdicts, v)
		default:
			a.failf("use untagged, claim-invalid or other-owner", "unknown verdict %q in --verdicts", v)
			return exitUsage
		}
	}
	cat := catalog.Default()
	if *catalogFile != "" {
		if cat, err = catalog.Load(*catalogFile); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	sys, err := respond.Real(cat)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	req, err := msg.Request()
	if err != nil {
		a.errorf("the alert is not usable: %v", err)
		return exitInvalid
	}
	res := respond.Act(req, pol, sys)
	line := respond.LogLine(time.Now(), res)
	fmt.Fprintln(a.Stdout, line)
	if *logFile == "" {
		*logFile = wazuhARLog()
	}
	if *logFile != "-" {
		if err := appendLine(*logFile, line); err != nil {
			a.errorf("cannot write the active response log: %v", err)
		}
	}
	if res.Result == respond.Failed {
		return exitInvalid
	}
	return exitOK
}

// appendLine appends line to the file at path. Wazuh creates its active response log (root, mode 0660);
// when it is missing here it is created private.
func appendLine(path, line string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
