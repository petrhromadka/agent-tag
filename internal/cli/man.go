package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// man implements 'agent-tag man': the manual pages, generated from the same
// command table and flag sets as 'agent-tag help' and the completions, so
// they cannot drift from the binary.
func (a *App) man(args []string) int {
	fs, _ := a.flags("man")
	out := fs.String("out", "", "write one page per command into this directory (default: print the agent-tag(1) page)")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("man takes no arguments")
		return exitUsage
	}
	pages := a.manPages()
	if *out == "" {
		_, _ = a.Stdout.Write(pages[0].Body)
		return exitOK
	}
	if err := os.MkdirAll(*out, 0o755); err != nil { //nolint:gosec // man pages are public documentation, installed where every account reads them
		a.errorf("%v", err)
		return exitInvalid
	}
	for _, p := range pages {
		if err := os.WriteFile(filepath.Join(*out, p.File), p.Body, 0o644); err != nil { //nolint:gosec // man pages are public documentation, installed where every account reads them
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	fmt.Fprintf(a.Stdout, "wrote %d man pages to %s\n", len(pages), *out)
	return exitOK
}

// manPage is one generated page.
type manPage struct {
	File string // agent-tag-issue.1
	Body []byte
}

// manPages renders agent-tag(1) first, then one page per command.
func (a *App) manPages() []manPage {
	pages := []manPage{{File: "agent-tag.1", Body: []byte(a.mainPage())}}
	for _, d := range docs {
		pages = append(pages, manPage{File: manFile(d.Name), Body: []byte(a.commandPage(d))})
	}
	return pages
}

func manFile(name string) string { return "agent-tag-" + strings.ReplaceAll(name, " ", "-") + ".1" }

// roff escapes text for a roff page: backslashes, hyphens (so that flags can
// be copied) and a leading dot or quote.
func roff(s string) string {
	s = strings.ReplaceAll(s, `\`, `\e`)
	s = strings.ReplaceAll(s, "-", `\-`)
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, ".") || strings.HasPrefix(l, "'") {
			l = `\&` + l
		}
		lines = append(lines, l)
	}
	return strings.Join(lines, "\n")
}

func (a *App) mainPage() string {
	var b strings.Builder
	b.WriteString(".TH AGENT\\-TAG 1 \"\" \"agent-tag\" \"agent-tag manual\"\n")
	b.WriteString(".SH NAME\nagent\\-tag \\- sign, verify and launch AI agents under an owner tag that EDR can see\n")
	b.WriteString(".SH SYNOPSIS\n.B agent\\-tag\n.I command\n[\\fIflags\\fR]\n")
	b.WriteString(".SH DESCRIPTION\n" + roff(strings.Join(strings.Fields(`agent-tag marks the AI agents you run with a signed owner tag, so that endpoint
telemetry and your own tools show whose each agent claims to be, and so that agents without a tag stand out.
A tag is an Ed25519 signed statement: this agent belongs to this owner, for this purpose, until this date.
It is attribution and inventory, not authentication.`), " ")) + "\n")
	b.WriteString(".SH COMMANDS\n")
	for _, d := range docs {
		if strings.Contains(d.Name, " ") {
			continue
		}
		fmt.Fprintf(&b, ".TP\n.B agent\\-tag %s\n%s\n", roff(strings.ReplaceAll(d.Name, " ", "-")), roff(d.Summary+". See agent-tag-"+d.Name+"(1)."))
	}
	b.WriteString(".SH ENVIRONMENT\n.TP\n.B AGENT_TAG_HOME\nThe state directory: owner keys, trusted keys, tags and revocation lists. Default: the agent\\-tag directory of the user configuration directory.\n")
	b.WriteString(".SH EXIT STATUS\n.TP\n.B 0\nSuccess.\n.TP\n.B 1\nThe command failed, or a tag does not verify.\n.TP\n.B 2\nUsage error.\n.TP\n.B 125\nThe launcher refused to start the agent, or failed to start it.\n.TP\n.B 126, 127\nThe agent command could not be executed or was not found.\n")
	b.WriteString(".SH FILES\n.TP\n.I $AGENT_TAG_HOME/keys/<id>.key\nAn owner private key, mode 0600.\n.TP\n.I $AGENT_TAG_HOME/tags/<id>.tag\nA tag issued or imported on this machine.\n")
	b.WriteString(".SH SEE ALSO\n")
	var refs []string
	for _, d := range docs {
		refs = append(refs, ".BR agent\\-tag\\-"+strings.ReplaceAll(d.Name, " ", "\\-")+" (1)")
	}
	b.WriteString(strings.Join(refs, ",\n") + "\n")
	b.WriteString(".PP\nhttps://github.com/petrhromadka/agent\\-tag\n")
	return b.String()
}

// commandPage renders the page of one command from its help output.
func (a *App) commandPage(d cmdDoc) string {
	synopsis, desc := a.helpParts(d)
	title := strings.ToUpper(strings.ReplaceAll("agent-tag-"+d.Name, " ", "-"))
	var b strings.Builder
	fmt.Fprintf(&b, ".TH %s 1 \"\" \"agent-tag\" \"agent-tag manual\"\n", strings.ReplaceAll(title, "-", "\\-"))
	fmt.Fprintf(&b, ".SH NAME\nagent\\-tag\\-%s \\- %s\n", strings.ReplaceAll(d.Name, " ", "\\-"), roff(d.Summary))
	fmt.Fprintf(&b, ".SH SYNOPSIS\n.B agent\\-tag\n%s\n", roff(synopsis))
	b.WriteString(".SH DESCRIPTION\n")
	if desc == "" {
		desc = capitalize(d.Summary) + "."
	}
	b.WriteString(roffParagraphs(desc))
	if flags, _ := a.cmdFlags(d.Name); len(flags) > 0 {
		b.WriteString(".SH OPTIONS\n")
		for _, f := range flags {
			head := `\fB\-\-` + roff(f.Name) + `\fR`
			if f.Type != "" {
				head += ` \fI` + roff(f.Type) + `\fR`
			}
			usage := f.Usage
			switch f.Default {
			case "":
			case runtime.GOOS, managedOSName(): // managed spells macOS "macos"
				usage += " (default: the system agent-tag runs on)" // the pages must not depend on where they are generated
			default:
				usage += " (default " + f.Default + ")"
			}
			fmt.Fprintf(&b, ".TP\n%s\n%s\n", head, roff(usage))
		}
	}
	if d.Example != "" {
		fmt.Fprintf(&b, ".SH EXAMPLES\n.nf\n.RS\n%s\n.RE\n.fi\n", roff(d.Example))
	}
	b.WriteString(".SH SEE ALSO\n.BR agent\\-tag (1)\n")
	return b.String()
}

// helpParts runs a command's -h and returns the synopsis after "agent-tag"
// and the description between the usage line and the flag list.
func (a *App) helpParts(d cmdDoc) (synopsis, desc string) {
	var buf bytes.Buffer
	probe := &App{Stdin: strings.NewReader(""), Stdout: &buf, Stderr: &buf, Version: a.Version}
	switch d.Name {
	case "help":
		return usageLine(d, d.Name), ""
	}
	probe.Run(append(strings.Fields(d.Name), "-h"))
	text := buf.String()
	first, rest, _ := strings.Cut(text, "\n")
	synopsis = strings.TrimPrefix(first, "Usage: agent-tag ")
	if i := strings.Index(rest, "\nFlags:"); i >= 0 {
		rest = rest[:i]
	}
	return synopsis, strings.TrimSpace(rest)
}

// roffParagraphs renders text paragraphs, keeping lines that start with
// spaces as they are.
func roffParagraphs(text string) string {
	var b strings.Builder
	for _, para := range strings.Split(text, "\n\n") {
		lines := strings.Split(strings.TrimRight(para, "\n"), "\n")
		literal := false
		for _, l := range lines {
			if strings.HasPrefix(l, " ") {
				literal = true
			}
		}
		b.WriteString(".PP\n")
		if literal {
			b.WriteString(".nf\n" + roff(strings.Join(lines, "\n")) + "\n.fi\n")
			continue
		}
		b.WriteString(roff(strings.Join(lines, "\n")) + "\n")
	}
	return b.String()
}
