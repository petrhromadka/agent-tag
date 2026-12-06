package cli

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/integrate"
	"github.com/petrhromadka/agent-tag/internal/store"
)

// completionShells are the shells 'agent-tag completion' writes a script for.
var completionShells = []string{"bash", "zsh", "fish", "powershell"}

// value kinds of a flag or a positional argument, for completion
const (
	valNone  = ""       // free text: nothing to suggest
	valFile  = "file"   // a file or directory
	valTag   = "tags"   // tag ids of the store
	valKey   = "keys"   // owner key ids of the store
	valAgent = "agents" // agent products integrate knows
	valShell = "shells"
	valCmd   = "commands"
	valBool  = "bool" // a flag without a value
)

// flagValues are the fixed values of flags, by flag name.
var flagValues = map[string][]string{
	"os": {"linux", "darwin", "windows"},
}

var fileFlag = regexp.MustCompile(`(^|-)(file|files|out|dir|home|input|pub|revocations|config|log|policy|path|bin|cert|events|csv|bundle|trust)$`)

// compSpec is one completable command: its name, flags and what follows.
type compSpec struct {
	Doc   cmdDoc
	Flags []compFlag
}

type compFlag struct {
	Name   string
	Usage  string
	Kind   string   // valBool, valFile, valTag, ... or valNone
	Values []string // fixed values, when the flag has them
}

// kindOfFlag decides what completion offers after a flag.
func kindOfFlag(f flagInfo) (string, []string) {
	switch {
	case f.Type == "":
		return valBool, nil
	case flagValues[f.Name] != nil:
		return valNone, flagValues[f.Name]
	case f.Name == "tag":
		return valTag, nil
	case f.Name == "key":
		return valKey, nil
	case f.Name == "attach":
		return valNone, append([]string{"auto", "none"}, integrate.Agents()...)
	case fileFlag.MatchString(f.Name):
		return valFile, nil
	}
	return valNone, nil
}

// specs collects every documented command with its flags.
func (a *App) specs() []compSpec {
	var out []compSpec
	for _, d := range docs {
		s := compSpec{Doc: d}
		flags, _ := a.cmdFlags(d.Name)
		for _, f := range flags {
			kind, vals := kindOfFlag(f)
			s.Flags = append(s.Flags, compFlag{Name: f.Name, Usage: menuText(f.Usage), Kind: kind, Values: vals})
		}
		out = append(out, s)
	}
	return out
}

// menuText shortens a flag's help for a completion menu: its first
// sentence, without a trailing "(repeatable)", at most 70 characters.
func menuText(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '.' && s[i+1] == ' ' && !strings.HasSuffix(s[:i], "e.g") && !strings.HasSuffix(s[:i], "i.e") {
			s = s[:i]
			break
		}
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, " (repeatable)"), ".")
	if len(s) > 70 {
		s = s[:70]
		if i := strings.LastIndex(s, " "); i > 30 {
			s = s[:i]
		}
		s += "..."
	}
	return s
}

// topLevel returns the specs of the commands that are typed right after
// 'agent-tag' (not the subcommands, which have a space in their name).
func topLevel(specs []compSpec) []compSpec {
	var out []compSpec
	for _, s := range specs {
		if !strings.Contains(s.Doc.Name, " ") {
			out = append(out, s)
		}
	}
	return out
}

// openQuiet opens the default store for a completion, which has no --home.
func openQuiet() (*store.Store, error) { return store.Open("") }

func (a *App) completion(args []string) int {
	fs, _ := a.flags("completion")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 || !contains(completionShells, pos[0]) {
		fmt.Fprint(a.Stderr, "Usage: agent-tag completion "+strings.Join(completionShells, "|")+"\n\n"+
			"Prints the completion script of a shell. Install it once:\n"+
			"  bash        agent-tag completion bash > ~/.local/share/bash-completion/completions/agent-tag\n"+
			"  zsh         agent-tag completion zsh > \"${fpath[1]}/_agent-tag\"\n"+
			"  fish        agent-tag completion fish > ~/.config/fish/completions/agent-tag.fish\n"+
			"  powershell  agent-tag completion powershell | Out-String | Invoke-Expression   (add it to your $PROFILE)\n\n"+
			"Or load it for the current session only: source <(agent-tag completion bash)\n")
		return exitUsage
	}
	specs := a.specs()
	var w completionWriter
	switch pos[0] {
	case "bash":
		w = bashCompletion
	case "zsh":
		w = zshCompletion
	case "fish":
		w = fishCompletion
	case "powershell":
		w = powershellCompletion
	}
	w(a.Stdout, specs)
	return exitOK
}

type completionWriter func(io.Writer, []compSpec)

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// complete implements the hidden 'agent-tag __complete <kind>': it prints the
// values the completion scripts offer for tag ids and key ids, one per line.
// It never fails: a completion that cannot read the store offers nothing.
func (a *App) complete(args []string) int {
	if len(args) != 1 {
		return exitUsage
	}
	s, err := openQuiet()
	if err != nil {
		return exitOK
	}
	switch args[0] {
	case valTag:
		if tags, err := s.Tags(); err == nil {
			for _, t := range tags {
				fmt.Fprintln(a.Stdout, t.ID)
			}
		}
	case valKey:
		if keys, err := s.OwnKeys(); err == nil {
			ids := make([]string, 0, len(keys))
			for kid := range keys {
				ids = append(ids, kid)
			}
			sort.Strings(ids)
			for _, id := range ids {
				fmt.Fprintln(a.Stdout, id)
			}
		}
	}
	return exitOK
}

// shQuote single-quotes s for a POSIX shell.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// words joins names as a space separated shell word list.
func words(names []string) string { return strings.Join(names, " ") }

func flagNames(s compSpec) []string {
	names := make([]string, 0, len(s.Flags))
	for _, f := range s.Flags {
		names = append(names, "--"+f.Name)
	}
	return names
}

const generated = "generated by 'agent-tag completion'; do not edit"

// posValues are the fixed words offered for a positional argument.
func posValues(kind string) []string {
	switch kind {
	case valAgent:
		return integrate.Agents()
	case valShell:
		return completionShells
	case valCmd:
		// A command and a subcommand may share a word ("issue", "receipt issue"):
		// every word is offered once.
		var names []string
		seen := map[string]bool{}
		for _, d := range docs {
			if !seen[d.Name] && !strings.Contains(d.Name, " ") {
				seen[d.Name] = true
				names = append(names, d.Name)
				continue
			}
			for _, w := range strings.Fields(d.Name) {
				if !seen[w] {
					seen[w] = true
					names = append(names, w)
				}
			}
		}
		return names
	}
	return nil
}

func topNames(specs []compSpec) []string {
	var names []string
	for _, s := range topLevel(specs) {
		names = append(names, s.Doc.Name)
	}
	return names
}

// bashCompletion writes a script for bash 3.2 and newer that needs no
// bash-completion package.
func bashCompletion(w io.Writer, specs []compSpec) {
	var b strings.Builder
	fmt.Fprintf(&b, "# bash completion for agent-tag (%s)\n", generated)
	b.WriteString(`# Install: agent-tag completion bash > ~/.local/share/bash-completion/completions/agent-tag
_agent_tag() {
    local cur prev cmd key i word
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if [ "$COMP_CWORD" -gt 0 ]; then prev="${COMP_WORDS[COMP_CWORD-1]}"; fi
    cmd=""
    if [ "$COMP_CWORD" -gt 1 ]; then cmd="${COMP_WORDS[1]}"; fi
    if [ "$COMP_CWORD" -le 1 ]; then
        COMPREPLY=($(compgen -W "` + words(topNames(specs)) + `" -- "$cur"))
        return 0
    fi
    key="$cmd"
    if [ "$COMP_CWORD" -gt 2 ]; then
        case "$cmd ${COMP_WORDS[2]}" in ` + subCases(specs, "|", ") key=\"$cmd ${COMP_WORDS[2]}\" ;;\n        ") + ` esac
    fi
    # the value of a flag
    case "$key:$prev" in
`)
	for _, s := range specs {
		for _, f := range s.Flags {
			if f.Kind == valBool {
				continue
			}
			switch {
			case len(f.Values) > 0:
				fmt.Fprintf(&b, "        %s) COMPREPLY=($(compgen -W %s -- \"$cur\")); return 0 ;;\n",
					shQuote(s.Doc.Name+":--"+f.Name)+"|"+shQuote(s.Doc.Name+":-"+f.Name), shQuote(words(f.Values)))
			case f.Kind == valFile:
				fmt.Fprintf(&b, "        %s) compopt -o filenames 2>/dev/null; COMPREPLY=($(compgen -f -- \"$cur\")); return 0 ;;\n",
					shQuote(s.Doc.Name+":--"+f.Name)+"|"+shQuote(s.Doc.Name+":-"+f.Name))
			case f.Kind == valTag || f.Kind == valKey:
				fmt.Fprintf(&b, "        %s) COMPREPLY=($(compgen -W \"$(\"${COMP_WORDS[0]}\" __complete %s 2>/dev/null)\" -- \"$cur\")); return 0 ;;\n",
					shQuote(s.Doc.Name+":--"+f.Name)+"|"+shQuote(s.Doc.Name+":-"+f.Name), f.Kind)
			default:
				fmt.Fprintf(&b, "        %s) return 0 ;;\n", shQuote(s.Doc.Name+":--"+f.Name)+"|"+shQuote(s.Doc.Name+":-"+f.Name))
			}
		}
	}
	b.WriteString("    esac\n    case \"$cur\" in\n        -*)\n            case \"$key\" in\n")
	for _, s := range specs {
		if len(s.Flags) > 0 {
			fmt.Fprintf(&b, "                %s) COMPREPLY=($(compgen -W %s -- \"$cur\")) ;;\n", shQuote(s.Doc.Name), shQuote(words(flagNames(s))))
		}
	}
	b.WriteString("            esac\n            return 0 ;;\n    esac\n    # positional arguments\n    case \"$key\" in\n")
	for _, s := range specs {
		switch s.Doc.Pos {
		case valAgent, valShell, valCmd:
			fmt.Fprintf(&b, "        %s) COMPREPLY=($(compgen -W %s -- \"$cur\")) ;;\n", shQuote(s.Doc.Name), shQuote(words(posValues(s.Doc.Pos))))
		case valFile:
			fmt.Fprintf(&b, "        %s) compopt -o filenames 2>/dev/null; COMPREPLY=($(compgen -f -- \"$cur\")) ;;\n", shQuote(s.Doc.Name))
		case valTag:
			fmt.Fprintf(&b, "        %s) COMPREPLY=($(compgen -W \"$(\"${COMP_WORDS[0]}\" __complete tags 2>/dev/null)\" -- \"$cur\")) ;;\n", shQuote(s.Doc.Name))
		}
	}
	for _, s := range specs {
		if len(s.Doc.Sub) > 0 {
			fmt.Fprintf(&b, "        %s) if [ \"$COMP_CWORD\" -eq 2 ]; then COMPREPLY=($(compgen -W %s -- \"$cur\")); fi ;;\n", shQuote(s.Doc.Name), shQuote(words(s.Doc.Sub)))
		}
	}
	b.WriteString("    esac\n    return 0\n}\ncomplete -F _agent_tag agent-tag\n")
	_, _ = io.WriteString(w, b.String())
}

// zshQuote quotes s for a zsh _arguments spec inside single quotes.
func zshQuote(s string) string {
	r := strings.NewReplacer(`'`, `'\''`, `[`, `\[`, `]`, `\]`, `:`, `\:`)
	return r.Replace(s)
}

func zshAction(f compFlag) string {
	switch {
	case len(f.Values) > 0:
		return "(" + words(f.Values) + ")"
	case f.Kind == valFile:
		return "_files"
	case f.Kind == valTag:
		return "_agent_tag_tags"
	case f.Kind == valKey:
		return "_agent_tag_keys"
	}
	return " "
}

// zshCompletion writes a script that works autoloaded from $fpath as _agent-tag
// and when sourced.
func zshCompletion(w io.Writer, specs []compSpec) {
	var b strings.Builder
	fmt.Fprintf(&b, "#compdef agent-tag\n# zsh completion for agent-tag (%s)\n", generated)
	b.WriteString(`# Install: agent-tag completion zsh > "${fpath[1]}/_agent-tag"   (then start a new shell)

_agent_tag_tags() {
  local -a ids
  ids=(${(f)"$(_call_program tags ${words[1]} __complete tags 2>/dev/null)"})
  compadd -a ids
}

_agent_tag_keys() {
  local -a ids
  ids=(${(f)"$(_call_program keys ${words[1]} __complete keys 2>/dev/null)"})
  compadd -a ids
}

_agent_tag() {
  local -a commands
  commands=(
`)
	for _, s := range topLevel(specs) {
		fmt.Fprintf(&b, "    '%s:%s'\n", zshQuote(s.Doc.Name), zshQuote(s.Doc.Summary))
	}
	b.WriteString(`  )
  if (( CURRENT == 2 )); then
    _describe -t commands 'agent-tag command' commands
    return
  fi
  local key=$words[2]
  if (( CURRENT > 2 )); then
    case "$key $words[3]" in
      ` + subCases(specs, "|", ") key=\"$key $words[3]\" ;;\n      ") + `
    esac
  fi
  case $key in
`)
	for _, s := range specs {
		fmt.Fprintf(&b, "    '%s')\n", s.Doc.Name)
		if len(s.Doc.Sub) > 0 {
			b.WriteString("      if (( CURRENT == 3 )); then\n        local -a subs\n        subs=(")
			for _, sub := range s.Doc.Sub {
				d, _ := docOf(s.Doc.Name + " " + sub)
				fmt.Fprintf(&b, "'%s:%s' ", sub, zshQuote(d.Summary))
			}
			b.WriteString(")\n        _describe -t subcommands 'subcommand' subs\n      fi\n")
		}
		b.WriteString("      _arguments -s \\\n")
		for _, f := range s.Flags {
			if f.Kind == valBool {
				fmt.Fprintf(&b, "        '--%s[%s]' \\\n", f.Name, zshQuote(f.Usage))
				continue
			}
			fmt.Fprintf(&b, "        '--%s=[%s]:%s:%s' \\\n", f.Name, zshQuote(f.Usage), zshQuote(f.Name), zshAction(f))
		}
		fmt.Fprintf(&b, "        %s\n      ;;\n", zshPositional(s.Doc))
	}
	b.WriteString(`  esac
}

if [ "$funcstack[1]" = "_agent_tag" ]; then
  _agent_tag "$@"
else
  compdef _agent_tag agent-tag
fi
`)
	_, _ = io.WriteString(w, b.String())
}

func zshPositional(d cmdDoc) string {
	switch d.Pos {
	case valFile:
		return "'*:file:_files'"
	case valTag:
		return "'*:tag:_agent_tag_tags'"
	case valAgent, valShell, valCmd:
		return "'1:" + d.Pos + ":(" + words(posValues(d.Pos)) + ")'"
	}
	return "'*:argument: '"
}

// fishQuote quotes s for fish single quotes.
func fishQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

func fishCompletion(w io.Writer, specs []compSpec) {
	var b strings.Builder
	fmt.Fprintf(&b, "# fish completion for agent-tag (%s)\n", generated)
	b.WriteString("# Install: agent-tag completion fish > ~/.config/fish/completions/agent-tag.fish\n\n")
	b.WriteString("complete -c agent-tag -f\n")
	for _, s := range topLevel(specs) {
		fmt.Fprintf(&b, "complete -c agent-tag -n __fish_use_subcommand -a %s -d %s\n", s.Doc.Name, fishQuote(s.Doc.Summary))
	}
	b.WriteString("\n")
	for _, s := range specs {
		cond := "__fish_seen_subcommand_from " + s.Doc.Name
		if parent, sub, ok := strings.Cut(s.Doc.Name, " "); ok {
			cond = "__fish_seen_subcommand_from " + parent + "; and __fish_seen_subcommand_from " + sub
		}
		if len(s.Doc.Sub) > 0 {
			cond += "; and not __fish_seen_subcommand_from " + words(s.Doc.Sub)
		}
		for _, sub := range s.Doc.Sub {
			d, _ := docOf(s.Doc.Name + " " + sub)
			fmt.Fprintf(&b, "complete -c agent-tag -n '__fish_seen_subcommand_from %s; and not __fish_seen_subcommand_from %s' -a %s -d %s\n",
				s.Doc.Name, words(s.Doc.Sub), sub, fishQuote(d.Summary))
		}
		for _, f := range s.Flags {
			fmt.Fprintf(&b, "complete -c agent-tag -n %s -l %s", fishQuote(cond), f.Name)
			switch {
			case f.Kind == valBool:
			case len(f.Values) > 0:
				fmt.Fprintf(&b, " -x -a %s", fishQuote(words(f.Values)))
			case f.Kind == valFile:
				b.WriteString(" -r -F")
			case f.Kind == valTag || f.Kind == valKey:
				fmt.Fprintf(&b, " -x -a '(agent-tag __complete %s 2>/dev/null)'", f.Kind)
			default:
				b.WriteString(" -x")
			}
			fmt.Fprintf(&b, " -d %s\n", fishQuote(f.Usage))
		}
		switch s.Doc.Pos {
		case valAgent, valShell, valCmd:
			fmt.Fprintf(&b, "complete -c agent-tag -n %s -a %s\n", fishQuote(cond), fishQuote(words(posValues(s.Doc.Pos))))
		case valTag:
			fmt.Fprintf(&b, "complete -c agent-tag -n %s -a '(agent-tag __complete tags 2>/dev/null)'\n", fishQuote(cond))
		case valFile:
			fmt.Fprintf(&b, "complete -c agent-tag -n %s -F\n", fishQuote(cond))
		}
	}
	_, _ = io.WriteString(w, b.String())
}

// psQuote quotes s for a PowerShell single-quoted string.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func powershellCompletion(w io.Writer, specs []compSpec) {
	var b strings.Builder
	fmt.Fprintf(&b, "# PowerShell completion for agent-tag (%s)\n", generated)
	b.WriteString("# Install: add this to your $PROFILE:  agent-tag completion powershell | Out-String | Invoke-Expression\n\n")
	b.WriteString("$script:AgentTagCommands = [ordered]@{\n")
	for _, s := range specs {
		fmt.Fprintf(&b, "    %s = @{\n        Description = %s\n", psQuote(s.Doc.Name), psQuote(s.Doc.Summary))
		fmt.Fprintf(&b, "        Subcommands = @(%s)\n        Positional = %s\n", psList(s.Doc.Sub), psQuote(s.Doc.Pos))
		fmt.Fprintf(&b, "        PositionalValues = @(%s)\n        Flags = [ordered]@{\n", psList(posValues(s.Doc.Pos)))
		for _, f := range s.Flags {
			fmt.Fprintf(&b, "            %s = @{ Description = %s; Kind = %s; Values = @(%s) }\n",
				psQuote("--"+f.Name), psQuote(f.Usage), psQuote(f.Kind), psList(f.Values))
		}
		b.WriteString("        }\n    }\n")
	}
	b.WriteString("}\n\n")
	b.WriteString(`Register-ArgumentCompleter -Native -CommandName 'agent-tag', 'agent-tag.exe' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $words = @($commandAst.CommandElements | ForEach-Object { $_.ToString() })
    $exe = $words[0]
    # the words before the one being completed
    $before = @($words)
    if ($wordToComplete -ne '' -and $before.Count -gt 0) { $before = @($before[0..($before.Count - 2)]) }
    $new = {
        param($text, $tip, $kind)
        [System.Management.Automation.CompletionResult]::new($text, $text, $kind, $tip)
    }
    $commands = $script:AgentTagCommands
    if ($before.Count -le 1) {
        foreach ($name in $commands.Keys) {
            if ($name -notlike '* *' -and $name -like "$wordToComplete*") { & $new $name $commands[$name].Description 'ParameterValue' }
        }
        return
    }
    $key = $before[1]
    if ($before.Count -gt 2 -and $commands.Contains("$key $($before[2])")) { $key = "$key $($before[2])" }
    if (-not $commands.Contains($key)) { return }
    $spec = $commands[$key]
    $prev = $before[$before.Count - 1]
    if ($prev -like '--*' -and $spec.Flags.Contains($prev)) {
        $flag = $spec.Flags[$prev]
        $values = @()
        switch ($flag.Kind) {
            'tags' { $values = @(& $exe __complete tags 2>$null) }
            'keys' { $values = @(& $exe __complete keys 2>$null) }
            default { $values = @($flag.Values) }
        }
        if ($flag.Kind -ne 'bool') {
            foreach ($v in $values) { if ($v -like "$wordToComplete*") { & $new $v $flag.Description 'ParameterValue' } }
            return
        }
    }
    if ($wordToComplete -like '-*') {
        foreach ($name in $spec.Flags.Keys) {
            if ($name -like "$wordToComplete*") { & $new $name $spec.Flags[$name].Description 'ParameterName' }
        }
        return
    }
    if ($spec.Subcommands.Count -gt 0 -and $before.Count -eq 2) {
        foreach ($sub in $spec.Subcommands) { if ($sub -like "$wordToComplete*") { & $new $sub $commands["$key $sub"].Description 'ParameterValue' } }
        return
    }
    $values = @($spec.PositionalValues)
    if ($spec.Positional -eq 'tags') { $values = @(& $exe __complete tags 2>$null) }
    foreach ($v in $values) { if ($v -like "$wordToComplete*") { & $new $v '' 'ParameterValue' } }
}
`)
	_, _ = io.WriteString(w, b.String())
}

func psList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = psQuote(s)
	}
	return strings.Join(q, ", ")
}

// subCases returns the "command sub" patterns of every command with
// subcommands, joined by sep, followed by tail after the last one; the
// shells' scripts use them to tell 'device init' from 'device'.
func subCases(specs []compSpec, sep, tail string) string {
	var pats []string
	for _, s := range specs {
		for _, sub := range s.Doc.Sub {
			pats = append(pats, shQuote(s.Doc.Name+" "+sub))
		}
	}
	return strings.Join(pats, sep) + tail
}
