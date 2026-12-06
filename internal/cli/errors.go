package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Every error the CLI prints has two parts: the problem, on a line that
// starts with "agent-tag: ", and a "fix:" line with the concrete next step.
// With --json both go to stderr as one JSON object: {"error":..., "fix":...}.
// Notes ("note: ...") are warnings that need no action and have no fix line; so have the progress
// lines of a command that is working (infof).

// errorf prints an error. The fix comes from the first matching rule of
// fixRules, otherwise from the command's usage or the doctor command.
func (a *App) errorf(format string, args ...any) {
	a.report(fmt.Sprintf(format, args...), "")
}

// failf prints an error with an explicit fix hint.
func (a *App) failf(fix, format string, args ...any) {
	a.report(fmt.Sprintf(format, args...), fix)
}

// infof prints a progress line of a command that is working as it should (what a connector
// pulled or pushed, a retry): "agent-tag: ..." with no fix line, because nothing failed. With
// --json it is a note.
func (a *App) infof(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if a.jsonMode() {
		a.report("note: "+msg, "")
		return
	}
	fmt.Fprintf(a.Stderr, "agent-tag: %s\n", msg)
}

func (a *App) report(msg, fix string) {
	note, isNote := strings.CutPrefix(msg, "note: ")
	if isNote {
		msg = note
	}
	if !isNote && fix == "" {
		fix = a.fixFor(msg)
	}
	if a.jsonMode() {
		obj := map[string]string{}
		switch {
		case isNote:
			obj["note"] = msg
		default:
			obj["error"], obj["fix"] = msg, fix
		}
		var line bytes.Buffer
		enc := json.NewEncoder(&line)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(obj)
		fmt.Fprint(a.Stderr, line.String())
		return
	}
	st := a.errStyle()
	switch {
	case isNote:
		fmt.Fprintf(a.Stderr, "agent-tag: %s %s\n", st.yellow("note:"), msg)
	case fix == "":
		fmt.Fprintf(a.Stderr, "agent-tag: %s\n", msg)
	default:
		fmt.Fprintf(a.Stderr, "agent-tag: %s\n  %s %s\n", msg, st.green("fix:"), fix)
	}
}

// fixRule maps an error message to what the user can do about it.
type fixRule struct {
	match *regexp.Regexp
	fix   string
}

func rule(pattern, fix string) fixRule {
	return fixRule{regexp.MustCompile(`(?i)` + pattern), fix}
}

// fixRules are tried in order; the first match wins. Messages that already
// carry their own "run 'agent-tag ...'" hint are matched first so the hint
// is shown on the fix line.
var fixRules = []fixRule{
	rule(`no owner key found`, "create your owner key with 'agent-tag keygen'"),
	rule(`several owner keys`, "name the key with --key <key id>; the key ids are the file names in the keys/ directory of the state directory (see 'agent-tag doctor')"),
	rule(`key [0-9a-f]+ already exists`, "use the existing key, or run 'agent-tag keygen' with --home <other dir> for a second one"),
	rule(`did not issue`, "revoke with the key that issued it (--key <key id>); the key id is the part of the tag id after 'agt2_'"),
	rule(`receipt revoked`, "a revoked receipt stays revoked, and so does everything under it: ask the owner for a new one ('agent-tag receipt issue --parent <tag or receipt> --agent <name>')"),
	rule(`receipt expired|receipt is not valid yet`, "ask the owner for a new receipt ('agent-tag receipt issue --parent <tag or receipt> --agent <name> --ttl 2h'), or check this machine's clock with 'agent-tag doctor'"),
	rule(`receipt widens its parent`, "a receipt can only narrow its parent: ask for purposes, routes and hosts the parent covers, and no higher depth limit ('agent-tag verify --chain <parent>' shows what the parent allows)"),
	rule(`receipt outlives its parent`, "a receipt ends no later than its parent: ask for a shorter --ttl, or leave it out to take the rest of the parent's life"),
	rule(`receipt changes the principal`, "every receipt of a chain is signed with the key of the tag at its root and names the tag's owner; sign it with 'agent-tag receipt issue' under the tag's own key"),
	rule(`receipt chain is deeper than allowed`, "the chain is longer than a receipt in it allows (at most 8 in any case); issue the receipt higher up the chain, or give the first receipt a larger --max-depth"),
	rule(`receipt does not commit to its parent`, "the chain is spliced, reordered or has a receipt missing: 'agent-tag receipt export <receipt>' writes the whole chain and 'agent-tag receipt import' stores it on another machine"),
	rule(`receipt not found|receipt is not in|is not in .*receipts`, "check the id with 'agent-tag receipt list', or store the chain with 'agent-tag receipt import <chain file>'"),
	rule(`host not allowed by receipt`, "run the sub-agent on a host the receipt allows ('agent-tag verify --chain <receipt>' shows them), or issue a receipt with --host for this machine"),
	rule(`no device key|device key: none`, "create this device's key with 'agent-tag device init'"),
	rule(`device key exists already`, "keep the existing device key, or remove the file named above to start over (delegations made for it stop working)"),
	rule(`tag not found|is not in .*tags`, "check the id with 'agent-tag list --tags', or fetch the owner's registry with 'agent-tag pull <registry URL or directory>'"),
	rule(`status list (cannot be used|invalid|seq \d+ of this key was already seen)`, "get the owner's current status list with 'agent-tag pull <registry>'; the owner re-signs it with 'agent-tag revoke --refresh' and publishes it with 'agent-tag publish'"),
	rule(`rollback`, "the revocation list on this machine is newer than the one offered; get the owner's current list with 'agent-tag pull', or ask them to re-sign with 'agent-tag revoke --refresh'"),
	rule(`no revocation list for key`, "pull the owner's registry with 'agent-tag pull <registry>', or pass the owner's list with --revocations <file>"),
	rule(`machine policy requires a current revocation list`, "ask the owner to re-publish ('agent-tag publish') or re-sign ('agent-tag revoke --refresh'), then run 'agent-tag pull'"),
	rule(`signing key is not trusted|not a trusted org key`, "trust the owner's public key with 'agent-tag trust <key.pub>', or pull the org trust bundle with 'agent-tag pull <bundle.jws>' (under a machine policy: ask the administrator)"),
	rule(`tag revoked|is revoked`, "a revoked tag stays revoked: ask the owner for a new one ('agent-tag issue'); 'agent-tag list --revoked' shows the revoked ids"),
	rule(`tag expired|expired at`, "ask the owner for a new tag ('agent-tag issue --ttl 90d ...'), or check this machine's clock with 'agent-tag doctor'"),
	rule(`not valid yet|not yet valid`, "the tag starts in the future: check this machine's clock with 'agent-tag doctor'"),
	rule(`host not allowed`, "run the agent on a host the tag allows ('agent-tag verify <id>' shows them), or issue a tag with --host for this machine"),
	rule(`signature does not verify|malformed tag|not a JWS|expected .*<payload>`, "the tag is damaged or not a tag: copy it again, or fetch it with 'agent-tag pull'"),
	rule(`tag format version not allowed`, "issue a new tag in the current format with 'agent-tag issue'; the machine policy sets min_version"),
	rule(`launch mode .* is not allowed`, "start the agent in a mode the tag allows (see launch: in 'agent-tag verify <id>'), or issue a tag with --launch <mode>"),
	rule(`account .* is not allowed`, "run the agent as an account the tag allows (see users: in 'agent-tag verify <id>'), or issue a tag with --user or --this-user"),
	rule(`executable .* is not allowed`, "run a program the tag allows (see exe: in 'agent-tag verify <id>'), or issue a tag with --exe or --exe-file"),
	rule(`machine policy.*(writable by group|owned by uid|symbolic link|is owned by)`, "make the policy directory and its files owned by an administrator and not writable by others (for example 'sudo chown -R root /etc/agent-tag && sudo chmod -R go-w /etc/agent-tag')"),
	rule(`machine policy.*--pub`, "drop --pub: under a machine policy the keys in its trusted/ directory decide"),
	rule(`--pub is not allowed`, "drop --pub: under a machine policy the keys in its trusted/ directory decide"),
	rule(`machine policy`, "fix policy.json as the message says (the format is in docs/spec.md), then run 'agent-tag doctor' to check the machine policy"),
	rule(`--machine needs a machine policy`, "drop --machine to pull into your own cache, or ask the administrator to create a machine policy"),
	rule(`no tag given`, "pass --tag <id>, or ask the administrator for a default_tags entry in the machine policy"),
	rule(`cannot locate config dir`, "set AGENT_TAG_HOME to a directory you own, or pass --home <dir>"),
	rule(`LOCALAPPDATA is not set`, "set LOCALAPPDATA, or run from a normal user session"),
	rule(`permission denied|access is denied`, "make the path writable for this account, or point agent-tag at another directory with --home <dir> or AGENT_TAG_HOME ('agent-tag doctor' checks the permissions)"),
	rule(`cannot read tag`, "pass a tag id ('agent-tag list --tags'), a tag file, '-' for stdin, or the token itself"),
	rule(`no such file|cannot find the (file|path)|does not exist`, "check the path; 'agent-tag doctor' shows where agent-tag keeps its files"),
	rule(`another 'agent-tag watch'`, "stop the other watch, or give this one its own log with AGENT_TAG_LAUNCH_LOG=<file>"),
	rule(`locked by another process`, "wait for the other agent-tag command to finish and run this one again"),
	rule(`no connector configuration`, "write the connector file (see docs/connectors.md) or pass --connectors <file>"),
	rule(`not an agent-tag (public|private) key|invalid key (encoding|length)`, "pass a key file written by 'agent-tag keygen' (the .pub file to trust, never the .key file)"),
	rule(`plain HTTP`, "serve the registry over https, or use a directory"),
	rule(`\bis given twice\b`, "give each value once"),
	rule(`want name=value`, "write the link as name=value, for example --link entra_agent_id=<id>"),
	rule(`invalid ttl`, "give a duration such as 90d, 24h or 30m"),
	rule(`executable file not found|not recognized as`, "check the command name, or give its full path; agent-tag runs the command it is given and does not install it"),
	rule(`unknown command`, "run 'agent-tag help' for the list of commands"),
	rule(`unknown --?format`, "use one of the formats the message lists"),
	rule(`pull .*: `, "check the source is reachable and is a registry or trust bundle, then run 'agent-tag pull' again; 'agent-tag doctor' shows the age of what is cached"),
	rule(`(^|: )(refusing to|cannot) (run|wrap|install|write|attach)`, "see the reason above; 'agent-tag verify <id>' shows why a tag is refused and 'agent-tag doctor' checks the setup"),
}

// usageShape matches messages about how the command was invoked.
var usageShape = regexp.MustCompile(`(?i)\b(flag provided|flag needs|invalid value|needs|takes no arguments|unknown (argument|flag)|cannot be combined|must be|want |is not an agent kind|not a tag id|is not an? |excludes|given twice|together)\b|^--`)

// fixFor returns the fix for a message: the first matching rule, otherwise
// the command's help for a message about the invocation, otherwise the
// doctor command, which checks the local setup behind most other failures.
func (a *App) fixFor(msg string) string {
	for _, r := range fixRules {
		if r.match.MatchString(msg) {
			return r.fix
		}
	}
	if a.cmd != "" && usageShape.MatchString(msg) {
		return fmt.Sprintf("run 'agent-tag %s -h' for the flags and an example", a.cmd)
	}
	return "run 'agent-tag doctor' to check the local setup, then try again"
}
