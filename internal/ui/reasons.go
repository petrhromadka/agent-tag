package ui

import (
	"strings"
	"unicode"
)

// Reason is a reason code with the words people read for it: a short title
// for a chip, a cell and a table row, and a sentence that says what it means
// and what to do. The code itself belongs in a tooltip or a detail panel and
// nowhere else: it is what the JSON, the logs and the documents say, so it
// stays findable there, and a person reading the screen is not asked to
// know it.
type Reason struct {
	Code  string
	Title string
	Text  string
}

// Reasons is the one table of reason codes. 'go generate ./internal/ui'
// writes it into the dashboard (reasons.js); the report and 'agent-tag top'
// call ReasonTitle and ReasonText. The codes come from internal/reconcile
// (the verdict, the inventory, egress, file and cloud reasons), the gateway
// (why a proof failed, why it answered itself), internal/enforce and the
// launch log; a test fails when a code of internal/reconcile has no row.
var Reasons = []Reason{
	// Why a claim to a tag is invalid (docs/reconcile.md).
	{"launcher-not-genuine", "Not a genuine launcher",
		"The process that claims this tag does not run a known agent-tag build: its image hash is not a vouched build and it has no valid signature of an accepted publisher. Anyone can write \"run --tag <id>\" on a command line, so this is what a fake launcher looks like. Treat it as impersonation until you can explain it."},
	{"unknown-tag", "Unknown tag",
		"The tag id is in no registry or store that was read, or it is signed by a key you do not trust. Check that the registry you verify against is the right one, or whether the agent belongs to someone else."},
	{"bad-signature", "Signature does not verify",
		"A signed tag on the command line is malformed or its signature does not check out. The tag was altered or made up."},
	{"expired", "Tag expired",
		"The tag was no longer valid when the process started. Issue a new tag, or stop using the old one."},
	{"not-yet-valid", "Tag not valid yet",
		"The process started before the tag became valid. Check the clock of the device and the issue time of the tag."},
	{"revoked", "Tag revoked",
		"The tag was revoked before this process started, so the owner no longer stands behind it. A revocation after the start is only a note."},
	{"binding-mismatch:host", "Wrong device",
		"The device that ran this process is not among the hosts the tag is bound to. The tag may have been copied to another machine."},
	{"binding-mismatch:user", "Wrong account",
		"The account that ran this process is not among the users the tag is bound to. Someone else used the tag."},
	{"binding-mismatch:exe", "Wrong program",
		"The image that was launched does not match the program the tag is bound to. This is what a stolen tag looks like when it is put on another binary."},
	{"binding-mismatch:mode", "Permission mode not allowed",
		"The agent was started with a flag that skips or lowers its permission prompts (bypass or auto-approve), and the tag's modes binding does not allow it. Issue the tag with --mode, or stop using the flag."},
	{"binding-mismatch:launch", "Launch mode not allowed",
		"The tag allows only certain launch modes (run, wrap or attach), and this process was started another way."},
	{"binding-mismatch:repo", "Wrong repository",
		"The commit is in a repository that the tag is not bound to."},
	{"binding-mismatch:requester", "Wrong requester",
		"The person who asked the cloud agent to do the work is not among the requesters the tag is bound to."},
	{"trailer-only", "Named in a trailer only",
		"The commit names a tagged agent in a trailer, under an author that is not the agent. Anyone can write a trailer, so it proves nothing."},

	// Why a proof at the gateway fails (docs/gateway.md).
	{"malformed", "Proof unreadable", "The proof fields are incomplete or cannot be read."},
	{"digest-mismatch", "Body does not match its digest", "The body does not match the digest the request signed."},
	{"stale", "Signature too old", "The signature is older than the gateway allows, or dated in the future."},
	{"revocations-stale", "Revocation list too old", "The owner revocation list is older than the gateway accepts."},
	{"launch-cert-invalid", "Launch certificate invalid", "The launch certificate does not verify, or is for another tag."},
	{"launch-cert-expired", "Launch certificate expired", "The launch certificate expired, often a long session whose renewal stopped."},
	{"delegation-invalid", "Delegation invalid", "The device delegation does not verify."},
	{"delegation-expired", "Delegation expired", "The device delegation expired."},
	{"delegation-revoked", "Delegation revoked", "The device delegation is revoked."},
	{"undelegated-device", "Device not delegated", "A device signed with no delegation that covers this tag and host."},
	{"signature-invalid", "Request signature invalid", "The request signature does not verify with the key of the launch."},
	{"replay", "Request replayed", "A captured request was sent again: its nonce was already used. A genuine launch signs each request only once."},
	{"nonce-cache-full", "Replay cache full", "The gateway cannot track nonces right now, so it refuses."},
	{"verifier-unavailable", "No trust data", "The gateway has no usable trust data, so it cannot decide."},

	// Why the gateway answered itself instead of forwarding (Agent-Tag-Deny-Reason).
	{"untagged", "No tag", "No proof was presented, and the gateway or the machine policy requires one."},
	{"policy-denied", "Denied by policy", "A deny rule matched, or no allow rule did."},
	{"quota-exceeded", "Quota used up", "A request or token quota was used up (HTTP 429; Retry-After says when to try again)."},
	{"no-route", "No such route", "The path is not one of the routes of the gateway."},
	{"body-too-large", "Body too large", "The request body is larger than --max-body."},
	{"body-unreadable", "Body unreadable", "The request body could not be read in full."},
	{"bad-path", "Path not allowed", "The path has a . or .. segment, or cannot be forwarded."},
	{"upstream-error", "Provider unreachable", "The gateway could not reach the model provider (HTTP 502)."},

	// Why an agent was stopped or flagged while it ran (docs/halt.md, docs/shared-signals.md).
	{"halted", "Halted", "An emergency halt order covers it: the person who halted wants it stopped, whatever its tag says."},
	{"ssf", "Shared Signals event", "A Shared Signals event revoked the tag or the session (docs/shared-signals.md)."},

	// The launch log.
	{"config", "Configuration gate", "The configuration gate refused the launch because the agent's configuration has findings."},

	// Reasons of an inventory finding.
	{"no-process", "No process seen", "The inventory lists the agent, and the telemetry shows no process of it."},
	{"agent-not-listed", "Not in the inventory", "The device has inventory profiles, and none of them is this agent and account."},
	{"device-not-in-inventory", "Device not in the inventory", "The inventory has no profile of the device at all."},
	{"tag-does-not-allow", "Tag does not allow it", "The agent runs with auto-approve, and its valid tag does not allow that."},

	// Reasons of an egress finding.
	{"no-verdict", "No verdict for the process", "The process is known and no agent verdict covers it."},
	{"process-not-in-telemetry", "Process not in the telemetry", "There is no process event for the process that made the connection."},
	{"device-has-no-accepted-agent", "No accepted agent on the device", "The device has no agent whose claim holds, so the connection cannot be attributed."},
	{"account-has-no-accepted-agent", "No accepted agent for the account", "The account has no agent whose claim holds, so the connection cannot be attributed."},
	{"client-not-in-telemetry", "Client not in the telemetry", "The client that made the connection is not in the process telemetry."},
	{"base-url-variable", "Base URL variable", "A base-URL variable on its command line points the agent at an API host that is not in the endpoint catalog."},
	{"model-api-path", "Model API path", "A request to a model API path went to a host that is not in the endpoint catalog."},

	// Reasons of a file finding: how the process relates to an agent or a package manager.
	{"lifecycle-ancestor", "Started by a package manager", "The process descends from a package manager that runs the install scripts of packages (npm install, pnpm add, ...)."},
	{"agent", "An agent", "The process is an agent: it reads a credential that is not its own, or writes the configuration of another agent."},
	{"agent-descendant", "Started by an agent", "The process is below an agent: a shell, a script or a tool the agent started."},
	{"other-process", "Another process", "The process is neither an agent nor started by one, or the telemetry does not show its ancestry."},
}

// Finding is a finding code with its words, like a Reason: a finding says
// what was found (a secret read, a launch nobody recorded), a reason says why
// a claim fails or why something was done.
type Finding struct {
	Code  string
	Title string
	Text  string
}

// Findings is the table of finding codes that the dashboard and the report show
// as a badge or a row title.
var Findings = []Finding{
	{"unsafe-mode", "Unsafe launch mode", "The agent was started with a flag that skips or lowers its permission prompts."},
	{"lifecycle-ancestor", "Started by a package script", "The process descends from a package manager that runs the install scripts of packages (npm install, pnpm add, ...)."},
	{"config-unapproved-at-launch", "Launched with unapproved configuration", "The agent's configuration holds artifacts (hooks, MCP servers, skills, rules) that are on no allow-list of a trusted owner."},
	{"config-findings", "Configuration findings", "The launch went ahead, and artifacts of the agent's configuration are on no allow-list of a trusted owner."},
	{"exposed-listener", "Listens beyond loopback", "A process of the agent listens on an address other machines can reach."},
	{"runner-untagged", "Model runner with no tag", "A local model runner is serving requests and no tagged agent stands behind it."},
	{"detached-agent", "Daemon with no launch", "The agent runs detached from any launcher: it was not started through agent-tag."},
	{"unknown-launch", "Launch nobody recorded", "The gateway saw a launch id that no launch log or telemetry knows: a valid proof from a process this endpoint never recorded starting."},
	{"tag-mismatch", "Tag of another agent", "The tool call names a tag other than the one the launch runs under."},
	{"host-mismatch", "Launched on another host", "The host in the launch certificate differs from the device the telemetry saw the launch on."},
	{"no-gateway-traffic", "No gateway traffic", "The launcher said it pointed its agent at a gateway, and no gateway record names the launch. The agent may bypass the gateway."},
	{"unaudited-session", "Session with no audit trail", "A verified agent ran and no action log records what it did."},
	{"secret-access", "Secret access", "A credential file was opened by an agent, or by a process below one or below a package manager's install script."},
	{"agent-config-written", "Agent configuration written", "A hooks, MCP, skills or rules file was written by a process that is not the agent."},
	{"cloud-agent-untagged", "Cloud agent with no tag", "A commit or session of a cloud agent that no tag stands behind."},
	{"cloud-agent-workflow-write", "Cloud agent changed a workflow", "A cloud agent wrote a CI workflow file."},
	{"inventoried-untagged", "In the inventory, untagged", "The inventory lists the agent and no tagged process of it was seen."},
	{"tagged-not-inventoried", "Tagged, not in the inventory", "A tagged agent runs on a device whose inventory does not list it."},
	{"auto-approve", "Runs with auto-approve", "The inventory says the agent runs without asking its user, and its tag does not allow that."},
	{"egress-unattributed", "AI traffic with no accepted agent", "Something talked to an AI endpoint and no valid tag stands behind it: an untagged process, a claim that fails, or (for a log without processes) a device or account that runs no verified agent."},
	{"egress-outside-scope", "AI host outside the tag's scope", "A verified agent reached an AI host that the hosts scope signed into its tag does not allow."},
	{"relay-candidate", "Possible relay to a model", "An agent is pointed at an API host that is in no catalog: a relay between the agent and its model provider, or a provider the catalog lacks."},
}

var findingIndex = func() map[string]Finding {
	m := make(map[string]Finding, len(Findings))
	for _, f := range Findings {
		m[f.Code] = f
	}
	return m
}()

// FindingTitle is the short words for a finding code; a code the table does
// not have reads as plain words, and "" as "".
func FindingTitle(code string) string {
	if f, ok := findingIndex[code]; ok {
		return f.Title
	}
	return humanize(code)
}

// FindingText is the sentence that says what a finding means; "" when the code
// is not in the table.
func FindingText(code string) string { return findingIndex[code].Text }

// VerdictWord is the words for a verdict word of internal/reconcile:
// "claim-invalid" is "Claim invalid". "none" and "" are the verdict of a
// request that failed before a proof was checked.
func VerdictWord(verdict string) string {
	switch verdict {
	case "claim-invalid":
		return "Claim invalid"
	case "untagged":
		return "Untagged"
	case "other-owner":
		return "Other owner"
	case "verified":
		return "Verified"
	case "", "none":
		return "No verdict"
	}
	return humanize(verdict)
}

var reasonIndex = func() map[string]Reason {
	m := make(map[string]Reason, len(Reasons))
	for _, r := range Reasons {
		m[r.Code] = r
	}
	return m
}()

// FindReason returns the row of a code. It knows the codes with a suffix as
// well: "ssf:session-revoked" is the Shared Signals row, and a binding code
// of a kind it does not list is the generic mismatch.
func FindReason(code string) (Reason, bool) {
	if r, ok := reasonIndex[code]; ok {
		return r, true
	}
	switch {
	case strings.HasPrefix(code, "ssf:"):
		return reasonIndex["ssf"], true
	case strings.HasPrefix(code, "config:"):
		return reasonIndex["config"], true
	case strings.HasPrefix(code, "binding-mismatch"):
		return Reason{Code: code, Title: "Does not match its tag",
			Text: "The tag is bound to something this process does not match."}, true
	}
	return Reason{}, false
}

// ReasonTitle is the short words for a reason code, for a chip, a cell or a
// row. A code the table does not have reads as plain words (the code with
// its hyphens taken out), never as the code; an empty code gives "".
func ReasonTitle(code string) string {
	if code == "" || strings.ContainsAny(code, " \t") {
		return code // nothing, or a sentence (the cause of a refused launch) and not a code
	}
	if strings.HasPrefix(code, "ssf:") {
		return "Shared Signals: " + strings.ToLower(humanize(strings.TrimPrefix(code, "ssf:")))
	}
	if strings.HasPrefix(code, "config:") {
		return reasonIndex["config"].Title
	}
	if r, ok := FindReason(code); ok {
		return r.Title
	}
	return humanize(code)
}

// ReasonText is the sentence that says what a reason means; "" when the code
// is not in the table.
func ReasonText(code string) string {
	if r, ok := FindReason(code); ok {
		return r.Text
	}
	return ""
}

// humanize turns a code into words: "device-not-listed" is "Device not listed".
func humanize(code string) string {
	s := strings.NewReplacer("-", " ", "_", " ", ":", ": ").Replace(code)
	s = strings.Join(strings.Fields(s), " ")
	for i, r := range s {
		return string(unicode.ToUpper(r)) + s[i+len(string(r)):]
	}
	return s
}
