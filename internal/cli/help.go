package cli

import (
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"
)

// cmdDoc is the help text of one command: what 'agent-tag <command> -h',
// 'agent-tag help <command>', the shell completions and the man pages are
// generated from. Every command that parses flags has exactly one entry, in
// the order of the command list; a test keeps it that way.
type cmdDoc struct {
	Name    string   // "keygen", "device init"
	Args    string   // synopsis after the name, "" for just [flags]
	Summary string   // one line, as in the command list
	Long    string   // optional paragraphs after the summary, wrapped by the caller
	Example string   // one runnable command line
	Sub     []string // subcommands, for completion
	Pos     string   // what the positional argument is, for completion: agents, shells, commands, file, tag
}

// docs lists the commands in the order of the command list.
var docs = []cmdDoc{
	{Name: "init", Summary: "first-run setup: owner, key, trust, first tag, agent hooks",
		Long:    `Walks through the first run in five steps: the owner name, an owner key (created with owner-only permissions, or the one you have), trust for that key, a first tag for this account on this host, and, for the agent products it finds, the hook configuration that tags their sessions. Each step says in one line what it does. It asks questions in a terminal; with --yes it takes the flags and defaults, which is what scripts and CI want. Running it again changes nothing that is already set up.`,
		Example: `agent-tag init --owner "Platform team" --yes`},
	{Name: "keygen", Summary: "create an owner key pair",
		Long:    `Creates the Ed25519 key pair that signs your tags and trusts its public key on this machine. The private key is written readable by you only. Share the public key so others can verify your tags. With --approver it creates an approver key instead, the key of a person who approves tool calls and routes that a require_approval rule holds ('agent-tag approve'); it cannot sign a tag.`,
		Example: "agent-tag keygen"},
	{Name: "issue", Summary: "sign a tag for an agent",
		Long:    `Signs a tag: a statement that this agent belongs to this owner, for this purpose, until a date, optionally only on these hosts, accounts and executables. The signed tag goes to standard output and into the tag store.`,
		Example: `agent-tag issue --owner "Platform team" --agent release-bot --kind claude-code --ttl 90d`},
	{Name: "verify", Args: "<tag>", Summary: "check a tag: signature, expiry, host, revocation", Pos: "tag",
		Long:    `Checks a tag: signature, expiry, host restriction, revocation and, with --exe, the executable bindings. Exits 0 when the tag is valid and 1 when it is not. With --chain (or a receipt as the argument) it checks a delegation chain instead: every receipt under the tag must narrow its parent, end no later than it, keep the same principal, stay within its depth limit and not be revoked, and the failure names the hop and the rule.`,
		Example: "agent-tag verify agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"},
	{Name: "revoke", Args: "<tag id>...", Summary: "revoke a tag, a device delegation or a delegation receipt you issued", Pos: "tag",
		Long:    `Adds tags, device delegations and delegation receipts to your signed revocation list. From then on 'verify' and 'run' refuse them on every machine that has the new list; publish it with 'agent-tag publish'.`,
		Example: `agent-tag revoke agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --reason "agent retired"`},
	{Name: "run", Args: "--tag <id|file|token> [flags] -- <command> [args...]", Summary: "verify a tag, then launch an agent command under it", Pos: "file",
		Example: "agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude"},
	{Name: "wrap", Args: "[--tag <id|file|token>] [flags] [--] <agent binary> [args...]", Summary: "the same for an agent product's process wrapper setting", Pos: "file",
		Example: "agent-tag wrap --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude"},
	{Name: "attach", Summary: "bind a tag to a running agent, from the agent's own hook",
		Example: "agent-tag attach --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --agent claude-code"},
	{Name: "hook", Args: "<pre|post> [--agent <kind>] [--record-args]", Summary: "record an agent's tool call in the action log, from its tool hooks",
		Long:    `Run from an agent's PreToolUse and PostToolUse hooks (or the vendor's equivalents; 'agent-tag integrate <agent> --audit' prints the configuration). Reads the hook input on stdin and appends one record per tool call to the action log (actions.jsonl, next to the launch log): the tag, the launch and the session it belongs to, the tool, a SHA-256 digest of the arguments and a short summary (the command's first word, the file path, the web host, the MCP server and tool). The arguments appear in clear only with --record-args. Without a hook policy it never blocks a tool call, writes nothing to stdout and always exits 0. With a require_approval rule in enforce mode (hook-policy.json, docs/approvals.md) it refuses a gated call that has no valid approval: it writes the message and the 'agent-tag approve' command to stderr and exits 2, which the agents with a documented blocking exit status treat as a block.`,
		Example: "agent-tag hook pre --agent claude-code"},
	{Name: "audit", Args: "verify|seal|import|export [flags]", Summary: "check the hash chain and signed checkpoints of the logs; import OpenTelemetry tool events; export the logs as SIEM events",
		Sub: []string{"verify", "seal", "import", "export"}, Example: "agent-tag audit verify"},
	{Name: "audit export", Args: "--format ocsf|cef|leef [flags]", Summary: "write the launch, action and gateway logs and the approvals as OCSF 1.10, CEF or LEEF events",
		Long:    `Reads the launch log, the action log, a gateway log and the approvals directory and writes one SIEM event for each verdict, finding, enforcement record, tool call, approval and gateway decision, ordered by time: OCSF 1.10 as JSON lines (Detection Finding 2004, Process Activity 1007, File System Activity 1001 and API Activity 6003, with the ai_agent, ai_capability and ai_status objects where the schema has them), or CEF or LEEF 2.0, one line each, for a syslog or file input. Each event carries the tag id, the launch id, the owner and the MITRE ATLAS and OWASP ids. Text from an agent is cleaned and cut before it is written. The logs are only read; 'audit verify' checks their chain. docs/siem-formats.md has the mapping of every field.`,
		Example: "agent-tag audit export --format ocsf --since 2026-12-01T00:00:00Z --out events.ndjson"},
	{Name: "audit import", Args: "otel:<file> [flags]", Summary: "append the tool calls of an agent's OTLP JSON log file to the action log", Pos: "file",
		Long:    `Reads a file of OTLP JSON log records (one export request per line, what the OpenTelemetry Collector's file exporter writes) from an agent that exports OpenTelemetry events: Claude Code (claude_code.tool_decision, tool_result and user_prompt) and Codex (codex.tool_decision, tool_result and user_prompt). Each decision becomes a pre record and each result a post record of the action log, marked source otel, with the tag and launch ids the agent's resource attributes carry (agent_tag.id, agent_tag.launch_id, gen_ai.agent.id) and the agent's session id. Prompt text, tool arguments, tool output and error messages are never copied, redacted or not. Importing the same file twice adds nothing.`,
		Example: "agent-tag audit import otel:claude-logs.jsonl"},
	{Name: "audit verify", Args: "[<log>...] [flags]", Summary: "report the first broken link, a missing tail and a wrong signer in a log", Pos: "file",
		Long:    `Checks the hash chain of each log (every record names the SHA-256 of the line before it, and the chain runs through the rotated files next to the log) and its signed checkpoints (checkpoints/<log file> next to it): editing, deleting, reordering and cutting off records are each reported with the record number, and so is a checkpoint signed by a key you do not trust. Records written before version 42 have no chain: the log reads as unchained, which is not an error. Without arguments it checks the launch log and the action log of this account. Exit 1 when any log has a break.`,
		Example: "agent-tag audit verify gateway.jsonl --signer 5f2a9c41d07be3a815c0b1d2e3f4a5b6"},
	{Name: "audit seal", Args: "[<log>...] [flags]", Summary: "write a signed checkpoint of the launch and action log now", Pos: "file",
		Long:    `Writes a checkpoint now, so that the records written so far are attested without waiting for the next one (every 100 records or 5 minutes). Run it from a timer, or when an agent session ends. A gateway keeps its chain in memory and writes its own checkpoints; seal refuses its log.`,
		Example: "agent-tag audit seal"},
	{Name: "evidence", Args: "export|verify [flags]", Summary: "write and check a signed evidence bundle of the logs, the reconcile output and the tags",
		Sub: []string{"export", "verify"}, Example: "agent-tag evidence verify ./bundle"},
	{Name: "evidence export", Summary: "write the logs of a time window, their checkpoints, the reconcile output, the tags used and the keys, with a signed manifest",
		Long:    `Writes a bundle into a new directory: logs/ (the records of the window, a contiguous run of each chain), checkpoints/, reconcile/ (the reconcile report of those records), tags/ and trust/ (the tags the records name and the keys that verify them), revocations/, and manifest.json, which lists every file with its SHA-256 and is signed with this machine's device key (or the owner key). A log whose chain does not verify is refused unless --allow-broken is given. --format ocsf, cef or leef adds events/ with the SIEM events of the window ('audit export' writes the same). The bundle is for an auditor or a ticket; it holds what the logs hold (with --record-args the action log holds arguments in clear).`,
		Example: "agent-tag evidence export --since 2026-12-01T00:00:00Z --until 2026-12-02T00:00:00Z --out ./bundle"},
	{Name: "evidence verify", Args: "<bundle directory> [flags]", Summary: "check a bundle offline: the signature, every file's digest and every log's chain", Pos: "file",
		Long:    `Checks a bundle with nothing but the bundle, on any machine and any account: the manifest's signature, that the files are exactly those the manifest lists with the digests it lists (one changed byte fails), and the chain and checkpoints of every log. Without --signer the signer is only what the bundle says it is; give the fingerprint you expect (the exporting machine's 'agent-tag device show') to rule out a bundle somebody else re-signed. Exit 1 when it does not verify.`,
		Example: "agent-tag evidence verify ./bundle --signer 5f2a9c41d07be3a815c0b1d2e3f4a5b6"},
	{Name: "approve", Args: "<request id|request file> [--ttl 10m] [--once]", Summary: "sign a short-lived human approval for a tool call or gateway route that a rule holds", Pos: "file",
		Long:    `A require_approval rule of the hook policy (or of the gateway policy) refuses a call until a person with an approver key approves it. The refusal names the request id (apr_...) and this command. It shows what is gated, asks to confirm, and signs an approval over the request's digest with your approver key (the one 'agent-tag keygen --approver' made): good for --ttl (default 10 minutes, at most 24 hours), for repeated use or with --once for one use. The agent's retry of the same call then passes. An approval covers that call only: another command, another path or another tag is another request. --list shows the pending requests, --install stores an approval signed on another machine. Keep the approver key where the agent cannot read it.`,
		Example: "agent-tag approve apr_9f2c41d07be3a815 --ttl 10m --once"},
	{Name: "halt", Args: "[--owner <key id>] [--reason <text>] [--machine] | --clear | --status", Summary: "emergency stop: refuse every tool call, launch and gateway request until cleared",
		Long:    `Signs a halt order with your owner key and stores it (your store, or with --machine the machine policy directory, which an agent running as you cannot remove). While it is in force the hook refuses every tool call (exit 2, decision denied:halt), 'run' and 'wrap' refuse to start an agent (exit 125), the gateway answers 503 with the reason halted, and 'watch --enforce=stop' ends the tagged agents that run. --owner halts only the agents whose tag was issued by that owner key. An order that is there but cannot be verified halts every agent. --clear removes the order; --status shows what is in force.`,
		Example: "agent-tag halt --reason \"leaked API key, investigating\""},
	{Name: "pdp", Args: "serve [flags]", Summary: "serve an AuthZEN 1.0 policy decision point that answers from agent-tag's own policies",
		Sub: []string{"serve"}, Example: "agent-tag pdp serve --listen 127.0.0.1:8181"},
	{Name: "pdp serve", Summary: "answer AuthZEN evaluations about a tag from its scope, the hook deny rules and the gateway policy",
		Long:    `Serves the AuthZEN Authorization API 1.0 (POST /access/v1/evaluation and /access/v1/evaluations, GET /.well-known/authzen-configuration) so that LiteLLM, Envoy, an MCP gateway or another agent-tag hook or gateway can ask whether an agent may do something. The subject is the agent (type agent, id the tag id); the action is tool.call, http.request or agent.launch. The answer checks the tag's signature, expiry, revocation and status, an emergency halt, the tool scope of the tag and of its delegation receipt, the deny rules of the hook policy and, with --gateway-policy, the rules of a gateway policy file. The tag is read from this machine's store, or from subject.properties.token. The PDP decides; the PEP enforces, in its own report or enforce mode. A listener that is not loopback needs --token-env. docs/authzen.md has the mapping.`,
		Example: "agent-tag pdp serve --listen 0.0.0.0:8181 --token-env PDP_BEARER --tls-cert pdp.pem --tls-key pdp.key"},
	{Name: "integrate", Args: "<agent> --tag <id> [flags]", Summary: "print the hook and wrapper configuration for an agent", Pos: "agents",
		Example: "agent-tag integrate claude-code --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"},
	{Name: "managed", Args: "generate|verify [flags]", Summary: "generate and verify the administrator-owned settings files of Claude Code and Codex",
		Sub:     []string{"generate", "verify"},
		Long:    `A user can remove most hooks that are not managed (docs/limits.md). The vendors' administrator-owned files are the one place a user cannot: Claude Code's managed-settings.json and Codex's requirements.toml (and, on macOS, its configuration profile). 'managed generate' writes the file that runs 'agent-tag attach' and 'agent-tag hook', forbids the permission bypass mode of the catalog and makes the agent ignore user and project hooks; 'managed verify' reads the deployed files and reports managed-missing, managed-weaker (a hook or the bypass ban is gone) and managed-drift (not the file you signed). agent-tag writes files only: your MDM or configuration management deploys them.`,
		Example: "agent-tag managed verify"},
	{Name: "managed generate", Args: "--agent <kind> [flags]", Summary: "write the managed settings file of an agent: hooks, no bypass mode, no user hooks",
		Long:    `Writes the administrator-owned settings file of an agent for an operating system, and for Codex on macOS also the configuration profile (.mobileconfig, key requirements_toml_base64). The file runs 'agent-tag attach' on SessionStart and 'agent-tag hook' on every tool event, sets the vendor's switch against the permission bypass mode (Claude Code permissions.disableBypassPermissionsMode, Codex allowed_sandbox_modes without danger-full-access) and makes the agent ignore user and project hooks (allowManagedHooksOnly, allow_managed_hooks_only). Without --out the files are printed; with --out they are written below that directory in the layout of the target machine. The SHA-256 of the settings file is recorded in your signed allow-list as an entry of kind managed, and 'agent-tag publish' carries it to the machines that run 'managed verify'. The format follows the vendors' documentation and has not been tested against a live installation.`,
		Example: "agent-tag managed generate --agent codex --os linux --out managed/"},
	{Name: "managed verify", Summary: "check the deployed managed settings: missing, weaker than generated, or not the file you signed",
		Long:    `Reads the deployed managed settings and reports, for each agent, ok, managed-missing (no file), managed-weaker (the attach or tool hook is gone, the bypass mode is allowed, or user and project hooks run) or managed-drift (the file is as strong as it must be but is not the one you signed; the signed digest comes from the allow-lists of the keys this machine trusts and the registries it pulled). A digest from a key this machine does not trust is refused. Without --root it reads this machine's files for the agents that are installed. Exits 1 when anything is not ok.`,
		Example: "agent-tag managed verify --root managed/ --os linux"},
	{Name: "catalog", Args: "[list|search <term>...|show <kind>] [flags]", Summary: "list and search the AI agents agent-tag knows, and how each can be attached",
		Long:    `Lists the agents of the built-in catalog with their process names, install paths and model hosts, and says per agent whether its hook can be enforced or bypassed. 'search' needs every term to match, 'show' prints everything the catalog knows about one agent.`,
		Example: "agent-tag catalog show goose"},
	{Name: "list", Summary: "show running tagged agents, known tags with --tags, revoked ids with --revoked",
		Long:    `Shows the tagged agents that run now, each with its launcher process checked. --tags lists the tags you issued and their status, --revoked the revoked ids.`,
		Example: "agent-tag list --tags"},
	{Name: "scan", Summary: "verify the agents running on this machine, from its process table",
		Example: "agent-tag scan"},
	{Name: "inventory", Args: "[baseline|diff] [flags]", Summary: "list the MCP servers, skills, hooks and rules files of the agents on this machine, with hashes and drift",
		Sub:     []string{"baseline", "diff"},
		Long:    `Lists what each AI agent here is configured with, for your account (or every account with --all-users) and for a project directory: the MCP servers it starts (with the SHA-256 of the executable the command resolves to), its skills (a hash over the directory), its hooks (and whether agent-tag's own attach hook is there, and whether a hook from the project runs before it) and its rules files (a hash of the file). Where each agent keeps these files comes from the catalog, from the vendors' documentation. Every artifact not on a trusted allow-list is a finding, and a hook a project defines gets its own. 'inventory baseline' saves the current inventory, 'inventory diff' lists what is new, changed or removed since. Nothing is executed or sent anywhere.`,
		Example: "agent-tag inventory --project ."},
	{Name: "inventory baseline", Summary: "save the current inventory as the baseline that 'inventory diff' compares with",
		Example: "agent-tag inventory baseline"},
	{Name: "inventory diff", Summary: "list the artifacts that are new, changed or removed since the baseline",
		Example: "agent-tag inventory diff --fail"},
	{Name: "allow", Args: "<mcp|skill|hook|rules> <hash or name>... [flags]", Summary: "sign an allow-list of the MCP servers, skills, hooks and rules files you approve",
		Long:    `Adds entries to your signed allow-list: an artifact kind and the hash that 'agent-tag inventory' shows (it approves exactly that artifact) or a name (it approves every artifact of that kind with that name, whatever it contains). --current approves everything the inventory finds now. The list is signed with your owner key, and 'agent-tag publish' carries it in your registry; machines that trust your key and pull the registry then stop flagging what you approved. A list signed by a key a machine does not trust approves nothing there.`,
		Example: "agent-tag allow mcp sha256:3f2a9c1d7e4b5a60c8d1e2f3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7"},
	{Name: "watch", Summary: "scan every interval and log agents that appear, change or stop; --enforce acts on revoked ones",
		Example: "agent-tag watch --interval 30s --enforce=stop --grace 10s"},
	{Name: "enforce", Summary: "check the running agents against the current revocations once, and optionally end the ones that fail",
		Long:    `Re-verifies every running tagged agent against the revocations, registries and expiry this machine has now. An agent whose tag was revoked, expired, is not yet valid or fails a binding is reported and appended to the launch log as an 'enforced' record. Nothing is stopped unless --stop is given (or the machine policy says enforce: stop): then the agent and the processes it started get SIGTERM and, after --grace, SIGKILL (Windows: TerminateProcess). Untagged agents are never touched unless the machine policy says untagged: stop. 'agent-tag watch --enforce' does the same every interval.`,
		Example: "agent-tag enforce --stop --grace 5s"},
	{Name: "top", Summary: "live full-screen view of the agents on this machine and their verdicts",
		Long:    `Shows the agents of 'agent-tag scan' live: verdict (mine, other trusted owner, claim that does not hold, untagged), owner, purpose, tag id, pid and uptime, with sort, filter, search and a detail pane. Tab 2 shows the launch log and, with --gateway-log, the gateway view. Press ? for the keys. Without a terminal, or with --once, it prints one plain table (--json: the report of scan --json); colors follow --theme, then $AGENT_TAG_THEME, then NO_COLOR. Run it as root or administrator to see other accounts' agents.`,
		Example: "agent-tag top --theme mono --interval 5s"},
	{Name: "trust", Args: "<public key file>", Summary: "trust another owner's public key, or an org key with --org", Pos: "file",
		Long:    `Trusts a public key: tags it signed then verify on this machine. With --org the key may sign trust bundles instead; with --approver it is an approver key: its approvals of held tool calls and routes count on this machine.`,
		Example: "agent-tag trust colleague.pub"},
	{Name: "publish", Summary: "write your public key, tags and revocations as a registry",
		Long:    `Writes a static, signed registry (your public key, tags, revocations and launcher hashes) into a directory that any web server, file share or git checkout can serve. No server software is needed.`,
		Example: "agent-tag publish --to ./registry"},
	{Name: "pull", Args: "<registry or bundle URL or file>...", Summary: "fetch and verify registries and trust bundles", Pos: "file",
		Long:    `Fetches registries and trust bundles from URLs, directories or files, checks their signatures, sequence numbers and expiry, and caches them for 'verify' and 'run'.`,
		Example: "agent-tag pull https://example.com/agent-tag/"},
	{Name: "bundle", Summary: "sign an org trust bundle: owner keys to trust, registries to pull",
		Long:    `Signs an org trust bundle: the owner keys that machines should trust and the registries they should pull. Machines that trust your org key then follow the bundle. --approver (repeatable) adds approver public keys, whose approvals those machines accept.`,
		Example: "agent-tag bundle --name acme --owner alice.pub --registry https://example.com/alice/ --out bundle.jws"},
	{Name: "device", Summary: "create this device's key and install delegations for it",
		Sub:     []string{"init", "install", "show"},
		Long:    `A device key lets a machine sign model API requests for 'run --proxy' under a delegation from the tag's owner. Without a subcommand this shows the device key and its delegations.`,
		Example: "agent-tag device show"},
	{Name: "device init", Summary: "create this device's key, which an owner delegates to",
		Example: "agent-tag device init"},
	{Name: "device show", Summary: "show this device's key and its installed delegations",
		Example: "agent-tag device show"},
	{Name: "device install", Args: "<delegation file>", Summary: "install a delegation an owner made for this device", Pos: "file",
		Example: "agent-tag device install delegation.jws"},
	{Name: "delegate", Summary: "let a device key certify launches of your tags (for run --proxy)",
		Example: "agent-tag delegate --device laptop.pub --host laptop.example.com"},
	{Name: "receipt", Args: "issue|list|export|import [flags]", Summary: "sign, list, export and import delegation receipts that narrow a tag for a sub-agent",
		Sub:     []string{"issue", "list", "export", "import"},
		Long:    `A delegation receipt lets the owner of a tag give a sub-agent part of the tag's authority. It names the sub-agent, can only narrow the parent's purposes, routes and hosts, ends no later than the parent and keeps the owner as the principal, so a chain of receipts under one tag gets narrower with every step. 'verify --chain' checks a chain and 'run --receipt' launches a sub-agent under one.`,
		Example: "agent-tag receipt list"},
	{Name: "receipt issue", Summary: "sign a receipt that narrows a tag or a receipt for a sub-agent",
		Long:    `Signs a delegation receipt under --parent, a tag or another receipt, for the sub-agent --agent. What you leave out you inherit: without --route the sub-agent may use the parent's routes, without --ttl it lives as long as the parent (at most 24 hours). Anything the parent does not cover is refused: a purpose, route or host outside it, a lifetime past its end, a depth limit above its own. The receipt is signed with the owner key of the tag, stored with the tags and printed on standard output. Revoke it with 'agent-tag revoke <receipt id>'.`,
		Example: "agent-tag receipt issue --parent agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --agent reviewer --route /anthropic/ --ttl 2h"},
	{Name: "receipt list", Summary: "list the receipts in the store and what each chain is worth now",
		Example: "agent-tag receipt list --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"},
	{Name: "receipt export", Args: "<receipt>", Summary: "write a chain (the tag, then the receipts) to a file another machine can import", Pos: "file",
		Example: "agent-tag receipt export agr_56475aa75463474c0285df5dbf2bcab7_2f1be63540f7edc3 --out chain.txt"},
	{Name: "receipt import", Args: "<chain file>", Summary: "store the tag and receipts of a chain file", Pos: "file",
		Example: "agent-tag receipt import chain.txt"},
	{Name: "gateway", Summary: "verify signed model API requests and forward them (observe or require)",
		Example: "agent-tag gateway --listen 127.0.0.1:8443 --mode observe"},
	{Name: "reconcile", Summary: "verify the agent launches in EDR process telemetry; --from and --push reach EDR and SIEM APIs",
		Example: "agent-tag reconcile --input sysmon:events.jsonl"},
	{Name: "forward", Args: "--to <target> [--once] [flags]", Summary: "send the launch, action and gateway logs to Splunk HEC, Sentinel, syslog or an OTLP endpoint, resuming from a cursor",
		Long:    `Follows the launch log, the action log and, with --gateway-log, a gateway log, and sends each record as a SIEM event to an event target of the connector configuration (connectors.json, docs/connectors.md): splunk-hec, sentinel-logs (Azure Monitor Logs Ingestion API), syslog (RFC 5424 over UDP, TCP or TLS, with CEF, LEEF or OCSF payloads) or otlp-http. The cursor (the file, the byte offset, the record's seq and its hash, per log and per target) is written after each batch the target accepted, so a restart or a kill resumes at the first record it did not accept; --once sends what is new and exits, for cron. The chain is checked on the way: a record whose prev does not match, a gap, or a log that no longer holds the line the cursor stands after is a chain break, which is reported and stops the forward until you have looked at it ('agent-tag audit verify') and pass --accept-break. Secrets come from the environment or a file. Without --once it follows the logs until stopped; 'agent-tag doctor' reports each sink's last success and how far behind it is.`,
		Example: "agent-tag forward --to splunk --once"},
	{Name: "sentinel", Args: "dcr [flags]", Summary: "write the Azure template for the table the Sentinel logs target sends to",
		Sub: []string{"dcr"}, Example: "agent-tag sentinel dcr"},
	{Name: "sentinel dcr", Summary: "write the ARM template for the table AgentTag_CL, a data collection endpoint and a data collection rule",
		Long:    `Writes an Azure Resource Manager template that creates the custom table AgentTag_CL in an existing Log Analytics workspace (with the columns of an agent-tag event, among them the columns of the verdict lookup: device, pid, start, verdict, reason, tag_id, owner, agent, purpose, mine), a data collection endpoint and a data collection rule with the stream Custom-AgentTag_CL, and, when you give the app registration's object id as principalId, the role Monitoring Metrics Publisher on the rule. Its outputs, endpoint and dcr_id, are what the sentinel-logs target takes. Deploy it with 'az deployment group create' or the portal; docs/connectors/microsoft.md has the steps.`,
		Example: "agent-tag sentinel dcr --out agent-tag-dcr.json"},
	{Name: "rules", Summary: "write the detection content that goes with the event targets: the Splunk add-on",
		Long:    `With --format splunk writes the directory TA-agent-tag, a minimal Splunk add-on for the sourcetypes the splunk-hec target writes (agent-tag:verdict, finding, enforcement, action, approval and gateway): JSON field extraction, field aliases and calculated fields for the CIM Alerts data model, an eventtype that selects the events that are alerts and the tag alert on it. Copy it to $SPLUNK_HOME/etc/apps/ and restart.`,
		Example: "agent-tag rules --format splunk --out ./splunk-apps"},
	{Name: "export", Args: "passport|sig-agent-card|verify [flags]", Summary: "render a tag as an Agent Passport claim set or a Signature Agent Card, or verify a passport",
		Sub: []string{"passport", "sig-agent-card", "verify"}, Example: "agent-tag export verify passport.json"},
	{Name: "export passport", Args: "<tag> --issuer <url> --controller <origin> --model <vendor/model> [flags]", Summary: "render a tag, and optionally one launch of it, as an Agent Passport claim set", Pos: "tag",
		Example: "agent-tag export passport agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --issuer https://issuer.example.com --controller https://example.com --model anthropic/claude-sonnet-5-5"},
	{Name: "export sig-agent-card", Args: "<tag> --client-id <url> [flags]", Summary: "render a tag as a Signature Agent Card that is also an MCP Client ID Metadata Document", Pos: "tag",
		Long:    `Writes the JSON a signature agent publishes at its client_id URL (draft-meunier-webbotauth-registry-04): client_id, client_name, a jwks_uri that points at the key directory 'agent-tag publish' writes, and the web_bot_auth object. The same file is a valid Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03), the client identity MCP 2026-07-28 prefers over dynamic registration. It carries no secret and no key: the keys are the ones in the key directory. Every web_bot_auth member is the owner's claim; nothing checks it.`,
		Example: "agent-tag export sig-agent-card agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --client-id https://agents.example.com/bot --out sig-agent-card.json"},
	{Name: "export verify", Args: "<passport> [flags]", Summary: "verify a passport or claim set offline against this machine's trust", Pos: "file",
		Example: "agent-tag export verify passport.json"},
	{Name: "card", Args: "sign|verify [flags]", Summary: "sign an A2A Agent Card with the owner key, or verify its signatures offline",
		Sub: []string{"sign", "verify"}, Example: "agent-tag card verify agent-card.json"},
	{Name: "card sign", Args: "<tag> --card <agent-card.json> [flags]", Summary: "add a detached JWS signature of the owner key to an A2A Agent Card", Pos: "tag",
		Long:    `Signs an A2A v1.0 Agent Card the way the specification (section 8.4) and its reference library do: the card without its signatures member, in RFC 8785 canonical form, signed with the owner key (EdDSA), the key named in kid by its RFC 7638 thumbprint, the one the key directory lists. The signature goes into the card's signatures array and the rest of the file is left as it was written. The card must say who the tag says: its name is the tag's agent and its provider.organization the tag's owner.`,
		Example: "agent-tag card sign agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --card agent-card.json"},
	{Name: "card verify", Args: "<agent-card.json> [flags]", Summary: "verify the signatures of an A2A Agent Card offline against this machine's trust", Pos: "file",
		Long:    `Checks every signature of a card against the keys this machine trusts. A signature counts only when its kid names one of them: the jku in the signature header is shown and never fetched, because whoever forges a card also controls what its jku serves. Then it checks that a valid, unrevoked tag of the signing key has the card's name as its agent and the card's provider.organization as its owner. Exits 0 when the card is valid and 1 when it is not.`,
		Example: "agent-tag card verify agent-card.json"},
	{Name: "token", Args: "verify [flags]", Summary: "verify an agent identity token (JWT-SVID, Entra, ID-JAG, Txn-Token) offline against a key file",
		Sub: []string{"verify"}, Example: "agent-tag token verify svid.jwt --keys bundle.json"},
	{Name: "token verify", Args: "<token|file> --keys <jwks|spiffe-bundle> [flags]", Summary: "check an identity token that another system issued for an agent and print its normalised claims", Pos: "file",
		Long:    `Checks a JWS compact token against a key file you provide, with no network: the signature (EdDSA, ES256, ES384, ES512, RS256, RS384, RS512, PS256, PS384, PS512, from a JWKS or a SPIFFE bundle's JWT authorities), then its lifetime, audience, issuer and the claims its profile needs. The alg is checked against a strict allow-list per profile; "none" and the HMAC algorithms are refused, so a token that swaps its alg for HS256 and signs with the public key fails with its own reason. A key set of more than one key needs a kid. Profiles: jwt-svid (SPIFFE JWT-SVID), entra-agent (Microsoft Entra agent token: xms_act_fct contains 11, blueprint xms_par_app_azp, tenant tid), aws-sts (AWS STS GetWebIdentityToken), id-jag (draft-ietf-oauth-identity-assertion-authz-grant-06: client_id, resource, scope) and txn-token (draft-ietf-oauth-transaction-tokens-11: txn, scope, req_wl, tctx). auto reads which one the token says it is; name the profile when a policy expects one kind. With --tag it also compares the token with the tag's spiffe_id or entra_agent_id link: verified, mismatch or claimed. Exits 0 when the token is valid and 1 when it is not.`,
		Example: "agent-tag token verify svid.jwt --keys bundle.json --aud https://gateway.example"},
	{Name: "ssf", Args: "serve|receive|emit|flush|status|clear|verify|jwks [flags]", Summary: "send and receive Shared Signals (CAEP and RISC events in Security Event Tokens)",
		Sub: []string{"serve", "receive", "emit", "flush", "status", "clear", "verify", "jwks"}, Example: "agent-tag ssf status"},
	{Name: "ssf serve", Summary: "serve the transmitter's poll endpoint (RFC 8936), its metadata and its keys on loopback",
		Long:    `Serves what a receiver that polls needs: POST /ssf/poll/<receiver> (RFC 8936: maxEvents, ack, setErrs; a bearer token per receiver from the configuration), the transmitter configuration metadata at /.well-known/ssf-configuration and the signing keys at /.well-known/ssf-jwks.json. The SETs it serves are the ones 'revoke' and 'watch --enforce' queued for the receivers whose delivery is poll; an acknowledged SET leaves the queue. It listens on the loopback interface only: terminate TLS in front of it to serve a network. The answer to a poll is always immediate (returnImmediately is not waited on).`,
		Example: "agent-tag ssf serve --listen 127.0.0.1:8936"},
	{Name: "ssf receive", Summary: "take in Security Event Tokens from a directory, a push endpoint or a poll, and keep the ones that revoke",
		Long:    `Verifies each SET against the keys of the transmitters in the receiver section of ssf.json (files, never fetched): the issuer must be one you trust, the signature must verify with its key and an algorithm you allow (none and HMAC never), the audience must be yours, the claims must follow SSF (typ secevent+jwt, no exp, no sub, a sub_id, one event), the iat must be recent and the jti new (a replay is refused). A SET that revokes (CAEP session-revoked, credential-change with change_type revoke, RISC credential-compromise; with wise in the configuration also WISE credential-revoked and workload-disabled) is kept, and 'watch --enforce' and the gateway read it on their next pass: the agents whose tag id, Entra agent id or SPIFFE ID link the subject names are reported or, with --enforce=stop, stopped. Every SET, kept or not, is recorded in the launch log (ssf-receive).`,
		Example: "agent-tag ssf receive --dir /var/spool/ssf/inbox --once"},
	{Name: "ssf emit", Args: "<tag id> --kind <kind> [flags]", Summary: "send the Security Event Tokens of an occurrence to every configured receiver", Pos: "tag",
		Long:    `Makes and sends the SETs that 'revoke' and 'watch --enforce' send by themselves, for a tag you name: to test a receiver, or to tell it about something agent-tag did not see. --kind revoke sends CAEP credential-change (change_type revoke), or RISC credential-compromise when --reason says the credential was compromised; expiry, stop and verdict-change send CAEP session-revoked. One SET goes to each receiver of the transmitter section, signed with the owner key (EdDSA) or the RSA key (RS256), pushed through the ssf-push connector target, queued for polling or written as a file; each is recorded in the launch log (ssf-emit). Exits 1 when a delivery failed; the SET is kept and 'ssf flush' sends it again.`,
		Example: `agent-tag ssf emit agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --kind revoke --reason "agent retired"`},
	{Name: "ssf flush", Summary: "send again the SETs that a push could not deliver",
		Long:    `A push that failed (the receiver was down or answered 5xx for every attempt) leaves its SET in the receiver's queue. flush pushes each again, with the same jti, and removes the ones the receiver accepts. Exits 1 when one still fails.`,
		Example: "agent-tag ssf flush"},
	{Name: "ssf status", Summary: "show the Shared Signals configuration, what waits for receivers and the revocations received",
		Example: "agent-tag ssf status --json"},
	{Name: "ssf clear", Args: "<jti>|--all", Summary: "remove a received revocation (or all of them)",
		Long:    `A received SET stays in force until you remove it: a credential revocation (a tag revoked at its owner) holds whenever the agent started, and a session revocation only covers the agents that started before it. Removing the SET lifts it; the jti stays remembered, so the same SET cannot be received again.`,
		Example: "agent-tag ssf clear --all"},
	{Name: "ssf verify", Args: "<file|-> [flags]", Summary: "read a SET and check it against the receiver configuration", Pos: "file",
		Long:    `Prints the claims of a SET (issuer, audience, jti, subject, event) and says whether it verifies against the transmitters and keys of the receiver section of ssf.json: the signature, the audience and the SSF claim rules. It keeps nothing and does not look at the jti. Exits 0 when the SET is valid and 1 when it is not.`,
		Example: "agent-tag ssf verify set.jws"},
	{Name: "ssf jwks", Summary: "print the public keys that verify this transmitter's SETs",
		Long:    `Prints the key set (JWKS) of the transmitter's signing key, for a receiver to put in its configuration. 'agent-tag publish' writes the same file next to the transmitter configuration metadata.`,
		Example: "agent-tag ssf jwks --out agent-tag-jwks.json"},
	{Name: "bom", Args: "<tag> --model <vendor/model> [flags] | verify <file> [flags]", Summary: "write and verify the agent's signed bill of materials: harness, model, MCP servers, skills, hooks and rules files", Pos: "tag",
		Sub:     []string{"verify"},
		Long:    `Writes a CycloneDX 1.6 bill of materials of one tagged agent: the harness as an application (with its executable's SHA-256 from the tag's exe binding, or from a launch with --launch), the model you name as a machine-learning-model, and every MCP server, skill, hook and rules file of the agent's configuration ('agent-tag inventory') as a hashed component. The document is wrapped in an in-toto Statement in a DSSE envelope signed with the owner key and written to bom/<tag id>.dsse.json in the state directory ('agent-tag report --inventory' lists the agents whose configuration has drifted from it), or to --out. 'export passport --bom <file>' puts its digest into a passport's agent_build.`,
		Example: "agent-tag bom agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --model anthropic/claude-sonnet-5-5"},
	{Name: "bom verify", Args: "<file|tag id|-> [flags]", Summary: "check an agent BOM's signature and statement, and name what changed since it was made", Pos: "file",
		Long:    `Checks the DSSE signature against the keys this machine trusts, the in-toto Statement and the CycloneDX document, that the tag it names is valid and not revoked and signed it, and then reads the configuration again and compares it with the BOM: a new, changed or removed MCP server, skill, hook or rules file is a failed check that names the component (and, for a skill, the file). A BOM made on another host is not compared unless you pass --drift. Exits 0 when everything holds and 1 when it does not.`,
		Example: "agent-tag bom verify agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"},
	{Name: "dashboard", Summary: "serve a read-only web dashboard of this machine on 127.0.0.1",
		Long:    `Serves a web page of this machine: the agents running now with their verdicts (as 'agent-tag scan'), the tags and revocations it knows, the launch log and, from files you name, a reconcile report and a gateway log, and with --fleet a whole directory of hosts' reports with history. It prints a URL that carries a random access token; open it in a browser. The dashboard listens on the loopback interface only (other addresses need --allow-remote and --token-file), wants the token on every request, loads nothing from the network and never changes a tag, a key or a process. Stop it with Ctrl+C.`,
		Example: "agent-tag dashboard --report reconcile.json --open"},
	{Name: "snapshot", Summary: "write a timestamped snapshot of this machine's agents into a fleet directory",
		Long:    `Scans this machine (as 'agent-tag scan') and writes the verdicts as one file, named after the host and the time, into --out: a reconcile report with the time, the host name and a stable device id of this machine. Run it from cron or a timer, and let the directory reach one place by any transport (a file share, rsync, a CI artifact): 'agent-tag dashboard --fleet <dir>' then shows every host, how it changed over time and what changed between two moments. The device id is the operating system's machine id, hashed, so a host that is renamed stays one host; --device-id sets another.`,
		Example: "agent-tag snapshot --out /srv/fleet/"},
	{Name: "report", Args: "[file ...] [flags]", Summary: "build the fleet report (HTML, Markdown, JSON) from scan, reconcile and gateway output", Pos: "file",
		Long:    `Turns verdicts into one report: the totals, the untagged and foreign agents first, a table per owner and per host, the timeline of launches and a list of what to do. The files are what 'agent-tag scan --json' and 'agent-tag reconcile --format json' wrote (or reconcile.json from its --out directory) and gateway logs; '-' reads stdin. Without files the report scans this machine. The HTML report is one file with its own styles and charts: it opens offline, prints cleanly and loads nothing from the network. With --compare <earlier report> it also says what changed since then. With --otlp the verdicts also go out as OpenTelemetry log records (OTLP JSON, with gen_ai.agent.id, gen_ai.agent.name and agent_tag.* attributes). Without --out, --html, --md and --otlp, the Markdown report goes to stdout.`,
		Example: "agent-tag report --out fleet/"},
	{Name: "respond", Summary: "flag or stop the agent a SIEM alert names (the Wazuh active response)",
		Long:    `The script of a Wazuh active response: reads the message Wazuh gives it (--wazuh), takes the agent process from the alert of an agent-start, agent-change or agent-verdict record and, when this machine has exactly that process (same id, start time and executable hash) and the agent catalog knows the program, flags it (--action flag, the default) or stops it (--action kill). Only the verdicts of --verdicts are acted on, untagged by default. The result goes to the Wazuh agent's active response log, where a rule alerts on it. It is off until you configure the Wazuh command: see docs/connectors/wazuh.md.`,
		Example: "agent-tag respond --wazuh --action flag"},
	{Name: "doctor", Summary: "check this machine's setup and print a fix for each problem",
		Example: "agent-tag doctor --strict"},
	{Name: "completion", Args: "bash|zsh|fish|powershell", Summary: "print the shell completion script", Pos: "shells",
		Long:    `Prints the completion script of a shell. Install it once and start a new shell: bash, zsh, fish and powershell complete commands, flags, subcommands, agent names, tag ids and key ids.`,
		Example: "agent-tag completion bash > /etc/bash_completion.d/agent-tag"},
	{Name: "man", Summary: "write the man pages",
		Long:    `Writes the man pages (agent-tag.1 and one page per command), generated from the same table and flags as 'agent-tag help'. scripts/gen-man.sh keeps docs/man in step.`,
		Example: "agent-tag man --out docs/man"},
	{Name: "help", Args: "[command]", Summary: "show the command list, or the help of one command", Pos: "commands",
		Example: "agent-tag help issue"},
	{Name: "version", Summary: "print the version",
		Example: "agent-tag version --json"},
}

// docOf returns the help entry of a command name such as "device init".
func docOf(name string) (cmdDoc, bool) {
	for _, d := range docs {
		if d.Name == name {
			return d, true
		}
	}
	return cmdDoc{}, false
}

// helpWidth is the column the help text wraps at.
const helpWidth = 100

// usageOf returns the standard help of a command, the one every command
// without a longer description of its own prints: the usage line, the summary, the
// flags and an example.
func (a *App) usageOf(fs *flag.FlagSet, name string) func() {
	return func() {
		d, _ := docOf(name)
		w := fs.Output()
		fmt.Fprintf(w, "Usage: agent-tag %s\n\n", usageLine(d, name))
		if d.Summary != "" {
			fmt.Fprintf(w, "%s.\n\n", capitalize(d.Summary))
		}
		if d.Long != "" {
			fmt.Fprintf(w, "%s\n\n", strings.Join(wrap(d.Long, helpWidth), "\n"))
		}
		fmt.Fprintln(w, "Flags:")
		a.endUsage(fs)
	}
}

// usageLine is "<name> <synopsis>" for the Usage line.
func usageLine(d cmdDoc, name string) string {
	if d.Args != "" {
		return name + " " + d.Args
	}
	return name + " [flags]"
}

// endUsage prints the flag list of fs and then the example line of its
// command. Commands with their own description call it in place of
// fs.PrintDefaults at the end of their usage text.
func (a *App) endUsage(fs *flag.FlagSet) {
	w := fs.Output()
	printFlags(w, fs)
	name := strings.TrimPrefix(fs.Name(), "agent-tag ")
	if d, ok := docOf(name); ok && d.Example != "" {
		fmt.Fprintf(w, "\nExample:\n  %s\n", d.Example)
	}
}

// printFlags prints the flags of fs as an aligned table with double dashes
// (the flag package accepts both spellings).
func printFlags(w io.Writer, fs *flag.FlagSet) {
	type row struct{ left, right string }
	var rows []row
	widest := 0
	fs.VisitAll(func(f *flag.Flag) {
		typ, usage := flag.UnquoteUsage(f)
		left := "--" + f.Name
		if typ != "" {
			left += " " + typ
		}
		if d := flagDefault(f); d != "" {
			usage += " (default " + d + ")"
		}
		rows = append(rows, row{left, usage})
		if n := utf8.RuneCountInString(left); n > widest && n <= 28 {
			widest = n
		}
	})
	for _, r := range rows {
		pad := widest
		left := r.left
		if n := utf8.RuneCountInString(left); n > widest {
			fmt.Fprintf(w, "  %s\n", left)
			left, pad = "", widest
		}
		indent := 2 + pad + 2
		lines := wrap(r.right, helpWidth-indent)
		for i, l := range lines {
			if i == 0 {
				fmt.Fprintf(w, "  %-*s  %s\n", pad, left, l)
				continue
			}
			fmt.Fprintf(w, "%s%s\n", strings.Repeat(" ", indent), l)
		}
	}
}

// flagDefault is the default of f as help shows it, "" when it is the zero value.
func flagDefault(f *flag.Flag) string {
	switch f.DefValue {
	case "", "0", "false", "0s", "[]":
		return ""
	}
	return f.DefValue
}

// wrap breaks text into lines of at most width runes at spaces.
func wrap(text string, width int) []string {
	if width < 20 {
		width = 20
	}
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > width:
			lines = append(lines, line)
			line = word
		default:
			line += " " + word
		}
	}
	if line != "" || len(lines) == 0 {
		lines = append(lines, line)
	}
	return lines
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	r, n := utf8.DecodeRuneInString(s)
	return strings.ToUpper(string(r)) + s[n:]
}

// flagInfo is one flag as completions and man pages need it.
type flagInfo struct {
	Name    string
	Usage   string
	Type    string // "" for a bool flag
	Default string
}

// cmdFlags returns the flags of a command, by running it with -h and a
// recorder that catches its flag set. No command does anything before it
// parses its flags, so this has no side effects. The ok result is false when
// the command registers no flag set (help, version, completion).
func (a *App) cmdFlags(name string) (flags []flagInfo, ok bool) {
	var got *flag.FlagSet
	probe := &App{Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard, Version: a.Version,
		record: func(fs *flag.FlagSet) { got = fs }}
	probe.Run(append(strings.Fields(name), "-h"))
	if got == nil {
		return nil, false
	}
	got.VisitAll(func(f *flag.Flag) {
		typ, usage := flag.UnquoteUsage(f)
		flags = append(flags, flagInfo{Name: f.Name, Usage: usage, Type: typ, Default: flagDefault(f)})
	})
	sort.Slice(flags, func(i, j int) bool { return flags[i].Name < flags[j].Name })
	return flags, true
}
