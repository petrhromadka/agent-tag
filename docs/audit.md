# Action audit: what a tagged agent did

A tag says **whose agent this is**. The action log says **what it did**. Version 38 adds
`agent-tag hook`, a command that an agent's own tool hooks (Claude Code's `PreToolUse` and
`PostToolUse`, and the equivalents of 16 other agents) run before and after every tool call. It
appends one JSON line per call to `actions.jsonl`, next to the launch log. Each line carries the
tag id, the launch id and the agent's session id, so the record joins to the launch log, to the
gateway log and to EDR telemetry on the same launch id, and `agent-tag reconcile --action-log`
and `agent-tag report` count the calls per launch and list the tools used.

It answers the question that a tag cannot: *this release bot is verified and belongs to the
platform team; which commands did it run, which files did it touch, which MCP servers did it call?*
The same data is what the commercial agent-activity products sell (CrowdStrike Agent Graph,
SentinelOne's agent detection and response); this is the free, local, cross-vendor version, joined
to the signed tag. It maps to OWASP's Agentic Top 10 (ASI02, tool misuse), MITRE ATLAS mitigation
M0023 and technique T0052.001, and answers the community request for a sensor that records
hook-level tool calls ([wazuh/wazuh#41217](https://github.com/wazuh/wazuh/discussions/41217)).

Hooks are not the only way to collect. Claude Code and Codex also export every tool decision and
result as OpenTelemetry log records, and version 53 reads that export as a second source of the
same records: `agent-tag audit import otel:<file>` and `reconcile --input otel:<file>` map it to
action records marked `"source":"otel"` that join the launch the same way, and the finding
`unaudited-session` says which verified agents have neither ([OpenTelemetry in and
out](opentelemetry.md)).

**What it is not.** It observes; without a hook policy it never blocks a tool call (a
`require_approval` rule can hold one for a person's approval, see [approvals](approvals.md)), and it
is self-reported by the endpoint like the launch log. Code that runs as the same account can write the log, and an agent
whose hooks are switched off records nothing. Since version 42 the log is [tamper-evident](#tamper-evident-logs):
editing, deleting, reordering or cutting off records is detected, unless the attacker also holds
the signing key. See [Limits](#limits).

## Quick start: Claude Code

Generate the tool hooks with `--audit`, next to the attach hook, and install the file the way
[attach](attach.md) says:

```sh
agent-tag integrate claude-code --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 \
    --managed --audit --out ./claude
# wrote ./claude/managed-settings.json   -> /etc/claude-code/managed-settings.json
```

The managed settings now run `agent-tag hook PreToolUse`, `hook PostToolUse` and `hook
PostToolUseFailure` for every tool call, besides `agent-tag attach` on `SessionStart`. After a
session:

```sh
tail -n 2 ~/.local/state/agent-tag/actions.jsonl
{"v":1,"time":"2026-12-06T10:00:01.482913377Z","phase":"pre","event":"PreToolUse","kind":"claude-code","host":"build-07","tag_id":"agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815","launch_id":"3f0c1d6a8b2e4c7f9a1b5d3e7c9f2a4b","session_id":"abc123","call_id":"toolu_01ABC123","tool":"Bash","tool_class":"shell","args_sha256":"9178ac939ad908d8fd89e97596cdc0e5e28dee903ccb18dc79d0fb98698cbd14","args_bytes":22,"summary":"npm","decision":"allow"}
{"v":1,"time":"2026-12-06T10:00:09.114035226Z","phase":"post","event":"PostToolUse","kind":"claude-code","host":"build-07","tag_id":"agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815","launch_id":"3f0c1d6a8b2e4c7f9a1b5d3e7c9f2a4b","session_id":"abc123","call_id":"toolu_01ABC123","tool":"Bash","tool_class":"shell","args_sha256":"9178ac939ad908d8fd89e97596cdc0e5e28dee903ccb18dc79d0fb98698cbd14","args_bytes":22,"summary":"npm","decision":"allow","status":"ok"}
```

The record says that `npm` ran, not what it was told to do: the command line's other words are
not in the log. Then, on the analyst's machine, with the launch log and the EDR export of the same
machine:

```sh
agent-tag reconcile --input launchlog:launches.jsonl --input events:edr.ndjson --action-log actions.jsonl
```

adds a section to the report: [Reconcile](#reconcile-and-report).

## `agent-tag hook`

```
agent-tag hook <event> [--agent <kind>] [--tag <id>] [--record-args]
```

| | |
| --- | --- |
| `<event>` | The event the agent runs the hook for, as the agent names it (`PreToolUse`, `preToolUse`, `BeforeTool`, `pre_tool`, `tool.call`, `execute.before`, and the after-tool and failure events), or `pre` and `post`. It decides whether the record is a **pre** or a **post** record; the name is kept in the record's `event`. A name that is not a tool event writes nothing. |
| `--agent <kind>` | The agent's catalog kind or integrate name. It selects how the hook input is read (each agent names the same things differently); without it, or for an agent without an entry, the member names most agents share are tried. |
| `--tag <id>` | The tag id to record when neither the agent's environment nor the attach marker names one. `integrate` always passes it. |
| `--record-args` | Also record the arguments in clear. Off by default. |

**Fail-open and silent.** An agent reads exit status 2 of a hook as "block this tool call" and a
hook's standard output as an answer. `agent-tag hook` therefore **exits 0 and writes nothing to
standard output**, with one exception: a call that a `require_approval` rule of the
[hook policy](approvals.md) holds in enforce mode makes it exit 2 and say why on standard error.
Everything else: a bad flag, an unknown event, input that is not JSON, a log that
cannot be written, all end with a note on standard error and exit status 0. (Copilot CLI denies a
`preToolUse` call for *any* non-zero status, so its generated `preToolUse` command passes status 2
on and turns every other status into 0, which keeps a moved or uninstalled `agent-tag` from denying
every tool call; its other events end in `|| true`.)

**Time.** The hook runs twice per tool call, so it does nothing but read the input, hash the
arguments and append one line: no signature check (that is `reconcile`'s job) and no network. It
takes about 10 ms; CI holds it to the attach budget of one second, with a typical input and with a
1 MB input. It reads at most 8 MiB of input and waits at most 2 seconds for a value that does not
come.

**Which launch a call belongs to**, in this order:

1. the agent's environment: `AGENT_TAG_ID` and `AGENT_TAG_LAUNCH_ID`, which `agent-tag run` and
   `wrap` put there (both must be well formed);
2. the live [attach](attach.md) marker of the agent's session (its `session_id` matches the one in
   the hook input) and kind;
3. the live attach marker of an agent among the processes above the hook;
4. none: the record has a tag id only if `--tag` was given, and no launch id. `reconcile` counts
   such records as *unattributed*.

All of these are claims until `reconcile` joins the launch id to a launch it can verify.

## The record

One line of `actions.jsonl` per hook run, the format of
[`docs/schema/action-record.schema.json`](schema/action-record.schema.json) (version 1). The log
is in `$AGENT_TAG_ACTION_LOG`, or `actions.jsonl` in the directory of the launch log (next to
the marker directory: `~/.local/state/agent-tag/`, `~/Library/Application Support/agent-tag/`,
`%LOCALAPPDATA%\agent-tag\`). It is created with mode 0600 in a 0700 directory, rotated at 10 MiB
to `actions.jsonl.1`, and each record is one write, so parallel tool calls do not interleave
lines.

| Member | Meaning |
| --- | --- |
| `v`, `time` | Format version 1; when the hook ran (RFC 3339 UTC, nanoseconds); for an OpenTelemetry record, the time of the event. |
| `source` | `otel` for a record made from an agent's OpenTelemetry export ([OpenTelemetry](opentelemetry.md)); absent for a record `agent-tag hook` wrote. An `otel` record has no `args_sha256` and no `args`, and its `event` is the event's name (`claude_code.tool_result`). |
| `phase` | `pre`: before the tool ran. `post`: after it, including the failure events of agents that have them. |
| `event` | The event as the hook was given it (`PreToolUse`, `postToolUseFailure`, `tool.call`, ...). |
| `kind`, `host` | The agent's kind (from `--agent`); the machine's host name. |
| `tag_id`, `launch_id` | The tag and the launch (see above). The launch id is the join key. |
| `session_id`, `call_id` | The agent's own session id and tool call id, when its hook input has them. `call_id` pairs a pre and a post record; Gemini CLI, Copilot CLI, Kiro, Droid and Devin document none. |
| `tool` | The tool's name as the agent reports it (`Bash`, `write_file`, `mcp__memory__create_entities`). `unknown` when the input could not be read. |
| `tool_class` | `shell`, `file`, `mcp`, `web` or `other`, from the tool's name and arguments; `prompt` for the record of a user prompt of an OpenTelemetry stream, which is not a tool call. |
| `mcp_server`, `mcp_tool` | For an MCP tool, when the agent names the server (or its name can be split). |
| `args_sha256`, `args_bytes` | The digest and the length of the canonical arguments. |
| `summary` | `shell`: the program (the command's first word; leading `VAR=value` words, which may hold secrets, and the directory are dropped). `file`: the file path. `web`: the host of the URL, no path or query. `mcp`: `server/tool`. |
| `args` | **Only with `--record-args`**: the canonical arguments, cut at 4096 bytes. |
| `decision` | `allow`, `deny` for a call that a `require_approval` rule held ([Human approvals](approvals.md)), or `denied:scope` and `denied:rule` for a call that the tag's scope or a deny rule refused ([Scope and deny rules](approvals.md#scope-and-deny-rules)). `denied:halt` is a call refused because an [emergency halt](halt.md) is in force (the record's `halt` names the order). `denied:authzen` is a call that the [AuthZEN policy decision point](authzen.md) of the hook policy denied, or could not be asked while `on_error` is `deny`. `ask` is reserved. An OpenTelemetry `tool_decision` is the agent's own permission decision: `allow`, `deny` when it refused the call, and `ask` for a decision word the importer does not know. |
| `approval` | Only when a `require_approval` rule matched: `required` (no valid approval; with `decision` `deny` the call was held, in report mode it ran) or `granted` (a valid approval let it run). |
| `approval_rule`, `approval_request` | The rule id and the request id (`apr_` and 16 hex) of a matching call. |
| `approval_id`, `approved_by` | For a `granted` call: the approval (`apv_...`) and the short key id of the approver. |
| `scope`, `scope_by`, `scope_matcher`, `scope_detail` | Only when the [tool scope of the tag, or a deny rule](approvals.md#scope-and-deny-rules) found fault with the call: `scope` is `denied` (the call was refused), `would-deny` (report mode: it ran) or `cannot-tell` (part of a shell command could not be read); `scope_by` is `tag`, `receipt <id>` or `rule <id>`; `scope_matcher` is the matcher (`paths.deny`, `tools.allow`, `hosts.allow`, `outside_workspace`, `paths.cannot-tell`); `scope_detail` is the value that matched, redacted and cut. |
| `authzen`, `authzen_reason`, `authzen_cached` | Only when the hook policy names an [AuthZEN policy decision point](authzen.md): `authzen` is `allow`, `deny` (refused, decision `denied:authzen`), `would-deny` (report mode: it ran) or `error` (the PDP could not be asked; the decision follows `on_error`); `authzen_reason` is its `context.reason` or the text of the failure; `authzen_cached` says the answer came from the decision cache. |
| `finding`, `sensitive` | Only when the call names a path of the [sensitive path list](#secret-access): `finding` is `secret-access`, `sensitive` the class ids. |
| `status`, `exit_code` | `post` only: `ok`, `error` or `unknown`, and the exit status of a shell command when the agent's input carries one (as a number, or as `Exit code N` in an error text). |
| `truncated` | What was cut or could not be read: `input`, `args`, `summary`, `tool`, `digest-raw`. |

`status` is best effort: `error` when the agent says so (a failure event, an `is_error` or `error`
member, `success: false`, a non-zero exit status), `ok` when it reports a result and no sign of
failure, and `unknown` for Codex, which runs its after-tool hook for a command that exits non-zero
and reports no exit status.

### Secret access

`finding` is `secret-access` and `sensitive` lists the class ids (`ssh-private-key`, `aws-credentials`, `gcloud-credentials`, `npmrc`, `kubeconfig`, ... at most 8) when the
paths of the call, a file tool's path or the paths [v57's extraction](approvals.md#scope-and-deny-rules) reads from a shell command, match a class of
[`catalog/sensitive-paths.json`](../catalog/sensitive-paths.json) of category `credential`. On the `pre` and the `post` record. The record holds the ids, never a path
the summary does not already hold. `cat ~/.ssh/id_rsa`, a `Read` of `~/.aws/credentials` and `bash -c 'tar cz ~/.config/gcloud'` are marked; `cat README.md` is not.
The finding reports what the call names, not that a file was opened, and nothing is refused for it unless a policy rule with `sensitive: true`
([approvals](approvals.md#the-hook-policy)) says so. `agent-tag reconcile --action-log` makes a per-launch `secret-access` finding of it; the dashboard timeline, the `top`
Activity tab and the report mark it. Records imported from OpenTelemetry are not classified.

### The arguments digest

`args_sha256` is the SHA-256, in lower case hex, of the **canonical arguments**: the tool's
arguments (the JSON object of the hook input; Copilot CLI's `toolArgs`, a string that holds JSON,
is parsed first) with the object members sorted by the UTF-16 code units of their names, no white
space, strings escaped as [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) does, and numbers
**exactly as the agent wrote them** (RFC 8785's number formatting is not applied). Two calls with
the same arguments have the same digest whatever the order of the members, so an auditor can find
repeated calls and compare them with a known command without the log holding it. If the arguments
cannot be canonicalized the digest covers their raw bytes and `truncated` says `digest-raw`.

```
{"command":"npm test"}                 -> 9178ac939ad908d8fd89e97596cdc0e5e28dee903ccb18dc79d0fb98698cbd14
{ "b": 1, "a": [true, null, "x"] }     -> canonical {"a":[true,null,"x"],"b":1}
                                          54a65415ad370228851a1da4b31b6fd42dc58b19a50d35cae759325f7388ce64
```

**A digest is a fingerprint, not a secret.** The digest of arguments that are easy to guess
(`{"command":"ls"}`) is easy to reverse by trying them. It does not protect an argument that
has few possible values, and it can be compared across machines on purpose.

### Hostile input

The hook input comes from an agent that reads files, web pages and tool results written by
others, so it is treated as hostile. Everything that goes into a record is bounded and cleaned:
control characters (a newline would forge a log line, an escape sequence would drive a terminal),
bidirectional overrides, zero-width and other format characters, and invalid UTF-8 are dropped;
`tool` and `event` are cut at 128 bytes, ids at 256, `summary` at 256 and `args` at 4096, on a
character boundary; an input larger than 8 MiB, not JSON, or not an object makes one record with
tool `unknown` and `truncated: ["input"]`. A tool call with a 1 MB argument makes a record of a
few hundred bytes. Tests pin all of it ([Validation](#validation)).

## Which agents

`agent-tag integrate <agent> --tag <id> --audit` adds the tool hooks to the configuration that
`attach` already uses (`--managed` where the agent has a machine-wide level, `--record-args` for
the arguments in clear). 17 of the 20 catalog agents have tool-call hooks; the table has the events
the generated configuration registers and the vendor documentation behind them (read on
2026-12-06, **not tested against a live agent**).

| Agent | Before and after events | What the hook does not see | Vendor documentation |
| --- | --- | --- | --- |
| Claude Code | `PreToolUse`, `PostToolUse`, `PostToolUseFailure` | A Bash result has no exit status field; a failed command shows it in the failure event's error text. | <https://code.claude.com/docs/en/hooks> |
| Codex | `PreToolUse`, `PostToolUse` | Hosted tools (web search) fire no hooks; a Bash result is a string with no exit status, so its status is `unknown`. | <https://developers.openai.com/codex/hooks> |
| Gemini CLI | `BeforeTool`, `AfterTool` | No call id; a failure is an `error` inside the result; hooks do not run in untrusted folders. | <https://geminicli.com/docs/hooks/reference/> |
| Copilot CLI | `preToolUse`, `postToolUse`, `postToolUseFailure` | No call id in the documented input; a hook that times out fails open. | <https://docs.github.com/en/copilot/reference/hooks-configuration> |
| Cursor | `preToolUse`, `postToolUse`, `postToolUseFailure` | The input names a conversation, not a session. The vendor's pages now describe the editor's Agents Window; the terminal app has another hook layout. | <https://docs.grok.com/build/agents-window/hooks> (where `cursor.com/docs/agent/hooks` redirects) |
| OpenCode | plugin `execute.before`, `execute.after` | The OpenCode 2.x plugin API is not verified against a live OpenCode; MCP tools have no prefix. | <https://opencode.ai/docs/plugins/> |
| Goose | `PreToolUse`, `PostToolUse`, `PostToolUseFailure` | The documented input has no result: success and failure are told apart by the event. | <https://goose-docs.ai/docs/guides/context-engineering/hooks/> |
| Crush | `PreToolUse`, `PostToolUse`, `PostToolUseFailure` | Tool calls of subagents. | <https://github.com/charmbracelet/crush/tree/main/docs/integrations/hooks> |
| Kiro CLI | `PreToolUse`, `PostToolUse` | MCP tools are `mcp_<server>_<tool>` with single underscores, which cannot be split reliably. | <https://kiro.dev/docs/hooks/types/> |
| Qwen Code | `PreToolUse`, `PostToolUse`, `PostToolUseFailure` | `--safe-mode` and `--bare` turn hooks off; the MCP name and the shape of the result are not documented. | <https://qwenlm.github.io/qwen-code-docs/en/users/features/hooks/> |
| Cline | `PreToolUse`, `PostToolUse` (hook files) | Hooks are off in a `--yolo` run, the default of one-shot and piped runs. | <https://github.com/cline/cline/blob/main/sdk/examples/hooks/README.md> |
| Amp | plugin `tool.call`, `tool.result` | Server-side tools and MCP servers connected in Amp's settings. | <https://ampcode.com/docs/plugin-api> |
| Droid | `PreToolUse`, `PostToolUse` | A call that is cancelled or errors fires no `PostToolUse`. | <https://docs.factory.com/harness/hooks> |
| Kimi Code | `PreToolUse`, `PostToolUse`, `PostToolUseFailure` | The vendor documents only the base input; the tool fields are read from its source. | <https://github.com/moonshotai/kimi-code/blob/main/docs/en/customization/hooks.md> |
| Mistral Vibe | `pre_tool`, `post_tool` | `post_tool` fires only when the tool ran: a denied or cancelled call has a pre record only. | <https://github.com/mistralai/mistral-vibe> |
| Antigravity CLI | `PreToolUse`, `PostToolUse` | The after-tool input has an error text and no result; the vendor does not document hook exit codes, so the generated command prints the `{}` the hook protocol wants. | <https://antigravity.google/docs/hooks?tab=cli> |
| Windsurf (Devin) | `PreToolUse`, `PostToolUse` | The legacy Cascade agent runs no Devin hooks; the input documents no working directory and no call id. | <https://docs.devin.ai/cli/extensibility/hooks/overview> |

**Without tool hooks**, recorded as unsupported in `internal/integrate/support.go`, and refused by
`integrate --audit`:

- **Aider** has no tool-call loop and no hooks (`--lint-cmd`, `--test-cmd` and
  `--notifications-command` receive no tool call).
- **Continue** (`cn`) has the types of `PreToolUse` and `PostToolUse` hooks, but no code calls them
  in the versions read, so a hook would never run.
- **Roo Code** has no hooks, and the extension was shut down on 2026-05-15.

Editors and extensions without a process of their own (VS Code agent mode, the Cursor editor beyond
its hook file) are as covered as their hook files cover them, and cloud agents run no hook of
yours.

**Enforcement is the vendor's.** The tool hooks are in the same file as the attach hook and have
the same strength: in the managed configuration of Claude Code, Codex, Copilot CLI, OpenCode, Droid and Kimi Code
a user cannot remove them (per the vendors' documentation); everywhere else a user, a project or a
flag (`--yolo`, `--safe-mode`) can. The `plan` that `integrate` prints says which. Where the hook
is the only record, a missing record proves nothing.

## Reconcile and report

`agent-tag reconcile --action-log actions.jsonl` (repeatable, `-` reads standard input) joins the
log to the launches by **launch id** and adds an `actions` member to `reconcile.json` and a section
to the Markdown output ([schema](schema/reconcile.schema.json)):

- per launch: the `sources` of its records (`hook`, `otel`), the verdict of its agent process (so *verified* and *claim-invalid* launches are
  told apart), the tag, owner and agent, `calls` (the larger of the pre and the post records, because
  an agent can have only one of the two hooks), `pre`, `post`, `failed`, the tools called (most
  often first, at most 32), the calls per tool class, the MCP servers, the first and last call and the
  session ids;
- `unattributed`: records that name no launch;
- findings: **`unknown-launch`** (records name a launch that no launch log record or telemetry
  knows: a launch id used from a process the endpoint never recorded launching, or a log
  from another machine), **`tag-mismatch`** (the records name another tag than the launch used) and
  **`host-mismatch`** (the records were written on another host than the launch ran on), and, when
  an action log or an OpenTelemetry file was given, **`unaudited-session`** (a verified agent
  process whose launch no record and no OpenTelemetry stream names: its tool calls are not
  audited, see [OpenTelemetry](opentelemetry.md#the-finding-unaudited-session)).

`agent-tag report` carries the section into the fleet report, in HTML, Markdown and JSON
(`tool_calls`): totals, the tools called most often, the MCP servers, a table of launches with the
most calls first, the findings, and entries in *What to do* for findings and for the calls of
agents whose claim does not hold.

## SIEM events

`agent-tag audit export --format ocsf|cef|leef` writes the launch log, the action log, a gateway log and
the approvals as events a SIEM ingests, ordered by time, and `evidence export --format` puts the same
events into a bundle. The mapping of every field is in [SIEM event formats](siem-formats.md).

## Shipping the log

`actions.jsonl` is JSON lines, like the launch log, so the log shippers the
[connectors](connectors.md) and [detection](detection.md) pages name (Wazuh, Elastic Agent, Splunk,
Fluent Bit, Azure Monitor Agent) collect it the same way: point them at the file and decode
JSON. Group by `launch_id` to see what one launch did, by `tag_id` for one agent over time.

## Tamper-evident logs

The launch log (`launches.jsonl`), the action log (`actions.jsonl`) and the gateway log are hash
chains with signed checkpoints, so that editing a record, deleting one, putting two in another
order, and cutting off the end are each **detected, and detected at a record number**. This is
what EU AI Act Article 12 (automatic logs) and the NIST NCCoE non-repudiation work ask a log to be
before it carries weight as evidence, and what [agentgateway#4166](https://github.com/agentgateway/agentgateway/issues/4166)
and [AgentSight#215](https://github.com/eunomia-bpf/agentsight/issues/215) ask for. Nothing is
configured: every writer chains its log, and a machine with a key signs the checkpoints.

### The chain

Every record has two more members:

| Member | Meaning |
| --- | --- |
| `seq` | The record's number in the log, from 1. |
| `prev` | The SHA-256 (lower case hex) of the **previous line of the log**, the bytes of the line without its newline. Absent on the first line of a log that had no line before it. |

Editing a record changes its hash, so the record after it no longer names it: the break is reported
at the edited record. Deleting a record leaves a gap in `seq`; swapping two records puts a number
out of place; a record that is added has no chain members or a number that exists already. The
chain runs **through rotated files**: when a log rotates (v28), the first record of the new file has
the next number and the hash of the last line of the old one, so `audit verify launches.jsonl`
reads `launches.jsonl.1`, `.2` and so on before it (a rotated file that is missing is a gap).
Writers take a lock on `<log>.lock`, so parallel hooks and launchers keep one chain, and a writer
finds the end of the chain by reading the last line of the file, not the whole log.

`agent-tag doctor` runs the same check on the launch log and the action log (and on each gateway log
named with `--gateway-log`) every time it is run: a break shows as `chain broken at seq N` with a
`fix:` line, and a tail that no checkpoint covers as a warning ([doctor](doctor.md)).

### Checkpoints

A chain alone cannot show that its end was cut off: whoever deletes the last records leaves a
chain that is intact. So after every 100 records, or when 5 minutes have passed since the last
checkpoint and a record is written, and after the first record of a new file, the writer appends a
**checkpoint**: a record of the log itself (it has `seq` and `prev` too) that says "the log had
`covers` records, the last one has the hash `head`", signed with the **device key** (`agent-tag
device init`) or, on a machine without one, with the **only owner key**. A machine with neither
writes the chain and no checkpoint, and `audit verify` says so.

The checkpoint goes to the log and to a separate copy, `checkpoints/<log file name>` in the log's
directory (`~/.local/state/agent-tag/checkpoints/launches.jsonl`). A log that is cut off ends
before a checkpoint that the copy has; a record that was changed or a chain that was rewritten no
longer matches the `head` the checkpoint signed, and rewriting the checkpoint needs the key. The
checkpoint lines are in the log, so a log shipper sends them to the SIEM with everything else, which
gives the signed state an off-machine copy. Every reader of these logs skips them (they describe
the log, not a launch, a tool call or a request); the format is in [spec section
7.7](spec.md#77-tamper-evident-logs). The cadence is `AGENT_TAG_CHECKPOINT_EVERY` and
`AGENT_TAG_CHECKPOINT_INTERVAL` for the launch and action log, and `gateway --checkpoint-every` and
`--checkpoint-interval` for a gateway. `agent-tag audit seal` writes a checkpoint now (for a timer, or
when a session ends).

### `agent-tag audit verify`

```sh
agent-tag audit verify                    # the launch log and the action log of this account
agent-tag audit verify gateway.jsonl      # a gateway log, with its rotated files
agent-tag audit verify actions.jsonl --signer 5f2a9c41d07be3a815c0b1d2e3f4a5b6   # only this key signs
```

```
/home/ci/.local/state/agent-tag/actions.jsonl  BROKEN
  files:       actions.jsonl
  records:     812 chained, seq 1 to 812
  checkpoints: 8, covering up to seq 800; signed by 5f2a9c41d07be3a815c0b1d2e3f4a5b6
  tail:        12 records after the last checkpoint are not attested
  break /home/ci/.local/state/agent-tag/actions.jsonl:344: seq 343: broken-link: record seq 343 was changed after seq 344 was written ...
```

| Finding | What happened | Reported at |
| --- | --- | --- |
| `broken-link` | A record was edited: the next record names another hash. | The edited record (its line and `seq`). |
| `missing` | `seq` jumps: records were deleted, or a rotated file is missing. | The first record that is gone. |
| `reordered`, `duplicate` | Records are out of order, or one appears twice. | The record out of place. |
| `unchained-record` | A line without `seq` and `prev` inside the chain: added by something that is not the writer. | Its line. |
| `truncated` | The log ends before a record that a signed checkpoint covers. | The first record that is gone. |
| `checkpoint-mismatch` | A record is not what a checkpoint signed: it was changed, or the chain after it was rewritten with its links recomputed. | The record the checkpoint covers. |
| `checkpoint-invalid`, `wrong-signer` | A checkpoint is malformed, its signature does not verify, or it is signed by a key you do not trust. | The checkpoint. |

The keys a checkpoint may be signed by are this machine's trusted keys, its owner keys and its
device key; `--key <file.pub>` adds one and `--signer <fingerprint>` trusts only the key with that
fingerprint (a log copied to another machine is checked with the exporting machine's `agent-tag
device show` fingerprint). Without a checkpoints file, or without any trusted key given, it says
what it could not check.

**What is not an error.** A log from before version 42 has no `seq` and no `prev`: it reads as
**unchained**, with a note, and exit status 0. When new records follow old ones, the first chained
record names the last old line, so that line is bound from then on (the lines before it are not).
**Records after the last checkpoint** are a note, not a failure (`--strict` makes them one): a log
cut off there cannot be told from a log that ends there, which is why a checkpoint follows the
first record, every 100 and every five minutes, and why `audit seal` exists.

**Cost.** A record costs one lock, the read of the last line of the log, one SHA-256 and one
write: about 35 microseconds on the machine of the benchmark (`go test -bench . ./internal/chain`),
the same for a log of 20,000 records as for an empty one, plus one Ed25519 signature for each
checkpoint. The hook's budget in [Time](#agent-tag-hook) is unchanged; a test holds the cost per
record to a few milliseconds.

**What it does not do.** The chain is as strong as the key. Code that runs as your account can read
the device key (mode 0600, your account) and rewrite the whole log and its checkpoints, signed:
nothing on the machine can show that. What it does show is everything short of that: an edit or a
deletion made by something that cannot sign, a log that is cut off, a log that is replaced by
another machine's, and, if the checkpoints (or the log) were shipped to the SIEM or kept with an
[evidence bundle](#evidence-bundle), any rewrite that does not match what left the machine.

## Evidence bundle

```sh
agent-tag evidence export --since 2026-12-01T00:00:00Z --until 2026-12-02T00:00:00Z --out ./bundle
# on another machine, another account, offline:
agent-tag evidence verify ./bundle --signer 5f2a9c41d07be3a815c0b1d2e3f4a5b6
```

`evidence export` writes a directory for an auditor, a ticket or a case file:

```
bundle/
  manifest.json                  the list of every file below with its SHA-256, signed
  logs/launches.jsonl            the records of the window: a contiguous run of each chain
  logs/actions.jsonl
  logs/gateway.jsonl             with --gateway-log
  checkpoints/launches.jsonl     the checkpoints that cover those records
  reconcile/reconcile.json       the reconcile report of the records, and summary.md
  tags/agt2_....tag              the tags the records name, that this machine has
  trust/<fingerprint>.pub        the public keys that verify them (and the signer's)
  revocations/<key id>.rl        the revocation lists of those keys
```

The manifest has the time window, the machine and the version, for each log the number of records,
the first and last `seq`, the hash the run continues from (`anchor`) and the hash it ends with, and
the signer: the device key, or the owner key in personal mode. It is signed over all of that, so a
bundle cannot gain, lose or change a file, or change the summary of a log, without the signature
failing.

`evidence verify` needs nothing but the directory: it checks the signature, that the files are
exactly the listed ones with the listed digests (**one changed byte fails**, and so does an added
or a deleted file), the chain and the checkpoints of every log (a run is checked from its anchor to
its end, and a checkpoint covering a record in the run must match it), and that each log is what
the manifest says. It runs without a state directory, and does not create one. Without `--signer`
the signer is only what the bundle says it is: a bundle somebody changed and signed again with
their own key verifies, with a note, so name the fingerprint you expect (the exporting machine's
`agent-tag device show`, or from the report you were handed).

A window is cut from each log by the time of its records, as a contiguous run, because that is
what keeps the links checkable; the checkpoint that follows the run is included. An export refuses
a log whose chain does not verify (`--allow-broken` exports it, marked broken in the manifest, and
`evidence verify` then fails it: the point is to keep the evidence). The bundle holds what the logs
hold: with `--record-args` the action log has arguments in clear.

## Limits

These are in [limits](limits.md) too.

- **Self-reported, and tamper-evident only against someone without the key.** The log is a file the
  account owns. Since version 42 an edit, a deletion, a reordering and a cut-off end are detected
  ([Tamper-evident logs](#tamper-evident-logs)), but code that runs as the same account can read the
  device key and write a new, signed chain, and can write forged records at the end of the real
  chain. `reconcile` still checks the launch id and tag of a record against a launch it can verify
  and flags what does not add up. The chain proves the log is what its writer wrote, not that
  what the writer was told is true.
- **Only what the hook sees.** A hook sees the tool calls the agent reports to it. A shell command
  that a tool starts runs outside the log; a subagent, a server-side tool or a tool the vendor does
  not report may not appear (see the table); and an agent started with hooks off records nothing.
  The absence of a record is not evidence that nothing happened.
- **As strong as the vendor's hook enforcement.** Each hook file can be removed by a user where the
  vendor allows it ([limit 3](limits.md)), and `agent-tag hook` fails open: a hook that does not
  start, or times out, loses its record without a word to the agent.
- **No arguments, by design.** A digest and a first word cannot say what a command did. With
  `--record-args` the log holds commands, file contents and URLs in clear, which can include
  secrets: restrict the file, and decide before you turn it on who can read it and where it is
  shipped. The digest of easy-to-guess arguments can be reversed.
- **Blocking only by a rule.** The hook runs *before* the tool; without a `require_approval` rule
  it only observes (`decision` is `allow`). A rule in enforce mode refuses a call until a person
  approves it, and then `decision` is `deny` with `approval` `required`, or `allow` with `approval`
  `granted` for a call that passed on an approval ([Human approvals](approvals.md)). Refusals and
  approved calls are chained like every record ([tamper-evident logs](#tamper-evident-logs)).
- **Status is best effort.** `ok` means the agent showed no sign of failure; an agent whose input
  has no result or exit status leaves `status` `ok` or `unknown`.
- **Untested against live agents.** The hook inputs follow each vendor's documentation of
  2026-12-06 (Kimi Code's from its source); CI feeds the documented inputs to the real binary, but
  none of the integrations has run against a live installation. Use the checklist below.

## Validation

- **Contract tests** (`internal/cli/hook_test.go`, `internal/cli/testdata/hook-contract.json`)
  feed the documented before-tool and after-tool input of each of the 17 agents, quoted from the
  vendor documentation with its source, to the real command, and check that each makes exactly one
  record with the right tool, class, summary, session, call id, status, exit status and
  digest, that the arguments appear only with `--record-args`, and that the command is silent and
  exits 0.
- **Hostile input**: control characters, bidirectional text, invalid UTF-8, 1 MB arguments, a
  1 MB tool name, a 9 MB input, 5000 levels of nesting, input that is not JSON.
- **End to end** (`e2e/audit_test.go`): a stub agent under `agent-tag run` calls the hook; the
  records carry the launch id and join it in `reconcile --action-log`, with the launch verified; a
  forged launch and a tag mismatch are findings. A second test joins an attached agent by its
  session. The overhead test holds the hook to the attach budget.
- **OpenTelemetry** ([the page](opentelemetry.md#validation)): recorded sessions of Claude Code and
  Codex map to golden action records, redacted and unexported fields never reach a record, and a
  stub agent under `run` that writes OTLP is joined, imported and reported by the real binary
  (`e2e/otel_test.go`).
- **Generated configuration**: golden files for every agent with `--audit`
  (`internal/integrate/testdata/*_audit`), and a test that each agent's events are in its files.

### Manual checklist

For each agent, after installing the generated configuration:

1. Start the agent, ask it to run a harmless command (`echo hello`) and to read a file.
2. `tail actions.jsonl`: one `pre` and one `post` record for each, with your tag id and a
   launch id (`agent-tag list` shows the launch id of an attached agent: `launch_id` in the launch
   log).
3. Check the `summary` is `echo` and the file path, and that **no argument is in the log** (without
   `--record-args`).
4. Ask it to call an MCP tool: `tool_class` is `mcp`.
5. Make a command fail: the post record has `status: error` (Codex: `unknown`).
6. Where the vendor says users cannot remove managed hooks, try: edit the user settings to drop the hook
   and check that records keep coming.

Report what differs from the table above as an issue: the vendors change their hook formats often.
