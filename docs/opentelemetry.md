# OpenTelemetry in and out

Agents already ship an audit trail: Claude Code and Codex export their tool decisions, tool results
and prompts as OpenTelemetry log records. agent-tag version 53 reads those records as one more
source of the [action log](audit.md), next to `agent-tag hook`, and writes its own verdicts as
OpenTelemetry log records, so that a collector, a SIEM or an observability backend that already
takes OTLP gets them without a connector.

```
agent  --OTLP-->  collector (file exporter)  -->  claude.otlp.jsonl  --agent-tag-->  action records, findings
agent-tag reconcile / report  --OTLP JSON-->  collector (otlpjsonfile receiver)  -->  your backend
```

Both directions are **files**: agent-tag opens no network connection for this, runs no collector
and has no OpenTelemetry SDK. The reader and the writer are plain JSON (`internal/telemetry/otel`).

## In: an agent's export as an audit source

```sh
agent-tag reconcile --input launchlog:launches.jsonl --input events:edr.ndjson --input otel:claude.otlp.jsonl
agent-tag audit import otel:claude.otlp.jsonl          # append the records to actions.jsonl
agent-tag top --otel-log claude.otlp.jsonl              # tab 3, Activity
```

`otel:<file>` reads **OTLP JSON logs**: one `ExportLogsServiceRequest` per line, which is what the
OpenTelemetry Collector's [file exporter](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/exporter/fileexporter/README.md)
writes with its default `format: json` (its `otlpjsonfile` receiver reads the
same). The file may be gzip-compressed (`compression: gzip` of the exporter, a `.gz` file, or a stream on
standard input): what starts with the gzip magic number is read as the file it holds, several members in a
row as one, and a file cut off in the middle is an error, not a short file. Protobuf files, zstd and other
compression and a pretty-printed single document are not read: a line
that is not an export request is skipped and listed under the report's input problems.

### Getting the file

Point the agent at a collector and let the collector write the file:

```sh
# Claude Code (https://code.claude.com/docs/en/monitoring-usage)
export CLAUDE_CODE_ENABLE_TELEMETRY=1 OTEL_LOGS_EXPORTER=otlp
export OTEL_EXPORTER_OTLP_PROTOCOL=http/json OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
export OTEL_LOG_TOOL_DETAILS=1     # optional: the program, the file path and the MCP server and tool
```

```toml
# Codex config.toml (https://github.com/openai/codex/blob/main/codex-rs/otel/README.md)
[otel]
exporter = { otlp-http = { endpoint = "http://localhost:4318/v1/logs", protocol = "json" } }
```

```yaml
# collector: receive OTLP, write one line per batch
receivers: {otlp: {protocols: {http: {endpoint: 127.0.0.1:4318}}}}
exporters: {file: {path: /var/log/agent-otel/logs.jsonl}}
service: {pipelines: {logs: {receivers: [otlp], exporters: [file]}}}
```

Run the agent through `agent-tag run` or `wrap`: they merge `agent_tag.id`, `agent_tag.kid`,
`agent_tag.launch_id`, `gen_ai.agent.id` and `gen_ai.agent.name` into `OTEL_RESOURCE_ATTRIBUTES`, so
the agent labels its own records with the launch (see [attach](attach.md#opentelemetry)).
For an attached agent `integrate` puts the tag, not the launch, into the managed settings.
Claude Code removes `OTEL_*` variables from the processes it starts; the export itself is the
agent's own and is not affected. A user can set the exporter to `none` unless managed settings pin
it, which is the same limit as for hooks.

### What is mapped

| Agent | Event | Action record |
| --- | --- | --- |
| Claude Code | `claude_code.tool_decision` | `phase: pre`, `decision` `allow` for `accept`, `deny` for `reject`; `call_id` is the `tool_use_id`, the same id Claude Code gives its hooks |
| Claude Code | `claude_code.tool_result` | `phase: post`, `status` `ok` or `error` from `success` |
| Claude Code | `claude_code.user_prompt` | a record of class `prompt`, tool `user_prompt`, summary `N characters`; not a tool call |
| Codex | `codex.tool_decision` | `phase: pre`, `decision` `allow` for `approved*`, `deny` for `denied*`, `timed_out` and `abort`; `call_id` from `call_id` |
| Codex | `codex.tool_result` | `phase: post`, `status` from `success`; an MCP call carries `mcp_server` |
| Codex | `codex.user_prompt` | as for Claude Code |

Every other event of these agents (API requests, errors, SSE events) is not an action; it still
shows that the agent's stream reached the file. A record of another source is skipped. A decision
word the importer does not know is recorded as `ask`, never as `allow`. The event name is kept in
`event`, and every record is marked `"source":"otel"` ([record format](audit.md#the-record)).

Records join a launch in this order: the `agent_tag.launch_id` of the record or its resource; else
the session id (`session.id` of Claude Code, `conversation.id` of Codex) of another record that has a
launch id, from the hook or from the same export; else the tag id (`agent_tag.id` or
`gen_ai.agent.id`), when exactly one launch used that tag. What does not join is counted as
`unattributed`. The tool call of a hook and the same call in the export (same session and call id)
are two sources of one call: `reconcile` lists both, and `top` shows one row marked `both`.

### Nothing is copied that the hook would not record

An agent's export is richer than a hook record, and some of it is sensitive: Claude Code includes
the user's e-mail address in every event, `OTEL_LOG_USER_PROMPTS=1` adds the prompt text,
`OTEL_LOG_TOOL_DETAILS=1` adds the tool input and the error text, and Codex's `codex.tool_result`
**always** exports the tool arguments and a preview of the output, whatever the user's settings
(`codex-rs/otel/src/tool_result.rs`). The importer reads names, ids, counts and the details the
hook summarizes, and nothing else:

- prompt text, tool arguments, tool output, error messages and e-mail addresses are never copied,
  whether the agent redacted them (`<REDACTED>`, `[REDACTED]`) or not;
- a record has no `args` and no `args_sha256`: what an agent exports of its arguments is cut, so a
  digest of it would not match the hook's;
- the summary is only what `agent-tag hook` writes without `--record-args`: the program of a shell
  command (without variable assignments), the file path, the web host, `server/tool` for MCP, and
  it is empty when the agent exported no tool details. Nothing is invented when the details are off;
- Claude Code names every MCP tool `mcp_tool` unless the details are on: the record says class
  `mcp` and names no server.

The test `TestRedactedFieldsStayRedacted` feeds files that hold prompt text, secrets in commands and
in tool input, tool output and an e-mail address, and fails if any of it reaches a record.

### The finding `unaudited-session`

`reconcile` reports a **verified** agent whose launch no action record and no OpenTelemetry stream
names: a session of which nobody can say what it did. It is a finding only when an audit input was
given (`--action-log` or `--input otel:`), because without one nothing was looked for, and only for
an agent process the telemetry recorded. A launch whose export holds no tool events but exists
counts as a stream. The finding says where the audit has a gap (an agent without hooks and without
an export, hooks that are switched off, a file that was not shipped), not that the agent did
something. It is in the report's *What to do* list and in `reconcile --format otlp`.

## Out: verdicts as OpenTelemetry log records

```sh
agent-tag reconcile --input sysmon:events.jsonl --format otlp > verdicts.otlp.jsonl
agent-tag report --otlp verdicts.otlp.jsonl            # also writes the report files you asked for
```

Output is one `ExportLogsServiceRequest` on one line (what the collector's `otlpjsonfile` receiver
reads): one resource per host (`service.name` `agent-tag`, `service.version`, `host.name`), one scope,
and one log record per agent process (`eventName` `agent_tag.verdict`) followed by one per finding of
the action correlation (`agent_tag.finding`). `reconcile --out DIR --format otlp` also writes
`reconcile.otlp.json`.

| Attribute | On | Meaning |
| --- | --- | --- |
| `gen_ai.agent.id` | verdicts of a claim that holds | the tag id |
| `gen_ai.agent.name` | verdicts of a claim that holds | the agent name of the tag |
| `agent_tag.verdict` | verdict | `verified`, `other-owner`, `claim-invalid`, `untagged` |
| `agent_tag.reason` | verdict | why a claim does not hold |
| `agent_tag.mine` | verdict | the tag is of one of your keys |
| `agent_tag.claimed_tag_id`, `agent_tag.claims_my_key` | `claim-invalid` verdicts | the tag id the process claims; instead of `gen_ai.agent.id`, because the claim is the process's word, not the agent's identity |
| `agent_tag.frameworks` | verdict, finding | the MITRE ATLAS and OWASP ids of the record (`AML.T0012 AML.M0026 ASI03 NHI1:2025`), space separated; absent when it has none ([threat model](threat-model.md)) |
| `agent_tag.owner`, `agent_tag.kid`, `agent_tag.launch_id`, `agent_tag.launch`, `agent_tag.lapse`, `agent_tag.catalog_agent` | verdict | owner, key id, launch id, launch mode (`run`, `wrap`, `attach:<kind>`), why a held tag no longer holds (`revoked`, `expired`), the catalog agent |
| `process.pid`, `process.executable.path`, `process.creation.time` | verdict | the agent process |
| `agent_tag.finding`, `agent_tag.detail`, `agent_tag.calls` | finding | the finding (`unknown-launch`, `tag-mismatch`, `host-mismatch`, `unaudited-session`), its text and the calls it covers |

Severity: `claim-invalid` is ERROR (17), `untagged` and a lapsed tag WARN (13), the rest INFO (9);
findings are WARN. The record's time is when the verdicts were decided.

**Stability.** `gen_ai.agent.id` and `gen_ai.agent.name` are attributes of the OpenTelemetry GenAI
semantic conventions, which moved to [open-telemetry/semantic-conventions-genai](https://github.com/open-telemetry/semantic-conventions-genai)
and released **v0.1.0 on 2026-11-21**, with every attribute at stability *Development*. The names
here are pinned to that release (`otel.SemconvVersion`); a later release may rename them, and then a
new agent-tag version follows. The convention defines `gen_ai.agent.id` for the stable identifier of
a *hosted* agent resource; a tag id is the stable identifier of an agent identity, which is the
reading agent-tag takes, and it is also what `OTEL_RESOURCE_ATTRIBUTES` already carries. The
`agent_tag.*` attributes are agent-tag's own namespace and follow the [record format](audit.md) rules.
`eventName` is the member of the log record of OTLP 1.5 and later; an older receiver that ignores
unknown members drops it.

## Limits

These are in [limits](limits.md) too.

- **Fixtures follow the vendor documentation.** The files in `internal/telemetry/otel/testdata`
  are written from the Claude Code monitoring reference (read 2026-12-06; version 2.1.336 era) and
  the Codex source (`openai/codex` at commit `a4f5ee362b77`), not recorded from a live agent.
  Use the manual checklist in [audit](audit.md#manual-checklist) with `OTEL_LOGS_EXPORTER=console`
  or a collector to compare.
- **An export is the agent's word.** The file is written by the agent's own process and shipped by a
  collector: whoever controls them can leave records out or write others. `reconcile` joins records to
  a launch it can verify and flags mismatches, as for the hook, and cannot say more.
- **Codex's decision does not say what a tool is.** A Codex `tool_decision` names the tool and its
  namespace, not whether it is an MCP tool, so its record has class `other`; the `tool_result` knows
  the MCP server. `top` shows the class of the result.
- **No arguments.** By design; see above. A summary needs the agent's tool details switched on.
- **Resource attributes need the launch.** An agent that was not started by `run` or `wrap` (an
  attached agent) has no `agent_tag.launch_id`; it joins by session id or by a tag with one launch.
- **Event names change.** Claude Code adds events several times a week and documents some
  attributes as version-dependent; an event this reader does not know is skipped, not an error.
- **Files only.** No OTLP receiver, no gRPC, no protobuf, no push to a collector. The writer's
  output is for a collector to read.

## Validation

- **Mapping**: a recorded session of Claude Code and of Codex (`testdata/*.otlp.jsonl`) maps to the
  golden action records (`testdata/*.actions.golden`), each of which is checked with the strict
  `audit.Decode`; the decisions, statuses, classes, MCP names and Codex's command vector are
  asserted.
- **Redaction**: `TestRedactedFieldsStayRedacted`, above.
- **Hostile input**: a 1 MiB attribute value is cut at 16 KiB, 50 levels of nested arrays at 4, lines
  that are not JSON are skipped, and a record without a time is skipped and counted.
- **Output**: golden files for the OTLP writer (`internal/telemetry/otel/testdata/verdicts.otlp.golden`)
  and for the verdicts of two reconcile scenarios (`internal/reconcile/testdata/*.golden.otlp.json`);
  the output is read back by the same reader.
- **Join and finding**: `internal/reconcile/otel_test.go`.
- **End to end** (`e2e/otel_test.go`): a stub agent under `agent-tag run` writes an OTLP file with
  the resource attributes `run` set; `reconcile --input otel:`, `audit import` (once, then again
  with nothing added) and `reconcile --format otlp` are run on the real binary, a second launch with
  no export is the `unaudited-session` finding.
- **Terminal**: golden screens of the Activity timeline tab ([top](top.md#the-activity-timeline-tab)).
