# SIEM event formats: OCSF, CEF and LEEF

agent-tag can write what it knows as events a SIEM ingests, not only as lookup tables: **OCSF 1.10**
(JSON lines), **CEF** and **LEEF 2.0** (one line each, for a syslog or file input). One event model
stands behind all three, so a verdict, a finding, an enforcement record, a tool call, an approval and a
gateway decision carry the same facts in every format.

| Command | What it writes |
| --- | --- |
| `agent-tag reconcile --input ... --format ocsf\|cef\|leef` | One event per agent (its verdict) and one per finding of the report: an agent row's findings, the gateway, action and inventory findings. With `--out <dir>` the events go to `events.ocsf.ndjson`, `events.cef` or `events.leef` next to the other files. |
| `agent-tag scan --format ocsf\|cef\|leef` | The same for the agents running on this machine now. |
| `agent-tag audit export --format ocsf\|cef\|leef` | What the launch log, the action log, a gateway log (`--gateway-log`) and the approvals directory record, ordered by time: verdicts and enforcement records of `watch`, every tool call, every approval, every gateway decision. `--since`, `--until`, `--out`. The logs are only read. |
| `agent-tag report ... --ocsf <file>` (`--cef`, `--leef`) | The verdicts and findings of a fleet report; `-` for stdout. |
| `agent-tag evidence export --format ocsf\|cef\|leef` | The same events as `audit export` gives for the window, as `events/events.ocsf.ndjson` (or `.cef`, `.leef`) in the bundle, covered by the signed manifest. |

```sh
agent-tag audit export --format ocsf --since 2026-12-01T00:00:00Z --out events.ndjson
agent-tag reconcile --input sysmon:sysmon.jsonl --format cef > agent-tag.cef
```

These commands write files and standard output. To send the same events on, `agent-tag forward`
([Connectors](connectors.md#event-targets-agent-tag-forward)) follows the logs and sends each record
to Splunk HEC, the Azure Monitor Logs Ingestion API, syslog (with a CEF, LEEF or OCSF payload from
this page) or an OTLP endpoint, from a cursor that survives a restart. Splunk and Sentinel get the
flat record of the event (the columns of the Sentinel table `AgentTag_CL`) instead, which carries the
same ids and fields: [Splunk](connectors/splunk.md), [Microsoft](connectors/microsoft.md#sentinel-logs-events-to-agenttag_cl).

## The OCSF version pin

The events follow **OCSF 1.10.0**, released 2026-11-20 as
[`ocsf/ocsf-schema` tag `1.10`](https://github.com/ocsf/ocsf-schema/releases/tag/1.10), commit
`2d209039d9c476ab76e83fb58b6f99374d40a994`. Every event says so in `metadata.version`. A trimmed copy
of that schema is in [`internal/siemfmt/testdata/ocsf-1.10`](../internal/siemfmt/testdata/ocsf-1.10/SOURCE.md):
the event classes 1001, 1007, 2004 and 6003 with the classes and profiles they extend, and the objects
the events use (`ai_agent`, `ai_capability`, `ai_status`, `delegation`, `attack`, `evidences`,
`finding_info` and the objects below them), byte for byte as in the commit, and a dictionary cut to
the attributes of those files. `go test ./internal/siemfmt ./internal/reconcile` validates every golden
event and every event of the reconcile scenarios against it
([`ocsfschema`](../internal/siemfmt/ocsfschema/schema.go), a validator of about 600 lines, since OCSF
publishes none for Go): every attribute is defined by the class, its profiles or the object; a profile's
attributes appear only when `metadata.profiles` lists the profile and the class allows it; required
attributes are present; types, enums and their captions hold; and nothing outside `unmapped` is free-form.
A vendored file that no event uses fails the test, so the copy stays as small as the encoder.

## Which event is which class

| agent-tag | OCSF class | Why |
| --- | --- | --- |
| Verdict of an agent process (`verified`, `other-owner`, `claim-invalid`, `untagged`) | **Detection Finding** (2004), activity Create | It says whether a claim holds. A SOC alerts on class 2004; `is_alert` is true from severity Medium on. |
| Finding (`unsafe-mode`, `lifecycle-ancestor`, gateway, action and inventory findings, `unaudited-session`) | **Detection Finding** (2004) | The same, about how an agent was started or what does not add up. |
| Enforcement record (`watch --enforce`, `enforce`) | **Detection Finding** (2004) with the `security_control` profile: `action_id` and `disposition_id` say what was done (Denied and Blocked for a stopped agent, Allowed and Detected for report mode) | The action taken on a finding. |
| Tool call, class `shell` | **Process Activity** (1007), activity Launch | A command an agent started. |
| Tool call, class `file` | **File System Activity** (1001), activity Read, Update, Create or Delete by the tool's name, else Other | A file tool. |
| Tool call, class `mcp`, `web`, `other`, and a user prompt of an OpenTelemetry stream | **API Activity** (6003) | An MCP tool, a web fetch or any other tool is a call to an API. |
| Approval and approval request | **API Activity** (6003), activity Other (`Approval`) | A person's decision about a held call; the call itself is its own event. |
| Gateway decision | **API Activity** (6003), activity by HTTP method | A model API request the gateway forwarded, rejected or could not serve. |

Two places where the OCSF names are not what you may expect:

- **6003 is "API Activity".** Category 6 is called *Application Activity*; the class with uid 3 in it
  is *API Activity*. The roadmap says "Application Activity (6003)"; the class is API Activity.
- **OCSF 1.10 puts the `ai_operation` profile on the System and Application categories (its
  changelog for 1.9 adds Network and IAM), not on Findings.** A Detection Finding has no top-level `ai_agent`. Its `evidences`
  object has one (`evidences[0].ai_agent`, recommended), so a verdict and a finding carry the agent
  there, with the process in `evidences[0].process`. The tool calls, approvals and gateway decisions
  are in classes that take the profile and have `ai_agent`, `ai_capability` and `ai_status` at the top.
  Draft class 6009 (below) would change this.

## Fields

| Fact | OCSF | CEF and LEEF |
| --- | --- | --- |
| Agent id (the tag id) | `ai_agent.uid` | `cs1` (`cs1Label=agentId`) |
| Launch id (32 hex digits) | `ai_agent.uuid`, written as a UUID | `cs5` (`launchId`) |
| Agent name (the tag's `agent`, else the catalog's name) | `ai_agent.name` | in `msg`, `app` is the kind |
| Agent kind (`claude-code`, ...) | `ai_agent.type_id` 99 (Other) and `ai_agent.type` | `app` |
| Session id | `ai_agent.instance_uid` | `cs6` (`sessionId`) |
| Owner | `unmapped.agent_tag.owner` (1.10 has no `vendor_name` on `ai_agent`) | `cs2` (`owner`) |
| Verdict, or the nearest outcome (the hook's decision, an approval's state, a gateway decision, an enforcement's outcome) | `unmapped.agent_tag.verdict` and `finding_info.types` | `cs3` (`verdict`) |
| Framework ids (MITRE ATLAS, ATLAS mitigations, OWASP Agentic, LLM and NHI) | ATLAS techniques in `finding_info.attacks[]`, OWASP in `unmapped.owasp`, ATLAS mitigations in `unmapped.agent_tag.atlas_mitigations` | `cs4` (`frameworks`), space separated |
| Time | `time` (milliseconds) | `rt` (CEF, milliseconds), `devTime` (LEEF) |
| Severity | `severity_id` | `sev` and the CEF severity, 0 to 10 |
| Process (pid, name, start, image, SHA-256, account) | `evidences[0].process`, `process` of a Process Activity | `spid`, `sproc`, `filePath`, `fileHash`, `suser` (`usrName` in LEEF) |
| Device | `device.hostname` | `dvchost` |
| Event id | `metadata.uid`, `finding_info.uid` (a hash of what the event is about: the same event written twice has the same id) | `externalId` |
| Hook decision | `ai_status.permission_result_id` (Allowed, Denied; any decision that starts with `denied` is Denied) and, for a call the tool scope or a deny rule found something in, `unmapped.agent_tag.scope` (state, whose scope, matcher, value) | `outcome` |
| Tool | `ai_capability` (`name`, type Tool, source MCP or Function, `service.name` for the MCP server) | `act`, `fname` |
| Delegation receipts | `delegation.uid` (the last receipt) and `parent_uid` where the source lists the receipts (gateway decisions); `unmapped.agent_tag.delegation` has the chain hash, depth and sub-agent, also on findings | not written |

An **ATLAS id** becomes an `attack` object: `technique.uid` is the ATLAS technique (a sub-technique
such as `AML.T0034.002` has the technique `AML.T0034` and the `sub_technique`), `tactic.uid` the ATLAS
tactic, one object per tactic of the technique, with `version` `v2026.11` (the release in
[`rules/frameworks.json`](../rules/frameworks.json)) and the page on atlas.mitre.org. The `attack`
object of OCSF was written for ATT&CK and says in its description that it takes ATLAS too; the `AML.`
prefix tells a consumer which.

### Severity

| Severity | When |
| --- | --- |
| Informational | a verified agent, an allowed tool call, an approved request, a forwarded gateway request |
| Low | an agent of another trusted owner, an unsafe mode the tag allows, a failed tool call, a call the scope would have denied in report mode, a gateway error |
| Medium | an untagged agent, an unsafe mode the tag does not allow, a tool call that a rule or the tag's scope denied (`deny`, `denied:scope`, `denied:rule`), a pending approval, a rejected gateway request, an enforcement in report mode |
| High | a claim that does not hold, `lifecycle-ancestor`, a launch the gateway does not know, an agent that was stopped |
| Critical | an agent that could not be stopped |

## CEF and LEEF

```
CEF:0|agent-tag|agent-tag|0.36.0|verdict:claim-invalid|agent-tag verdict: claim-invalid (bad-signature) - build-bot|8|rt=1796558400123 dvchost=build-1.example.com app=claude-code ... cs1=agt2_9f8e... cs2=Petr cs3=claim-invalid cs4=AML.T0073 AML.T0074 ASI03 cs5=0a1b... cs1Label=agentId ...
LEEF:2.0|agent-tag|agent-tag|0.36.0|verdict:claim-invalid|x09|devTime=2026-12-06T12:00:00.123Z<TAB>devTimeFormat=...<TAB>cat=verdict<TAB>sev=8<TAB>...
```

The signature id (CEF) and event id (LEEF) is `<kind>:<what>`: `verdict:claim-invalid`, `finding:unsafe-mode`,
`enforcement:stop`, `action:shell`, `approval:pending`, `gateway:rejected`. Only the fields that have a
value are written.

- **CEF** (ArcSight, CEF version 0). In the header `\` and `|` are escaped with a backslash. In an
  extension value `\` and `=` are, and a line break is written as `\n` or `\r`; only a value can span
  lines that way, so a record is always one line. Source: the *CEF Implementation Standard* (SIEM
  SmartConnector, version 27).
- **LEEF 2.0** (IBM QRadar). The sixth header field names the delimiter of the attributes, `x09`, the
  tab. LEEF defines no escaping for values: a value cannot hold a tab or a line break, so both become a
  space, and a pipe in a header field becomes a slash. Source: IBM's *LEEF event components* page.

## Text from outside

What reaches an event from an agent or its logs (a command's first word, a path, an MCP server and tool
name, a gateway path, a detail text) is cleaned before it is written, in every format: invalid UTF-8,
control characters and format characters (bidirectional overrides, zero-width characters, line and
paragraph separators) are dropped, line breaks and tabs become one space, and each field is cut at a
fixed length (1024 bytes for messages, details and summaries, 256 for names, paths and hosts, 128 for
ids) on a character boundary. A megabyte of summary is a kilobyte in the event, and an agent cannot
write a second CEF line, a LEEF attribute or an OCSF attribute through a tool name. The CEF and LEEF
escaping is applied after that, as a second line of defence. The tests feed all of it hostile text
([`internal/siemfmt`](../internal/siemfmt/siemfmt_test.go)).

The events hold less than the logs: no prompt text and no tool arguments, not even the ones an action log
has from `--record-args`; the digest of the arguments is in `unmapped.agent_tag.args_sha256`. The owner's
name and the purpose of a tag are in the events.

## Class 6009, when it is released

[`ocsf-schema` pull request 1856](https://github.com/ocsf/ocsf-schema/pull/1856) (a draft at the time of
writing, 2026-12-06) proposes an `AI Agent Activity` class, uid 6009, with session, sub-agent, prompt,
permission request and tool-use activities, and
[1855](https://github.com/ocsf/ocsf-schema/pull/1855) proposes the `ai_operation` profile on Findings.
Neither is in 1.10, so neither is used. When a release has them: the verdicts and findings get the
profile and a top-level `ai_agent`, the prompt records and approvals become the new class's activities,
and the vendored copy moves to that release.

## Not tested against

The events pass the schema check of this repository and nothing else: no Splunk, Sentinel, QRadar,
Elastic, Amazon Security Lake or Tenzir was fed with them. The CEF and LEEF lines follow the documents
named above and were checked with a parser written from them. See [limits](limits.md#siem-event-formats).
