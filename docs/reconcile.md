# Reconcile: verify what your EDR recorded

An EDR records the agent-tag launcher's command line, so a detection rule can read the tag id on
it. It cannot check the tag's signature, so whatever a rule finds there is a claim. `agent-tag
reconcile` is where the claim is checked: off the endpoint, by the owner, against facts the EDR
recorded from the operating system and a process cannot forge about itself. Those facts are the
image hash or code signer of the launcher and of the agent, the parent chain, the account, the
device and the start time.

It reads process telemetry exported from Microsoft Defender, Sysmon, CrowdStrike Falcon, osquery or
Elastic, plus agent-tag's own launch log. It rebuilds the process trees and decides one verdict
per agent process, and it writes the verdicts as JSON, as a CSV lookup table for your EDR, and as
a Markdown summary.

Reconcile reads files and needs no network. It fetches only the registries you name with
`--registry`. It runs on any of the three operating systems, whatever the telemetry came from.
With connectors (`--from` and `--push`) it pulls the telemetry from the EDR or SIEM API itself and
pushes the verdicts back, on a schedule; see [connectors.md](connectors.md).

## Quick start

On the owner's machine, publish the registry and vouch for your agent-tag build. Reconcile accepts
a launcher only if its image hash is a build that you, or the machine policy, vouch for:

```sh
agent-tag publish --to ./registry --launcher "$(command -v agent-tag)"
```

Export process telemetry. For Defender, run [`rules/kql/reconcile-export.kql`](../rules/kql/reconcile-export.kql)
in advanced hunting and export the result. Then reconcile:

```sh
agent-tag reconcile --registry https://example.com/alice/registry \
    --input defender:processes.csv --input launchlog:launches.jsonl --out verdicts/
# 12 agents: 9 verified (7 mine), 1 other owner, 1 claim invalid, 1 untagged
# wrote reconcile.json, lookup.csv and summary.md in verdicts/
```

Without `--out`, reconcile prints the summary, or `--format json` or `--format csv`, to stdout.

Two things to set before the owner rules are useful: replace the placeholder key id
(`000000000000`) with the 12 character key ids `agent-tag keygen` printed (they match both the old
`agt_` and the new `agt2_` tag ids), and decide how you want to map key ids to owner names
(`OwnerKeys` in the inventory query).

## Verdicts

Each agent process gets one verdict, and every process it starts inherits it: tools, MCP servers
and package scripts.

| Verdict | Meaning |
| --- | --- |
| `verified` | The launch is valid, and the tag's key is yours (`mine: true`). Without a key set of your own, every valid launch is `verified`. |
| `other-owner` | The launch is valid, but the tag belongs to another owner you trust. |
| `claim-invalid` | The process claims a tag, and the claim fails. `reason` says why. |
| `untagged` | A known agent (see the [catalog](../catalog/README.md)) with no agent-tag launcher among its recorded ancestors and no `agent-tag attach` below it. |

Reasons for `claim-invalid`, in the order they are checked. The first one that fails is reported:

| Reason | The check that failed |
| --- | --- |
| `launcher-not-genuine` | The process that claims the tag does not run a known agent-tag build. The EDR recorded neither its image hash in the known builds nor a valid signature of an accepted publisher. This is lab attack A: a fake `agent-tag` binary, or any process that writes `run --tag <id>` on its command line. |
| `unknown-tag` | The tag id is in no registry or store that reconcile read, or the tag is signed by a key you do not trust. |
| `bad-signature` | A signed tag on the command line is malformed or its signature does not verify. |
| `expired`, `not-yet-valid` | The tag was not valid when the process started. |
| `revoked` | The tag was revoked before the process started. A revocation after the start is a note and the row's `lapse`, not a failure. Revocation times have a resolution of one second, and a revocation within the second the process started counts as before it. |
| `binding-mismatch:host` | The EDR's device name is not among the tag's `hosts`. |
| `binding-mismatch:user` | The account the EDR recorded is not among the tag's `users`. |
| `binding-mismatch:exe` | The image the EDR recorded for the launched process does not match the tag's `exe`. This is lab attack B: a stolen tag with the wrong binary. |
| `binding-mismatch:launch` | The tag's `launch` modes do not allow how it was applied: `run`, `wrap`, or `attach:<kind>` for the agent kind of the attached process. |

Every verdict that found the tag shows its owner, agent and purpose, the failing ones included.
`claims_my_key` marks a launch that claims one of your keys, whether or not the claim holds: an
invalid claim to your key is someone posing as your agent.

`lapse` (`revoked` or `expired`, with `lapse_at`) marks an agent whose claim held when it started
and no longer holds now: the verdict stays the one as of the launch, and the note says what
happened since. A live scan and `agent-tag watch --enforce` act on it
([Enforce](scan.md#enforce-revocation-that-reaches-running-agents)); for exported telemetry it is
information only.

## How a verdict is decided

1. **Process trees.** Events are merged into processes by device, process id and start time
   (within 2 seconds, because sources round differently), or by the telemetry's own process id
   (Sysmon `ProcessGuid`, Elastic `process.entity_id`, Falcon `TargetProcessId`). A parent is found
   by its entity id, or by process id and start time. Without a recorded parent start time, the
   parent is the latest process with that id that started before the child. Several inputs about
   the same machines join into one tree. A device recorded by its short name (the launch log,
   Falcon) joins the one fully qualified name in the input that starts with it.
2. **Who is who.** A *launcher* is any process whose command line has the shape `... run ... --tag
   <tag>` (also `wrap` or `attach` instead of `run`, and `-tag` and `--tag=`), with `--tag` among
   the launcher's own flags, before `--` or the agent's command, whatever its image is called, or
   that a launch log record names as the launcher. The process a `run` or `wrap`
   launcher starts is the *agent* of the launch. An `attach` launcher vouches for the agent
   *above* it instead (see [Attach](#attach)). A process
   that the catalog recognizes, outside any launch, is an *untagged agent*. It is recognized by
   its image name, the original file name of a renamed Windows binary, an interpreter whose command
   line names the agent's package (`node .../@anthropic-ai/claude-code/cli.js`), or `cmd.exe`
   running the agent's npm shim (`claude.cmd`). Every other process belongs to the launch or agent
   above it. The nearest launcher wins, so an agent that starts `agent-tag run` for another tag
   starts a launch of its own.
3. **The tag.** It comes from the launcher's command line: a tag id, or the signed tag itself,
   which reconcile warns about. When the command line names a tag file, the id comes from the
   launch log. A tag id is resolved like `verify` does: in your store, then in the pulled
   registries and the ones given with `--registry`. Revocation lists come from the same places,
   plus `--revocations` and the machine policy. The newest list per key is used, and reconcile
   refuses a list older than one this machine has seen. It does not record the lists it reads,
   so a registry given for one run does not change what later commands require.
4. **Genuine launcher.** The launcher's image SHA-256 must be one of these:
   - a hash in the machine policy's `launcher_hashes`;
   - a hash in the `launcher_hashes` of the claimed key's own registry (an owner vouches for
     launchers of its own tags only, and an expired registry vouches for nothing);
   - a file or hash given with `--launcher`.

   Telemetry that records only a SHA-1 matches a build given as `--launcher <file>`, or a build
   named with `--hash-file <file>`, which maps its SHA-1 to its SHA-256. A launcher also counts
   with a valid code signature of a publisher given with `--launcher-signer`, for signed release
   builds. agent-tag publishes no signed builds today.
5. **Validity at the start.** Expiry, issue time and revocation are evaluated as of the process
   start time, not as of today. Reconciling last month's telemetry gives last month's answer, with
   a note when the tag has expired or been revoked since.
6. **Bindings against EDR facts.** The tag's `hosts` are matched against the device the EDR
   recorded. A short name on either side is compared with the first label of the other, because
   the launcher on Windows and some EDRs see only the short name. `users` are matched against the
   account of the launched process, or of the launcher when the launched process has none. `exe`
   is matched against the launched process's image: its SHA-256, or the SHA-1 alias from
   `--launcher` or `--hash-file`, its signer and its Apple team id. A fact that the telemetry
   does not record never satisfies a binding. For example, Sysmon records the account name but no
   SID, so a tag bound only with `sid:` fails there; bind such tags with `user:` too.

**Delegation receipts.** A launch under [delegation receipts](receipts.md) (`run --receipt`) has the
receipt, chain hash, depth and sub-agent in its launch log record, and `reconcile` shows them in the
launch's rows (`receipt`, `chain`, `chain_depth`, `sub_agent`; the `chain` column is the same hash the
gateway's launch certificate and log carry, so a launch and its gateway requests can be joined on it).
The only thing it checks is revocation: a receipt id of the chain that a revocation list revoked
before the process started makes the claim `claim-invalid` (`revoked`); one revoked later is a `revoked`
lapse, like a tag. The ids come from the launch log, which is a claim; the receipts are not in EDR
telemetry, so reconcile cannot check the chain's narrowing or signatures. A command line that has
`--receipt` and no `--tag` is a launcher too; the tag id comes from the launch log.

**The launch log is a claim too.** The launcher writes `launches.jsonl` about itself, and anything
running as the user can append to it. Reconcile uses it only as a join key: the tag id of a
tag-file launch, the launch id, and a launch the EDR export missed. Facts in it never make a
launcher genuine and never satisfy a binding. A launch known only from the launch log is
`launcher-not-genuine`. There is one narrow exception. EDRs record the interpreter of a script
agent, never the script. So a script hash from the launch log counts for an `exe` binding when the
image hash the EDR recorded equals the image hash in the same log record.

### Attach

`agent-tag attach` runs from an agent's session-start hook, so the EDR records it **below** the
agent: `claude -> agent-tag attach --agent claude-code --tag agt2_...`, or with a shell in between
for agents that run hooks through one (`codex -> sh -c ... -> agent-tag attach ...`). See
[attach.md](attach.md).

- **The agent** is the process the attach vouches for. Reconcile finds it along the attach's
  recorded parents the way `attach` itself does: the nearest process the catalog recognizes as
  the `--agent` kind (any kind without `--agent`); for a kind the catalog does not know, such as
  `cursor`, the nearest process that is not a shell. When the launch log's `attach` record names
  one of those parents by process id and start time, that one is the agent.
- **What is checked** is the same as for a launch: the attach process must run a genuine
  agent-tag build, the tag must be known and signed, and the bindings are matched against the
  agent the EDR recorded (its account, image and device). Validity and revocation are judged as
  of the attach's start, because an agent may have run for days before its hook ran. The launch
  binding must allow `attach:<kind>`, where the kind is the catalog's kind of the recorded agent.
- **Who gets the verdict**: the agent, and the processes it starts after or before the hook (MCP
  servers, tools), unless they belong to a launch of their own. The attach process is a row of its
  own, role `launcher`.
- **Several attaches** of the same agent (a hook per session, `/clear`, fail-closed prompts): the
  first that holds decides, and the others are notes on the agent. An attach below an agent that
  `run` or `wrap` started does not change that launch's verdict; when it does not hold, or claims
  another tag, it is noted on the agent.
- **An attach without a recorded agent** (its parents are missing from the export) is judged on
  its own row, with a note; a tag with an `exe` binding fails there, because the executable it
  binds was not recorded.
- **Default tags**: an `agent-tag attach` or `agent-tag wrap` without `--tag` (the tag comes from
  the machine policy) counts only when its image is named `agent-tag`, and its tag id comes from
  the launch log.
- **An attach the EDR did not record** has no recorded parent: its agent is the process the launch
  log names, and the claim is `launcher-not-genuine`, as for a launch known only from the log.

What it cannot show: whether the hook was enforced. An agent whose user removed the hook is
`untagged`, which is the point, but an agent whose user ran `agent-tag attach` by hand below it,
as the bound account, is `verified`.

## Inputs

Give each file as `--input <format>:<file>` (`-` reads stdin). Give as many as you have: several
products, several time slices, and the launch logs of the endpoints. Records that are not process
creations are skipped, and records that cannot be placed are listed under "Input problems".
Every adapter was written from the vendor's documented schema and tested with synthetic fixtures
(`internal/telemetry/<format>/testdata`). **None has been tested against data from a live tenant
yet.**

| Format | Product and export | Notes |
| --- | --- | --- |
| `defender` | Microsoft Defender XDR advanced hunting, `DeviceProcessEvents` | See below |
| `sysmon` | Sysmon event 1 from the `Microsoft-Windows-Sysmon/Operational` log | See below |
| `falcon` | CrowdStrike Falcon `ProcessRollup2` / `SyntheticProcessRollup2` | See below |
| `osquery` | osquery `process_events` (Linux) and `es_process_events` (macOS) | See below |
| `elastic` | Elastic Common Schema process events (Elastic Defend and others) | See below |
| `agentsinfo` | Microsoft Defender XDR advanced hunting, `AgentsInfo` (an inventory, not process starts) | See [Defender's inventory](#defenders-inventory-of-local-agents-agentsinfo) |
| `launchlog` | agent-tag's `launches.jsonl` (spec section 7.5) | Self-reported; see above. The `agent-start`, `agent-change` and `agent-stop` records of `agent-tag watch` are skipped. |
| `otel` | An agent's own OpenTelemetry export: an OTLP JSON logs file (one export request per line) with the tool events of Claude Code or Codex. **Not process telemetry**: it joins the launches like an action log. | See [Action logs](#action-logs) and [OpenTelemetry](opentelemetry.md). |
| `github-audit` | The audit log export of a GitHub enterprise or organisation (`gh api --paginate /orgs/<org>/audit-log`, JSON or NDJSON). **Not process telemetry**: it judges the sessions of cloud agents. | See [Cloud agents](#cloud-agents) and [cloud-agents.md](cloud-agents.md). |
| `git` | A git repository, given as its directory: `--input git:<path>` reads the commits with `git log` and their trailers. **Not process telemetry**: it attributes commits to cloud agents. | See [Cloud agents](#cloud-agents) and [cloud-agents.md](cloud-agents.md). |
| `events` | The normalized event format, one JSON object per line | [Schema](schema/process-event.schema.json). Write your own converter for any other product. `agent-tag scan --events <file>` writes a machine's process table in this format ([scan.md](scan.md#a-snapshot-for-reconcile)). |

### Microsoft Defender XDR (`defender`)

1. Run [`rules/kql/reconcile-export.kql`](../rules/kql/reconcile-export.kql) in advanced hunting.
   It is a hunting query, not a detection. Set `lookback` and `windowEnd` (UTC).
   - It lists process creations of known agents, of launchers, of any process with a launch
     claim on its command line, and of the processes those start.
   - It joins `DeviceFileCertificateInfo` on SHA-1 to add the code signer of each process and of
     its parent.
2. Advanced hunting returns at most 100,000 rows, and keeps 30 days of data (90 with an eligible
   licence). Page by time window, then give all slices to one run.
3. Save the result:
   - The portal's Export writes an Excel workbook. Save the sheet as CSV (UTF-8), with the
     datetime columns in ISO 8601.
   - Or run the query through Microsoft Graph `security/runHuntingQuery` or the Defender for
     Endpoint API and save the JSON response.

The reader takes CSV with a header row, the Graph response (`schema`/`results`), the older API
response (`Schema`/`Results`), and a JSON array or one row object per line.

What Defender does not record:

- **SHA-256 is "usually not populated"**; Defender has SHA-1. A launcher counts by SHA-1 when it
  was given as `--launcher <file>`. An `exe` binding by SHA-256 matches through a SHA-1 alias from
  `--launcher` or `--hash-file`.
- **No signature columns for the created process.** The export query adds them from
  `DeviceFileCertificateInfo`. A hash without a certificate record is "signature not recorded",
  never "unsigned".
- **The grandparent is known by process id, name and start time only.**

Sources (read 2026-12-04):

- [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [DeviceFileCertificateInfo](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table)
- [limits](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- [Graph runHuntingQuery](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery)

### Sysmon (`sysmon`)

Export event 1 as XML on the Windows host:

```powershell
wevtutil qe Microsoft-Windows-Sysmon/Operational /q:"*[System[(EventID=1)]]" /f:xml /e:Events |
  Out-File -Encoding utf8 sysmon-events.xml
```

Or export it as JSON lines from a saved `.evtx` file with
[evtx_dump](https://github.com/omerbenamram/evtx), on any platform:
`evtx_dump -o jsonl Microsoft-Windows-Sysmon%4Operational.evtx > sysmon.jsonl`.

The reader takes UTF-8 and UTF-16, with or without an `<Events>` root, and evtx_dump's `json`,
`jsonl` and `--separate-json-attributes` output. The parent is joined by `ParentProcessGuid`.

What Sysmon does not record:

- **No SID**, only `User` (`DOMAIN\name`). Bind tags with `user:` as well as `sid:` if Sysmon is
  your evidence.
- **No code signature in event 1.** Configure `HashAlgorithms` with `SHA256`.
- **No parent start time.** The `ProcessGuid` join makes up for it.
- **Old events roll out.** The event log wraps, and your Sysmon configuration decides what is
  logged.

Sources (read 2026-12-04):

- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [evtx](https://github.com/omerbenamram/evtx) 0.12.2
- the event 1 field list of schema 4.90 at [logtriage.app](https://logtriage.app/reference/sysmon-events/1/) (third party)

### CrowdStrike Falcon (`falcon`)

Run [`rules/crowdstrike/reconcile-export.txt`](../rules/crowdstrike/reconcile-export.txt). It has a
LogScale / Next-Gen SIEM version and a legacy Event Search version, and it is an export query, not
a detection.

- Export all process records of the hosts for the window, not only agent-looking ones. The tree
  needs the shell, the launcher and the children.
- Save the result as CSV, a JSON array or NDJSON.
- `ComputerName` must be a column. Falcon Data Replicator files lack it, and the query shows how to
  add it from `aid_master_main.csv`.

What Falcon does not record in these events:

- **The parent is known by id and file name only**, unless the parent's own record is in the
  export.
- **`UserName` has no domain.** `sid:` and `uid:` bindings verify, `user:DOMAIN\name` does not.
- **No code signature.** Hashes are compared.
- **Images are kernel paths** (`\Device\HarddiskVolume3\...`). The hash and the file name are what
  matter.

Sources (read 2026-12-04):

- the ProcessRollup2 field list at [logtriage.app](https://logtriage.app/reference/crowdstrike-events/processrollup2/)
  (third party, citing Panther's schema and CrowdStrike's community queries)
- [CrowdStrike logscale-community-content](https://github.com/CrowdStrike/logscale-community-content)

CrowdStrike's own event dictionary is behind the console login and was not read.

### osquery (`osquery`)

Reads `process_events` (Linux, from the Audit subsystem) and `es_process_events` (macOS 10.15 and
newer, from EndpointSecurity). Enable the event tables first:

- On Linux, run as root with `--disable_events=false --disable_audit=false --audit_allow_config=true`,
  and stop `auditd`.
- On macOS, use `--disable_events=false --disable_endpointsecurity=false`, and give `osqueryd`
  Full Disk Access.

Neither table has a hash. The queries join the `hash` table, which hashes the file when the query
runs. Linux, with `osqueryi`:

```sh
osqueryi --json "
SELECT pe.time, pe.pid, pe.parent, pe.uid, pe.auid, u.username, pe.path, pe.cmdline, pe.cwd,
       h.sha256, h.sha1
FROM process_events pe
LEFT JOIN hash h ON h.path = pe.path
LEFT JOIN users u ON u.uid = pe.uid
WHERE pe.time > strftime('%s','now') - 86400;" > build-1.json
agent-tag reconcile --input osquery:build-1.json --device build-1.example.com ...
```

macOS: select from `es_process_events` with the same columns, plus `pe.event_type`,
`pe.original_parent`, `pe.username`, `pe.signing_id`, `pe.team_id`, `pe.cdhash` and
`pe.codesigning_flags`, with `WHERE pe.event_type = 'exec'`. Always select
`codesigning_flags`, because without it the signature is not recorded.

`osqueryi` output names no host, so pass `--device`, one host per file. `osqueryd` can also run the
same query from a pack on a short interval. The reconciler reads its results log as written:

- the event, batch (`diffResults`) and snapshot formats;
- string or numeric values;
- the device from `hostIdentifier`, or from a `hostname` decoration when the host identifier is
  a UUID.

What osquery does not record:

- **No hash at exec time.** The `hash` join hashes the file when the query runs. A binary that was
  replaced or removed before that gets the wrong hash or none. Without a hash, a launcher cannot
  be genuine, so run the query soon after the events.
- **Whole seconds, exec not fork.** `time` is the time of the exec. Rows of one pid and parent at
  most 2 seconds apart are one process, which keeps the first time and the last image (`env`
  then `node` is `node`).
- **Accounts are uids** on Linux, with names from the `users` join, so `sid:` bindings cannot match.
- **No validity column for macOS signatures.**
  - Without `NOT_VALID` in `codesigning_flags`, a signature counts as valid, with its team id.
    That is only the kernel's `CS_VALID`: ad hoc signatures pass, and notarization and revocation
    are not checked.
  - The table has no signer name, so `--launcher-signer` cannot match osquery data.
- **The parent is known by pid only.** A parent that started before the export window is missing.
  `cmdline` is argv joined by spaces, without quoting.

Sources (read 2026-12-04), all in [osquery/osquery](https://github.com/osquery/osquery):

- the table specs `process_events`, `es_process_events` and `hash`;
- `es_utils.cpp` for the code signing flags;
- the wiki pages on logging, osqueryi, process auditing and CLI flags.

### Elastic (`elastic`)

Reads process start events in the Elastic Common Schema: Elastic Defend on Windows, Linux and
macOS, Winlogbeat with the Sysmon module, and any source that writes `event.category: process`
with `event.type: start`. Query them and save the hits, fetching only the fields the reader uses
(Defend documents are large):

```
POST logs-endpoint.events.process-*,winlogbeat-*/_search
{
  "size": 10000,
  "sort": [{"@timestamp": "asc"}],
  "_source": ["@timestamp", "event.category", "event.type", "event.action",
              "host.name", "host.hostname", "host.id",
              "process.pid", "process.entity_id", "process.start", "process.executable", "process.name",
              "process.command_line", "process.args", "process.hash.sha256", "process.hash.sha1",
              "process.pe.original_file_name", "process.code_signature",
              "process.user", "user.id", "user.name", "user.domain",
              "process.parent.pid", "process.parent.entity_id", "process.parent.start",
              "process.parent.executable", "process.parent.name", "process.parent.command_line",
              "process.parent.args", "process.parent.hash", "process.parent.code_signature",
              "process.parent.user"],
  "query": {"bool": {"filter": [
    {"term": {"event.category": "process"}},
    {"term": {"event.type": "start"}},
    {"range": {"@timestamp": {"gte": "now-1d"}}}
  ]}}
}
```

Save the response as it is, or one hit per line (`jq -c '.hits.hits[]'`), and read it as
`--input elastic:<file>`. Beyond 10,000 hits, page with a point in time and `search_after`.

The reader takes these forms, and they may be mixed in one file:

- nested or flattened documents;
- search hits;
- `_search` and `_msearch` responses;
- JSON arrays.

It does not read ES|QL tables. Each start event also describes its parent, so the parent is known
even when its own record is missing.

What the products record:

- **Elastic Defend on Windows** has no `process.start` and no parent start. The event's
  `@timestamp` stands in, and the parent is linked by `process.parent.entity_id`.
- **Elastic Defend on Linux** has no code signatures. Its `fork` and `exec` records share the
  entity id, and the exec's image wins. The vendor documentation does not list their
  `event.type`. Check that your sensors write `start` with a terms aggregation on `event.action`
  and `event.type`.
- **Winlogbeat with Sysmon** has no SID and no start times (see Sysmon above).
- **Signatures.** Defend writes `trusted`, not `valid`. `trusted: true` counts as valid, which is
  the product's own claim. `exists: false` is unsigned. A signature with neither is "not
  recorded".
- `process.ai_agent.*`, Defend's own agent detection, is not read. The verdict is the
  reconciler's, from the tag.

Sources (read 2026-12-04):

- the ECS field reference (`process`, `code_signature`, `user`, `pe`) in
  [elastic/ecs](https://github.com/elastic/ecs);
- the per-platform process event documentation and sample event in
  [elastic/endpoint-package](https://github.com/elastic/endpoint-package);
- the Sysmon ingest pipeline of the Winlogbeat module in [elastic/beats](https://github.com/elastic/beats).

### Defender's inventory of local agents (`agentsinfo`)

Defender discovers the AI agents on onboarded Windows and macOS devices and lists each one in the
`AgentsInfo` table of advanced hunting (`Platform` is `LocalAgents`): the agent, its version, the
device, the account, whether its process is trusted, whether it runs with auto-approve, and its MCP
servers. Defender has no id that ties such a profile to the processes of the agent (`ObservabilityId`
is empty for local agents), so the two lists never meet. `--input agentsinfo:<file>` reads the
inventory and joins it with the verdicts by **device, account and agent name**.

```sh
agent-tag reconcile --registry https://example.com/alice/registry \
    --input defender:processes.csv --input agentsinfo:agents.csv --out verdicts/
```

To export the inventory, run [`rules/kql/agentsinfo-export.kql`](../rules/kql/agentsinfo-export.kql)
in advanced hunting and save the result as CSV or JSON. It keeps the newest record of each profile
that is not `Deleted` or `Uninstalled` and flattens `RawAgentInfo.localAgentMetadata` into plain
columns. The raw table, saved as it is, works as well: the reader finds the same members in
`RawAgentInfo` (a JSON object, or the text of one), and takes the name of the agent from `AgentName`
or `Name`, because Microsoft's pages disagree on the column. The reader emits every record and
reconcile keeps the newest per `AgentId`. The connector `defender-agentsinfo` pulls the same query
through Microsoft Graph, so `reconcile --from <source>` joins the inventory without an export step
([connectors](connectors/microsoft.md#defender-agentsinfo)).

**The join.** A profile and a process are the same agent when the device, the account and the agent
match:

- the device by its first label, case folded (`AgentsInfo` may record a short host name where
  `DeviceProcessEvents` has the FQDN);
- the account by SID when both records have one, else by name without domain and user principal name
  suffix, case folded; when either side names no account, the device and the agent decide;
- the agent by the catalog: the `defender_name` of an agent in [`catalog/agents.json`](../catalog/agents.json)
  is the name Defender gives it (`Claude Code`, `Codex CLI`, ...), and the catalog agent is the one
  that recognized the process.

A profile gets the worst verdict of the agent processes it matches (`claim-invalid`, `untagged`,
`other-owner`, `verified`), or `no-process` when none matches, or `unmapped` when the catalog has no
process for the name Defender gives (an editor, an extension: they have none on purpose).

**Findings.** They are in the `inventory` member of `reconcile.json` and in a section of
`summary.md`:

| Finding | Reason | Meaning |
| --- | --- | --- |
| `inventoried-untagged` | `untagged` | Defender lists the agent, and at least one of its processes ran without an agent-tag launcher. |
| | `claim-invalid` | Defender lists the agent, and every process that claims a tag claims one that does not hold; no valid tag stands behind it. |
| | `no-process` | Defender lists the agent, and the telemetry has no process of it for the device and account, so no tag can be shown. An agent that has not run in the window gives this, and so does telemetry that does not cover the device. |
| `tagged-not-inventoried` | `agent-not-listed` | A verified agent whose product Defender inventories, and Defender has no profile of it for the device and account, though it has other agents of the device. |
| | `device-not-in-inventory` | The same, and the inventory has no profile of the device at all (not onboarded, no local agent discovery, or an export that does not cover it). |
| `auto-approve` | `tag-does-not-allow` | Defender records `autoApprove` for the agent, and the valid tag of one of its processes does not allow it. A tag whose `modes` binding (v41) names neither `auto-approve` nor `bypass` does not allow it: without the binding a tag allows interactive runs only. |

A verified agent of a product Defender's inventory does not name (it has no `defender_name`) cannot
be joined; the summary counts these instead of reporting them. Defender does not list the agents of
editors that have no process of their own either.

What the inventory does not change: the verdict of a process. Reconcile decides it from the
telemetry; the inventory adds what Defender knows. The `lookup.csv` and its fixed columns are the
same with and without an inventory.

Sources (read 2026-12-06):

- [AgentsInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-agentsinfo-table)
- [Discover local AI agents with Defender (general availability, 2026-10-29)](https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/now-generally-available-discover-local-ai-agents-with-microsoft-defender/4568216)
- [No join key for local agents (Hybrid Brothers, 2026-07-10)](https://hybridbrothers.com/posts/agentinfo-cloudappevents-correlation)
- The members of `localAgentMetadata` come from practitioners' queries, not from Microsoft's
  reference: [ZeroToTrust](https://zerototrust.tech/discover-local-ai-agents-microsoft-defender-endpoint/),
  [securesein](https://securesein.com/blog/defender-local-ai-agent-protection/),
  [IT trip](https://en.ittrip.xyz/windows-defender/defender-ai-agent-discovery).

## Linked identities

A tag can link the agent to a SPIFFE ID or an Entra agent id. Each link of a verified agent has a state
(`reconcile.json` `link`, `link_id`, `link_profile`, `link_problem`; the "Linked identities" table of
`summary.md`): `claimed` when the tag only names it, `verified` when the launch log says the launcher
verified an [identity token](standards.md#verify-a-foreign-identity-token) naming it, `mismatch` when
a token named another identity or did not verify. `reconcile` does not see the token; the state is the
launcher's record ("verified at launch"), like the other self-reported fields of the launch log
([limits](limits.md#foreign-identity-tokens)).

## Findings of an agent

Besides its verdict an agent row can carry findings (`findings` in `reconcile.json`, a section of
`summary.md`; `lookup.csv` is unchanged). They are about how the agent was started, not about
whether its claim holds.

| Finding | Meaning |
| --- | --- |
| `unsafe-mode` | The agent's command line has a flag of the [catalog](../catalog/README.md#unsafe-modes) that skips or lowers its permission prompts (`--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools`, ...). `mode` is `bypass` or `auto-approve`, `flags` are the flags found and `allowed` says that the tag of a valid launch allows the mode (its `modes` binding, [bindings](reference/bindings.md#permission-modes)). A launch whose tag forbids the mode is `claim-invalid` with the reason `binding-mismatch:mode`, and the finding is not allowed. |
| `lifecycle-ancestor` | An agent without a valid launch whose ancestors, in the recorded parents, include a package manager that runs the lifecycle scripts of packages (`npm install`, `pnpm add`, `yarn`, `node` running npm's CLI, ...) with the agent directly below it or below a shell or a runner. This is the shape of the s1ngularity attack on the Nx build system (August 2025): a `postinstall` script started the AI CLIs of the machine with permission bypass flags. `npm exec`, `npx`, `dlx` and `npm run` of a script are a person's choice and are not reported. |
| `config-unapproved-at-launch` | The launcher's [configuration gate](inventory.md#the-launch-gate) found hooks, MCP servers, skills or rules files of the agent's configuration that no trusted allow-list approved, and let the launch go on (`--config-gate report`). `config` holds how many (`total`) and the first of them (kind, scope, source, hash, name). It comes from the launch log (a `config-findings` record of the same launch), so it is the launcher's own word and does not change the verdict; a launch the gate refused has no agent to carry it. |

All three appear in `counts` (`unsafe_mode`, `lifecycle_ancestor`, `config_unapproved`, left out when 0), in `scan`'s header,
and in the [report](report.md). They hold image names and flag names, never command lines. The
detection rules generated from the same catalog flag lists are in
[detection](detection.md).

## Gateway logs

An [`agent-tag gateway`](gateway.md) verifies the proof that `agent-tag run --proxy` signs into each
LLM request, and logs one JSON line per request (`--log`). `--gateway-log <file>` (repeatable, `-`
reads stdin) joins those lines with the launches, so that the report shows which agent process
used the LLM, how much, and under which verdict:

```
agent-tag reconcile --input defender:procs.csv --input launchlog:launches.jsonl --gateway-log gateway.jsonl
```

It works with `--input`, with `--from` connectors, and with `--interval` (the files are read again
on every run). Lines that are not valid records (not JSON, another version, an unknown verdict
or decision, a launch id that is not 32 lowercase hex digits) are skipped and listed under "Input
problems", like the records of any other input.

Records with a launch id are grouped by it and joined with the launch log's `start` or `attach`
record of the same id, and through it with the launcher and agent processes in the process tree.
Per launch the report shows the device, the launcher and agent process (pid and start), the
verdict of the agent process and its tag, the host the gateway recorded, the number of requests
(forwarded, rejected, errors), the gateway's own verdicts and reasons (a rejected replay shows as
`claim-invalid` with the reason `replay`), the time of the first and last request, the bytes in and
out, and up to 16 session ids. Two verdicts are on the row: the process verdict is the
reconciler's, from the telemetry; the gateway verdict is the gateway's, from the request. Records
without a launch id (`untagged` requests, or a chain too broken to name a launch) are only counted,
per gateway and verdict.

Three findings:

| Finding | Meaning |
| --- | --- |
| `unknown-launch` | The gateway saw a launch id that no launch log record or telemetry knows. Someone used a valid chain from a process the endpoint never recorded launching, or the launch log of that endpoint was not given. |
| `host-mismatch` | The host in the launch certificate differs from the device the telemetry recorded the launch on (first labels are compared when either name has no dot, as for host bindings). |
| `no-gateway-traffic` | The `start` record of a launch has a `gateway` member (the launcher says it pointed its agent at that gateway) and no gateway record names the launch. Reported only when gateway logs were given, so it also shows an agent that bypasses the proxy, or a gateway log that is incomplete. |

The `gateway` member of the launch log is self-reported, so `no-gateway-traffic` is a lead, not
proof. The JSON report gets the optional member `llm` (schema version stays 1), the Markdown
summary a section:

```
## LLM usage through the gateway

| Device | Launcher | Agent process | Verdict | Tag | Owner | Requests | Forwarded | Rejected | Gateway verdicts | First | Last | Bytes in | Bytes out | Sessions |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| build-1.example.com | 1001 (2026-12-01T10:01:00Z) | 1002 (2026-12-01T10:01:00.25Z) | verified | `agt2_..._0000000000000001` | Platform team | 4 | 3 | 1 | claim-invalid 1, verified 3 | 2026-12-01T10:01:30.1Z | 2026-12-01T10:03:00.9Z | 6600 | 16600 | sess-a, sess-b |

### Gateway findings

| Finding | Launch | Device | Detail |
| --- | --- | --- | --- |
| unknown-launch | `9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d` |  | the gateway saw 2 requests under launch id 9d9d..., and no launch log record or telemetry knows that launch: ... |
| host-mismatch | `5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a` | build-2.example.com | the gateway recorded the launch on build-1.example.com, the telemetry on build-2.example.com |
| no-gateway-traffic | `7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c` | build-1.example.com | the launch (launcher pid 12001) says it pointed its agent at https://gw.example.com/anthropic, and no gateway record names launch id 7c7c... |

### Gateway requests without a launch id

| Gateway | Verdict | Requests |
| --- | --- | --- |
| gw-1.example.com | untagged | 2 |
```

The lookup CSV is unchanged. A complete example is the golden test `TestGoldenGateway`
(`internal/reconcile/testdata/gateway.*`).

## Action logs

`agent-tag hook`, run from an agent's own tool hooks, records every tool call in `actions.jsonl`
next to the launch log with the launch id of the agent ([Action audit](audit.md)). `--action-log
<file>` (repeatable, `-` reads standard input) joins the records with the launches by launch id, the
way `--gateway-log` does with the requests, and adds the member `actions` to the report and a
section *Agent actions (tool calls)* to the Markdown output:

```sh
agent-tag reconcile --input defender:procs.csv --input launchlog:launches.jsonl --action-log actions.jsonl
```

Per launch the report has the verdict of its agent process (so what a verified launch did can be
told from what an invalid claim did), the tag, owner and agent, the calls (`calls` is the larger of
the `pre` and the `post` records, because an agent can have only one of the two hooks), the calls
that `failed`, the tools called most often first, the calls per tool class, the MCP servers, the first
and last call and the session ids. `unattributed` counts the records that name no launch. Findings:

| Finding | Meaning |
| --- | --- |
| `unknown-launch` | Records name a launch id that no launch log record or telemetry knows: records written by a process the endpoint never recorded launching, or a log from another machine. |
| `tag-mismatch` | The records of a launch name another tag than the launch used. |
| `host-mismatch` | The records were written on another host than the one the telemetry recorded the launch on. |
| `unaudited-session` | A **verified** agent process whose launch no action record and no OpenTelemetry stream names. Only reported when an action log or an `otel` input was given. It says where the audit has a gap, not that the agent did something. |

`--input otel:<file>` adds the tool decisions, tool results and prompts of an agent's own
OpenTelemetry export to the same section, as records of source `otel`: they join a launch by the
`agent_tag.launch_id` of their resource (which `run` and `wrap` set), else by the session id of a
record that has one, else by a tag that has one launch ([OpenTelemetry in and
out](opentelemetry.md#in-an-agents-export-as-an-audit-source)). A launch lists its `sources`
(`hook`, `otel`) and its `prompts`, which are not calls. No prompt text, argument, output or
e-mail address of the export reaches the report.

The action log is **self-reported by the endpoint**, like the launch log: the join shows what the
agent's hooks said it did, and the verdict says whether the launch it belongs to holds. It does
not show what the agent did around its hooks ([limits](limits.md), limit 20).

## Cloud agents

An agent that runs on a vendor's servers (GitHub Copilot's coding agent, Cursor's Cloud Agents, Devin,
Jules, Codex cloud) has no process on an endpoint. Two inputs judge its work from the records of the
platform instead, with the same four verdicts:

```sh
gh api --paginate /orgs/acme/audit-log > audit.json
agent-tag reconcile --input github-audit:audit.json --input git:/path/to/clone
```

The tags that name such an agent carry the claims `identities`, `repos` and `requesters`
([bindings](reference/bindings.md)). Reconcile groups the audit log's agent events by
`agent_session_id`, joins the commits that name the session in a trailer, and gives each session a verdict: `verified`,
`other-owner`, `claim-invalid` (the reason says whether the tag had expired, was revoked or not yet valid
then, whether the repository or the requester is outside the tag, or whether the agent is only named in a
trailer under a human author) or `untagged`. A commit that is only attributed by a trailer is never
`verified`: git does not authenticate it. The findings are `cloud-agent-untagged` and
`cloud-agent-workflow-write`; the report is the member `cloud` of the JSON, a section of the Markdown, and
the **Cloud agents** section of the report and the fleet view. A run with only cloud inputs prints no
process counts. Everything about the evidence, the shapes each vendor documents and what the verdicts are
worth is in [cloud-agents.md](cloud-agents.md). `--input git:-` is refused: the repository is a directory.

## AI egress attribution

Process telemetry shows who started an agent. Network telemetry shows who talks to a model API, and a
process that calls one without any verdict behind it is an agent nobody vouches for: a script with an SDK,
a tool somebody installed, an agent started around agent-tag. Six more inputs read network telemetry and
join it with the verdicts and with the [endpoint catalog](../catalog/README.md#the-endpoint-catalog)
(`catalog/endpoints.json`: the model APIs, inference platforms, aggregators, gateways, relays, developer
tools and web assistants that agents reach, each with its provider, confidence, source and, where the
provider documents them, address ranges):

| `--input` | What it reads | Names the process? |
| --- | --- | --- |
| `sysmon-net:<file>` | Sysmon event 3 (network connection, outbound) and event 22 (DNS query), from `wevtutil` XML or `evtx_dump` JSON. The file of the process creations can be read again as it is; other events are skipped. | yes: `ProcessGuid` and `ProcessId` |
| `defender-net:<file>` | Defender `DeviceNetworkEvents`, as CSV or JSON of advanced hunting, Graph or the Defender for Endpoint API. | yes: `InitiatingProcessId` with `InitiatingProcessCreationTime` |
| `elastic-net:<file>` | ECS `network` and `dns` events (Elastic Defend, Winlogbeat with Sysmon, Auditbeat), as documents, hits or a `_search` response. | yes: `process.entity_id`, `process.pid` and `process.start` |
| `zeek:<file>` | Zeek `dns.log` and `conn.log`, as the default tab separated text or as JSON lines; give each log as its own `--input`. | no: the client address |
| `proxy:<file>` | A web proxy log as CSV (`time, host, user, url, bytes`, and a `client` column if there is one). `--proxy-columns time=ts,host=cs-host,user=cs-username,url=cs-uri,client=c-ip` maps the columns of another product. | no: the account, and the client address if the log has one |
| `network:<file>` | Normalized events, one JSON object per line ([the type](../internal/telemetry/network/network.go)), for telemetry that has no reader. | as the object says |

```sh
agent-tag reconcile --input sysmon:processes.xml --input sysmon-net:processes.xml \
    --input zeek:dns.log --input zeek:conn.log --client-map 10.0.3.13=build-3.example.com
```

**The join.** A network event that names a process joins the process tree by device and entity id, or by
device, process id and start time (and, where the log has no start time, by the latest process with that id
that started before the event: ids are reused). The host of an event is the name the record gives. A
connection that names no host (Sysmon event 3, Zeek `conn.log`) is named by the latest DNS answer **the
same client** got for that address in the `--dns-window` before it (default 5 minutes: the Agent Detector
paper measured one to five minutes for the Windows DNS cache), and failing that by the address ranges the
endpoint catalog documents (Anthropic publishes its API ranges). A log that names no device (Zeek, a proxy)
is placed by `--client-map <address>=<device>`, by an address that another input names together with a device,
or by a client that is itself a device name.

**The findings.** Only hosts of the endpoint catalog count, and **a host the catalog marks `shared`
(a website that is also an API, a model hub, a cloud AI service) never makes a finding**.

| Finding | When |
| --- | --- |
| `egress-unattributed` | A process (or, for a log that names none, a device or an account) reached an AI endpoint and no valid verdict (`verified`, or `other-owner`) stands behind it: the process is untagged, claims a tag that does not hold, belongs to no agent the catalog knows, or is not in the process telemetry at all (reason `no-verdict`, `process-not-in-telemetry`, `device-has-no-accepted-agent`, `account-has-no-accepted-agent`, `client-not-in-telemetry`). Descendants of a verified agent inherit its verdict. Browsers and editors (the catalog's `browsers` and `editors`) are left alone, as the [LLM-egress rules](detection.md#llm-egress-heuristic) leave them. |
| `egress-outside-scope` | A process with a valid verdict reached an AI host that the `hosts` matcher of its tag's [tool scope](approvals.md#the-scope-in-the-tag) does not allow (an `allow` list without it, or a `deny` entry that matches). It needs a log that names the process; a tag without a `hosts` scope has none to break. |
| `relay-candidate` | An agent is pointed at a host that is in no catalog: a base-URL variable of the catalog (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GOOGLE_GEMINI_BASE_URL` and the families the Agent Detector paper lists) on the agent's command line or on one of its ancestors' (a shell that set it for the agent), or a request of the agent on a model API path (`/v1/messages`, `/v1/chat/completions`, ...) to such a host. Loopback hosts and the gateway of the launch (`run --proxy`) are left alone. |

A device-level verdict is the weakest: a log without processes can say that a device ran an agent with a valid
verdict at the time, not that this agent made the connection. Zeek and a proxy therefore report only
`egress-unattributed`, and only for devices and accounts that ran no such agent.

The report is the member `egress` of the JSON ([schema](schema/reconcile.schema.json)), the section **AI egress** of
`summary.md`, the **Unattributed AI egress** section of the [report](report.md) (per host, with entries in "What to do"),
the findings of the Reconcile page of the dashboard and one SIEM event per finding. `--endpoints <file>` reads another
endpoint catalog; `agent-tag catalog` and `go run ./cmd/rulegen` use the built-in one.

## Secret access and agent configuration writes

An agent runs commands, and so does whatever an agent's install script or a package's `postinstall` starts. The Tensorlake worm (stepsecurity.io,
2026-10-08) is the shape this section looks for: an `npm install` runs a script that writes `.claude/settings.json` and `.vscode/tasks.json` into every
repository it can reach, so that the next agent session runs the planted command, and reads SSH keys and cloud credentials on the way. Five inputs read
**file telemetry** and join it with the process tree and one classifier of sensitive paths, `catalog/sensitive-paths.json`
([format](../catalog/README.md)): SSH keys, cloud credentials (AWS, Azure, gcloud), `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, kube and
Vault configs, Docker, Cargo and gem credentials, browser credential stores, the logins of AI tools and, as class `agent-config/<kind>`, the hooks, MCP servers,
skills and rules files that every agent of `catalog/agents.json` names (and `.vscode/tasks.json`). Every path in it has a source or a reason (a test).

| `--input` | What it reads | Writes | Reads |
| --- | --- | --- | --- |
| `sysmon-file:<file>` | Sysmon event 11 (FileCreate: `Image`, `ProcessGuid`, `ProcessId`, `TargetFilename`), from `wevtutil` XML. | create and overwrite | no: Sysmon has no read event |
| `defender-file:<file>` | Defender `DeviceFileEvents` (`ActionType` FileCreated, FileModified, FileRenamed) and `SensitiveFileRead` of `DeviceEvents`, as CSV or JSON. | yes | `SensitiveFileRead`, which Microsoft does not document: coverage unverified |
| `osquery-file:<file>` | `process_file_events` rows, as `osqueryi --json` output or a result log. Needs `--disable_audit=false --audit_allow_fim_events=true --audit_allow_config=true` and a file-integrity rule. | write, create, truncate, rename | open |
| `eslogger:<file>` | `eslogger open create write rename` JSON lines (`event.open.file.path`, `fflag`, `event.create.destination`, `process.audit_token.pid`, `process.executable.path`). | yes | open without write |
| `files:<file>` | Normalized events, one JSON object per line ([the type](../internal/telemetry/files/files.go)), for telemetry that has no reader. | as the object says | as the object says |

Every reader is written from the vendor documentation read on 2026-12-06 and tested on synthetic exports; none has run against a live Sysmon, tenant, osquery
audit setup or `eslogger`. The process telemetry of the same machine is given as usual (`--input sysmon:...`); an eslogger or osquery export of one machine
takes `--device`.

```sh
agent-tag reconcile --input sysmon:processes.xml --input sysmon-file:processes.xml
```

| Finding | Reason | When |
| --- | --- | --- |
| `agent-config-written` | `lifecycle-ancestor` | A process that is not the agent wrote a hooks, MCP, skills or rules file of an agent, and it descends from a package manager that runs install scripts (`npm install`, `pnpm add`, `yarn`, `bun install`, from the `lifecycle` member of the catalog). The finding names the package manager and the verb. |
| `agent-config-written` | `agent-descendant` | The writer is below an agent, not the agent itself (a shell the agent started). |
| `agent-config-written` | `other-process` | Any other writer, including a process the telemetry does not show. |
| `secret-access` | `lifecycle-ancestor`, `agent`, `agent-descendant` | A process that is an agent, is below an agent or is below a package manager's install script opened a credential file that is not its own agent's (Claude Code reading its own login is left alone). A reader that is not in the process telemetry makes no finding and is counted as `unjoined`. |

The agent writing its own configuration and a trusted writer (git, agent-tag, the editors and browsers of the catalog, `trusted_writers` of the classifier) are counted under `ignored`, not reported. There is one finding per process, file and reason, with the number of events and the
readers that saw them. `secret-access` is also the finding that [`agent-tag hook`](audit.md#secret-access) puts on an action record; that one comes from the agent's
own hook and names the call, this one comes from the EDR and names the process. Both carry framework ids (ATLAS `AML.T0083` Credentials from AI Agent
Configuration, `AML.T0081` Modify AI Agent Configuration, `AML.T0011.001` Malicious Package; OWASP Agentic ASI02, ASI03, ASI04, ASI05).

The report is the member `files` of the JSON ([schema](schema/reconcile.schema.json)), the section **Secret access and agent configuration** of `summary.md` and of
the [report](report.md) (with entries in "What to do"), and one SIEM event per finding. The generated rules in
[detection](detection.md#agent-configuration-written-by-a-process-that-is-not-the-agent) look at the same writes without the join. What none of this does:
[limits](limits.md#secret-access-and-agent-configuration-writes).

## Outputs

**`reconcile.json`** (`--format json`) is the full report, described by its
[schema](schema/reconcile.schema.json). It holds:

- the inputs and the counts;
- with `--gateway-log`, the member `llm` (see [Gateway logs](#gateway-logs));
- with `--action-log` or an `otel` input, the member `actions` (see [Action logs](#action-logs));
- with an `agentsinfo` input, the member `inventory`: the counts, the current profiles with their
  verdicts and the findings (see [Defender's inventory](#defenders-inventory-of-local-agents-agentsinfo));
- with a `github-audit` or `git` input, the member `cloud`: the counts, the sessions, the commits, the
  repositories and the findings (see [Cloud agents](#cloud-agents));
- one entry per process that belongs to a launch or to an untagged agent. Each entry has its
  role (`launcher`, `agent` or `descendant`), the verdict, reason and detail, and the tag (id, key,
  owner, agent, kind, purpose, and `links` such as `entra_agent_id`). It also has the image,
  hash, signer, account, catalog agent, launch id, the launcher and agent process it belongs to,
  the sources and any notes, and `frameworks`: the MITRE ATLAS and OWASP ids of its verdict reason
  and findings (`atlas`, `atlas_mitigations`, `owasp_agentic`, `owasp_llm`, `owasp_nhi`), also on
  each finding of the row and of the `llm`, `actions` and `inventory` members. They say what a result
  is evidence of, not what agent-tag covers: [threat model](threat-model.md);
- the input problems.

The output contains no command lines, because they can hold secrets. Schema version 1.

**`lookup.csv`** (`--format csv`) is the lookup table for EDR joins. It has one row per process,
with the fixed columns

```
device,pid,start,verdict,reason,tag_id,owner,agent,purpose,mine
```

With `--frameworks` the table has one more column, `frameworks`: the MITRE ATLAS and OWASP ids of the
row (`AML.T0012 AML.M0026 ASI03 NHI1:2025`), space separated, empty for a verified agent with no
lapse and no finding. It is off by default because the ten columns are what the EDR joins name; a
reader that checks the number of columns would break on an eleventh. See
[the threat model](threat-model.md).

`start` is RFC 3339 UTC, as the EDR recorded it. Join it with the EDR's process events on device,
process id and creation time:

- a Sentinel watchlist;
- `externaldata` in a scheduled Defender rule;
- an Elastic lookup index;
- a Wazuh CDB list.

The Defender rules that consume it are in [rules/kql/verdicts](../rules/kql/verdicts/), in an
`externaldata` and a watchlist variant each; an Elastic ES|QL rule joins it as a lookup index, and
the Falcon LLM-egress query can match it as a lookup file. [detection.md](detection.md) explains
how to publish it. The connectors pull the telemetry and push the lookup for you
(`reconcile --from <source> --push <target>`); see [connectors.md](connectors.md).

**`summary.md`** (the default on stdout) is for people. It lists:

- the counts;
- the claims that do not hold;
- the untagged agents;
- the verified agents;
- launchers without a recorded agent process;
- with `--gateway-log`, the LLM usage through the gateway and its findings;
- with `--action-log` or an `otel` input, the tool calls per launch and their findings;
- with an `agentsinfo` input, Defender's inventory: its findings and the profiles;
- notes and input problems.

**`--format otlp`** prints the verdicts, and the findings of the action correlation, as OpenTelemetry
log records in the OTLP JSON encoding: one export request on one line, with `gen_ai.agent.id`,
`gen_ai.agent.name` and `agent_tag.*` attributes, for a collector's `otlpjsonfile` receiver. With
`--out` the same goes to `reconcile.otlp.json` next to the three files. The attribute names follow
the GenAI semantic conventions v0.1.0, at stability Development ([OpenTelemetry in and
out](opentelemetry.md#out-verdicts-as-opentelemetry-log-records)). The records are timed at the time
of the run, so this output, unlike the three files, changes from run to run.

**`--format ocsf`, `cef` and `leef`** print one SIEM event per agent (its verdict) and per finding:
OCSF 1.10 as JSON lines, CEF or LEEF 2.0 as one line each, with the tag id, the owner, the verdict and
the MITRE ATLAS and OWASP ids. With `--out` they go to `events.ocsf.ndjson`, `events.cef` or
`events.leef`. See [SIEM event formats](siem-formats.md). They are timed at the time of the run, like
the OTLP records.

The three files are deterministic: the same inputs give the same bytes on every operating system.
Reconciling a million events takes seconds; CI checks that it stays under a minute.

## Command reference

```
agent-tag reconcile --input <format>:<file> [--input ...]
    [--registry <source>]... [--me <key id>]... [--launcher <file|sha256:hex>]...
    [--launcher-signer <publisher>]... [--hash-file <file>]... [--catalog <file>]
    [--device <name>] [--pub <file>]... [--revocations <file>]... [--home <dir>]
    [--gateway-log <file>]... [--action-log <file>]... [--out <dir>] [--format md|json|csv|otlp]
    [--proxy-columns <role=name,...>] [--client-map <address>=<device>]... [--dns-window 5m] [--endpoints <file>]
agent-tag reconcile --from <source> [--from ...] [--push <target>]... [--connectors <file>]
    [--state <dir>] [--lookback 24h] [--overlap 15m] [--interval <duration> | --since <time> [--until <time>]]
    [--input ...] [the flags above]
```

| Flag | Meaning |
| --- | --- |
| `--input` | Telemetry to read, repeatable. `otel:<file>` reads an agent's OTLP JSON log file as action records; `github-audit:<file>` reads a GitHub audit log export and `git:<directory>` the commits of a repository, and judge the sessions of cloud agents. |
| `--from`, `--push`, `--connectors`, `--state`, `--lookback`, `--overlap`, `--interval`, `--since`, `--until` | Pull the telemetry from a configured source and push the verdicts to a configured target; see [connectors.md](connectors.md#command-line). |
| `--registry` | A registry or trust bundle to read for this run. It is verified exactly like `pull` and not cached. |
| `--me` | Keys whose valid tags are `verified`; tags of other trusted keys are `other-owner`. The default is the owner keys in your store. |
| `--launcher` | A genuine agent-tag build: a file (its SHA-256 and SHA-1 count) or `sha256:<hex>`. |
| `--launcher-signer` | A publisher whose valid code signature makes a launcher genuine. |
| `--hash-file` | Learn a file's SHA-1, so that SHA-1-only telemetry matches its SHA-256. |
| `--catalog` | Another agent catalog file. The default is the built-in [`catalog/agents.json`](../catalog/agents.json). |
| `--device` | The device of events that name none (osqueryi output). |
| `--pub`, `--revocations`, `--home` | As for `verify`. |
| `--gateway-log` | A gateway log (JSON lines, `-` for stdin) to join with the launches; see [Gateway logs](#gateway-logs). Repeatable. |
| `--action-log` | An action log (`actions.jsonl` of `agent-tag hook`, `-` for stdin) to join with the launches; see [Action logs](#action-logs). Repeatable. |
| `--proxy-columns`, `--client-map`, `--dns-window`, `--endpoints` | For the network inputs ([AI egress attribution](#ai-egress-attribution)): the column map of a `proxy` log, the device of a client address, how long a DNS answer names an address (default 5m), and another endpoint catalog. |
| `--out` | Write `reconcile.json`, `lookup.csv` and `summary.md` into a directory. |
| `--frameworks` | Add the `frameworks` column (MITRE ATLAS and OWASP ids) to the CSV lookup table; the JSON always has the ids. |
| `--format` | What to print on stdout without `--out`: `md`, `json`, `csv` or `otlp` (the verdicts as OpenTelemetry log records). |

Exit status 0 means the reconciliation ran, whatever the verdicts. 1 means an input, registry or
trust problem (or, with connectors, a source or target that failed), and 2 a usage error.

## Limits

- **Verification is only as good as the telemetry.** A launch that the EDR did not record, an
  export that misses the launcher, or a missing image hash leaves nothing to verify. Reconcile
  then reports a failed claim or an untagged agent, never `verified`.
- **Code running as the bound account on the bound device can run the bound binary under the tag**
  through the genuine launcher. That launch is `verified`, because it is indistinguishable from
  the owner's. Reconcile reduces "foreign" to that case.
- **Detection, not prevention.** Reconcile reports. It stops nothing, and it runs when you run it
  (or on the schedule of the connectors). Running agents keep running.
- **The adapters have not seen live tenant data.** Field names and formats follow the vendors'
  documentation as of 2026-12-04. Check the first run against your own data.
- **Findings read command lines, and only flags.** `unsafe-mode` finds the flags of the catalog as
  they stand in a process's command line, and the environment variables only where the telemetry
  has them (`scan`, `run`). A flag whose quotes are escaped, a flag after `--` that the agent hands on, a
  mode set in a settings file and an agent that approves tools by default (Amp, Cline CLI, Goose,
  Qwen Code) give no finding. `lifecycle-ancestor` needs the package manager in the telemetry
  and in the recorded parents; a parent the EDR did not record breaks the chain.
- **Only processes are judged, and cloud agents by their records.** Agents that run inside an editor or
  in a browser never appear in endpoint process telemetry. Agents that run in the cloud are judged
  from a GitHub audit log export and from commits, which say less than a process does (see
  [cloud-agents.md](cloud-agents.md)).
- **Network telemetry joins only as well as it names things.** A log that names no process (Zeek, a proxy) is
  judged per device and account: a verified agent on a device hides an unattributed process on the same
  device, and an account that runs a verified agent anywhere hides its other traffic. A DNS answer names an
  address for the window and no longer, a CDN address that another host also uses can be named wrongly in
  that window, and traffic over DoH, a VPN or a relay is not seen. See [limits](limits.md#ai-egress).
- **The inventory join is by names.** Defender gives local agents no id that matches a process, so
  `agentsinfo` joins by device, account and the catalog's name of the agent. Two devices that differ
  only after the first dot, or two accounts that differ only in the domain, are not told apart.
  `inventoried-untagged` with the reason `no-process` can mean an agent that did not run in the window,
  and `tagged-not-inventoried` can mean a profile older than the hunting window that Defender did not
  write again (whether it rewrites an unchanged profile is not documented). Defender lists Windows and
  macOS agents, not Linux.

## A report to hand on

`agent-tag report reconcile.json --out fleet/` reads the `reconcile.json` that `--out` wrote (or
`--format json`, also with `--gateway-log`) and writes one HTML page and a Markdown file: totals,
untagged and foreign agents first, owners, hosts, the timeline and what to do. See
[Fleet report](report.md).
