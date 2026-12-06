# Connectors: pull telemetry, push verdicts

`agent-tag reconcile` verifies the agent launches that process telemetry shows (see
[reconcile.md](reconcile.md)). With `--input` it reads files you exported. With connectors it does
the round trip itself:

- **`--from <source>`** pulls process telemetry from an EDR or SIEM API for a time window, page by
  page, with back-off on rate limits, and keeps a checkpoint so the next run asks only for what is
  new;
- **`--push <target>`** sends the verdicts (the rows of `lookup.csv`) to where the detection rules
  read them, replacing what the previous run put there;
- **`--interval`** repeats the run; recipes run it from GitHub Actions, an Azure Function or a
  systemd timer instead.

**Status: connector contract-tested, not live-tested.** Every connector is tested against HTTP
servers that replay the response shapes the vendors document (pagination, rate limits, expired
tokens, partial failures). The Elastic connectors also run in CI against a real single-node
Elasticsearch. None has run against a live Defender, Sentinel, Falcon, Elastic or Wazuh tenant; the
[Defender](connectors/microsoft.md#live-run-runbook-for-defender-not-executed-no-live-tenant) and
[Falcon](connectors/falcon.md#live-run-runbook-not-executed-no-live-tenant) runbooks say how to do
that first run.

## The connectors

| Type | Kind | What it does | Page |
| --- | --- | --- | --- |
| `defender` | source | Microsoft Defender XDR `DeviceProcessEvents` through Microsoft Graph `security/runHuntingQuery` (the query of [`rules/kql/reconcile-export.kql`](../rules/kql/reconcile-export.kql)), app registration with client credentials | [microsoft.md](connectors/microsoft.md) |
| `defender-agentsinfo` | source (inventory) | Microsoft Defender XDR's inventory of local AI agents (`AgentsInfo`, `Platform == "LocalAgents"`) through the same Graph `runHuntingQuery`, with the query of [`rules/kql/agentsinfo-export.kql`](../rules/kql/agentsinfo-export.kql). reconcile joins it with the verdicts ([Defender's inventory](reconcile.md#defenders-inventory-of-local-agents-agentsinfo)). | [microsoft.md](connectors/microsoft.md#defender-agentsinfo) |
| `elastic` | source | ECS process start events (Elastic Defend, Winlogbeat with Sysmon, Auditbeat) through ES\|QL `POST /_query` | [elastic.md](connectors/elastic.md) |
| `wazuh` | source | Sysmon event 1 and agent-tag launch log records from the Wazuh indexer (OpenSearch point in time and `search_after`) | [wazuh.md](connectors/wazuh.md) |
| `falcon` | source | CrowdStrike Falcon `ProcessRollup2` through a Next-Gen SIEM (or Falcon LogScale) query job, with the query of [`rules/crowdstrike/reconcile-export.txt`](../rules/crowdstrike/reconcile-export.txt) | [falcon.md](connectors/falcon.md) |
| `osquery` | source | osqueryd results log files on this machine (`process_events`, `es_process_events`) | [below](#osquery-results-logs) |
| `sentinel-watchlist` | target | Replaces the Microsoft Sentinel watchlist `agent-tag-verdicts` that the `.watchlist.kql` verdict rules read | [microsoft.md](connectors/microsoft.md) |
| `https-csv` | target | PUTs `lookup.csv` to an HTTPS URL (an Azure Blob SAS URL), the file the `.externaldata.kql` verdict rules read | [microsoft.md](connectors/microsoft.md) |
| `defender-detections` | target, optional | Deploys the verdict rules as Defender custom detections through Graph `security/rules/detectionRules`, idempotently | [microsoft.md](connectors/microsoft.md) |
| `elastic-lookup` | target | Replaces the rows of the lookup index `agent-tag-verdicts` that the `LOOKUP JOIN` rule reads | [elastic.md](connectors/elastic.md) |
| `wazuh-cdb` | target | Uploads the verdicts by launch id as the CDB list `agent-tag-verdicts` (`PUT /lists/files`), which Wazuh rules 100830-100833 look up | [wazuh.md](connectors/wazuh.md) |
| `falcon-lookup` | target | Replaces the Next-Gen SIEM lookup file `agent-tag-lookup.csv` that the Falcon LLM-egress query can match, or writes the CSV for a manual upload | [falcon.md](connectors/falcon.md) |

## Quick start

1. Write a connector configuration, by default `connectors.json` in agent-tag's state directory
   (`$AGENT_TAG_HOME`, else your user config dir; see [the example](../deploy/connectors.example.json)):

   ```json
   {
     "v": 1,
     "sources": {
       "defender": {
         "type": "defender",
         "tenant_id": "00000000-0000-0000-0000-000000000000",
         "client_id": "11111111-1111-1111-1111-111111111111",
         "client_secret": "env:AGENT_TAG_DEFENDER_SECRET"
       }
     },
     "targets": {
       "lookup-csv": {
         "type": "https-csv",
         "url": "file:secrets/lookup-write-sas-url",
         "headers": { "x-ms-blob-type": "BlockBlob" }
       }
     }
   }
   ```

2. Try a pull of the last hour without touching any checkpoint, and read the summary:

   ```sh
   export AGENT_TAG_DEFENDER_SECRET=...      # or keep it in a file and write "file:<path>"
   agent-tag reconcile --from defender --since 2026-12-04T09:00:00Z \
       --registry https://example.com/alice/registry
   ```

3. Run it for real, then on a schedule:

   ```sh
   agent-tag reconcile --from defender --push lookup-csv --registry https://example.com/alice/registry
   # agent-tag: source defender: 412 events from 2026-12-03T10:00:00Z .. 2026-12-04T10:00:00Z
   # 12 agents: 9 verified (7 mine), 1 other owner, 1 claim invalid, 1 untagged
   # agent-tag: target lookup-csv: pushed 57 rows
   ```

   Everything else of `reconcile` applies unchanged: `--registry`, `--pub`, `--me`, `--launcher`,
   `--out`, `--input` (files and connectors can be mixed in one run).

## How a run works

1. **Pull.** For each `--from` source, the window is `[checkpoint - overlap, now)`, but never older
   than `now - lookback`. Without a checkpoint it is the whole lookback. The source pulls the window
   in slices or pages and marks each completed slice, so the checkpoint can move to the end of the
   last complete slice even when a later one fails. The pulled events are normalized (the same
   adapters as `--input`, so a pulled record means exactly what the exported one means) and added to
   the source's **spool**, which keeps the events of the whole lookback, without duplicates.
2. **Reconcile.** The spools of the sources, plus any `--input` files, are reconciled as one input.
   The verdicts cover the whole lookback, not just the new slice, because a launch is judged from
   records that may span runs (the shell, the launcher, the agent, its children).
3. **Push.** Each `--push` target replaces its content with the verdicts of this run. If any
   source failed, nothing is pushed: the targets keep the verdicts of the last complete run, which are
   stale but not wrong, rather than a lookup that lacks the failed source's processes. The verdicts
   are still written to `--out` or printed.

The defaults fit the shipped rules: `--lookback 24h` covers the one-day lookback of the Defender
verdict rules, and an hourly schedule matches their hourly run. `--overlap 15m` re-reads the last
15 minutes before the checkpoint for records that reach the product late; raise it if your product's
ingestion delay is longer.

- **Inventory sources.** A source of type `defender-agentsinfo` is not a window of events but a
  snapshot of what Defender knows is installed. It has no checkpoint and no spool: every run reads
  the whole inventory again (newest record per agent within its `lookback`, in parts when it does
  not fit one response), and it works with `--since` too, where it is still the inventory of now. A
  run whose inventory could not be read completely leaves it out of the report, so that no agent of
  the missing part is reported as not inventoried, and pushes nothing.
- **State.** Checkpoints and spools live in `connector-state/` of the state directory (`--state`
  moves it): `<source>.checkpoint.json` and `<source>.events.ndjson` (the normalized events, the
  `events` input format; they hold what the telemetry holds, command lines included, so the directory
  is created with mode 0700). Deleting the directory is safe: the next run pulls the whole lookback
  again. A source starts over (pulls the whole lookback into a new spool) when its configuration
  changed (another endpoint or option), when its query changed (an edited query file, or an
  agent-tag version with another shipped query or agent catalog), and when `--lookback` reaches
  further back than its spool does.
- **Lock.** A run holds a lock on the state directory; a second run at the same time fails at once
  instead of interleaving.
- **Explicit window.** `--since <time> [--until <time>]` pulls exactly that window, without
  checkpoints or spools: for a first look, a backfill, or an investigation of a past day. With
  `--push`, the targets then hold the verdicts of that window only, until the next scheduled run
  replaces them; the command says so.
- **Exit status.** 0 when every source and target succeeded, 1 when anything failed (the errors are
  on stderr, one line per source or target), 2 for a usage error. With `--interval` a failed run is
  reported and the next one starts on time; the process runs until it is stopped (SIGINT or SIGTERM).

## The configuration file

```json
{
  "v": 1,
  "sources": { "<name>": { "type": "<source type>", "...": "options of the type" } },
  "targets": { "<name>": { "type": "<target type>", "...": "options of the type" } }
}
```

`--from` and `--push` take the names. Names are 1 to 64 letters, digits, `-`, `_` or `.` (a source's
name names its state files). Unknown options are errors, so a misspelt option never falls back to a
default silently. Relative paths in the file (query files, CA files, secret files, log paths) are
relative to the file's directory.

**Secrets** are never written into the file. Every option that grants access (client secrets,
passwords, API keys, tokens, signed upload URLs) takes a reference:

- `"env:NAME"`: the environment variable `NAME`;
- `"file:PATH"`: the content of a file, without its trailing newline. `$VAR` and `${VAR}` in the
  path come from the environment, so `"file:${CREDENTIALS_DIRECTORY}/defender-secret"` reads a systemd
  credential.

A literal secret in the file is refused with an error that does not repeat it. Secrets are not
logged: a secret prints as `[redacted]` wherever it is formatted, every value read from a reference
and every access token a connector obtains is registered with a redactor, and everything the command
prints passes through it, so an API error that quotes a token, a password or a signed URL is printed
with `[redacted]` in its place. URLs in messages lose their query string. `e2e/connectors_test.go`
asserts this against servers that echo the credentials back.

**Transport.** Connectors talk HTTPS. Plain `http` is accepted only to a loopback address (a local
proxy, tests), so no credential crosses a network in clear. `"tls": {"ca_file": "<pem>"}` adds a
private CA (Wazuh and many Elasticsearch installations sign their own certificates); there is no
option to skip certificate verification. The proxy of the environment (`HTTPS_PROXY`) is used.

**Rate limits and retries.** 429, 502, 503 and 504 are retried, waiting as `Retry-After` (seconds or
a date) or CrowdStrike's `X-RateLimit-RetryAfter` asks, else with exponential back-off from one
second; network errors are retried for requests that are safe to repeat. A request is tried at most
8 times, and a server that asks for more than 15 minutes is an error that says how long it asked
for. An access token the API rejects (401) is fetched again once.

## Command line

```
agent-tag reconcile --from <source> [--from ...] [--push <target> ...]
    [--connectors <file>] [--state <dir>] [--lookback 24h] [--overlap 15m]
    [--interval <duration> | --since <time> [--until <time>]]
    [--input <format>:<file> ...] [the other flags of reconcile]
```

| Flag | Meaning |
| --- | --- |
| `--from` | Pull from this source of the configuration (repeatable). |
| `--push` | Push the verdicts to this target (repeatable). Without `--from` it pushes the verdicts of the `--input` files. |
| `--connectors` | The configuration file. Default: `connectors.json` in the state directory. |
| `--state` | Where checkpoints and spools are kept. Default: `connector-state` in the state directory. |
| `--lookback` | How much history the verdicts cover (`24h`, `7d`). |
| `--overlap` | How far before the checkpoint a pull starts again. |
| `--interval` | Run again every interval until stopped (`1h`). Without it, run once. |
| `--since`, `--until` | Pull exactly this window (RFC 3339 times), without checkpoints. `--until` defaults to now. |

With `--interval` and no `--out`, each run prints one line of counts instead of the summary.

## osquery results logs

The `osquery` source reads the results logs of osqueryd's filesystem logger from files on this
machine, for example where a log shipper or the osquery TLS logger endpoint collects a fleet's logs.
osquery has no query API to pull from; the results log is its export.

```json
"logs": { "type": "osquery", "paths": ["/var/log/osquery-fleet/*/osqueryd.results.log*"] }
```

| Option | Meaning |
| --- | --- |
| `paths` | Files or glob patterns (`filepath.Match` syntax). Rotated files (`.1`, ...) and gzip-compressed ones (`.gz`) are read when a pattern names them. At least one file must match: a wrong path is an error, not a quiet fleet. |

The lines whose `unixTime` (when osqueryd logged the result) falls in the window go through the
osquery adapter, which reads the event, batch and snapshot formats of `process_events` and
`es_process_events` and the pack in [`rules/osquery`](../rules/osquery/). Every pull reads the
whole of every matching file and keeps the window, so keep the files rotated. A last line osqueryd
is still writing is left for the next pull. Tested with the adapter's fixtures, not on a live fleet.

## Scheduling

Each recipe runs one reconcile per hour, `--from` your sources and `--push` your targets. They keep
their secrets outside the configuration and their state between runs where the platform allows. All
three are recipes: they follow each platform's documentation as of 2026-12, and none has been
deployed against a live tenant.

| Recipe | Files | Secrets | State |
| --- | --- | --- | --- |
| GitHub Actions, scheduled workflow | [`deploy/github-actions/agent-tag-reconcile.yml`](../deploy/github-actions/agent-tag-reconcile.yml) | Actions secrets as environment variables (`env:NAME`) | The Actions cache (evicted after 7 days unused; a run without it pulls the whole lookback) |
| Azure Function, PowerShell timer trigger on the Flex Consumption plan | [`deploy/azure-function/`](../deploy/azure-function/) | App settings as Key Vault references (`env:NAME`) | An Azure Files share mounted into the app, or the temporary directory |
| systemd timer | [`deploy/systemd/`](../deploy/systemd/) | `LoadCredential=` files (`file:${CREDENTIALS_DIRECTORY}/<name>`) | `StateDirectory=` (`/var/lib/agent-tag`) |

Every recipe builds or ships a build you made from source at a commit you reviewed, or a
[release](install.md) binary whose [checksum and signature you verified](install.md#what-the-check-proves). The repository's verdicts carry owner names and purposes: keep a GitHub
repository that runs the workflow private.

For a container or a plain long-running process, `--interval 1h` does the same without a scheduler.

## What is tested

| Check | What it proves | What it does not |
| --- | --- | --- |
| Contract tests, `internal/connector/*/contract_test.go` (all three operating systems) | Each connector against an `httptest` server that replays the documented response shapes: paging (cursor, or slices split when a page is full), 429 with `Retry-After` (the wait taken equals the header), an expired token replaced once, a failure mid-window that keeps the completed slices, partial push failures reported with counts. Pulled scenario fixtures yield the expected verdicts. | That a live tenant answers as its documentation says (field types, limits, error shapes) |
| Inventory contract tests, `internal/connector/defender/inventory_test.go` | The `defender-agentsinfo` source replays a paged runHuntingQuery response: a part that comes back full is read again as two parts, every agent arrives once, the queries carry the part and the lookback, a failing part fails the pull without leaking a secret | A tenant with more than 100,000 local agent profiles |
| Runner tests, `internal/connector/runner_test.go` | Checkpoints after a partial failure, resuming from checkpoint minus overlap without duplicates, pruning to the lookback, a changed configuration starting over, slice splitting | |
| Redaction, `e2e/connectors_test.go` | The real binary against servers that echo the client secret, the access token, the basic credentials and the signed upload URL in their errors: none of them reaches stdout, stderr, the output files, the state or the home; a failed source blocks the push; a literal secret in the configuration is refused | |
| Elasticsearch in CI, job "Elastic connector (Elasticsearch container)" (`scripts/validate-elastic.sh`, `e2e/elastic_test.go`) | The binary pulls the Elastic Defend fixture from a real single-node Elasticsearch through ES\|QL, reconciles, pushes the lookup index with a least-privilege user, and a `LOOKUP JOIN` over the agent processes returns exactly the unverified agents of the scenario (the six failed claims and the untagged agent); a second run replaces the rows | Elastic Cloud, other versions than the pinned 9.5.7, production data |
| Wazuh manager in CI, job "wazuh manager (rules, agents, API, active response)" (`scripts/validate-wazuh.sh`) | A real `wazuh-manager` 4.14.11 container: the rules fire on sample and recorded events with their MITRE ids, the log collector delivers them to `alerts.json`, the `wazuh-cdb` target authenticates, uploads and reloads through the real API and a rule reads the pushed list, the active response stops a stub agent | The `wazuh` source (indexer), a role limited to the list actions, a cluster, a live fleet |

## Limits

- **Connector contract-tested, not live-tested.** The API paths, bodies, scopes and limits follow
  the vendors' documentation as read on 2026-12-04 (each page lists its sources). The first run
  against a real tenant should follow the runbooks, and the result should be recorded.
- **Verification is still off the endpoint and after the fact.** Connectors make reconcile run on a
  schedule; they do not make an EDR verify signatures. The verdict rules are as fresh as the last
  successful run: at best the schedule plus the product's ingestion delay.
- **The lookup is the last complete run.** When a source fails, nothing is pushed and the targets
  keep older verdicts; the Defender `agent-not-verified` rule then reports processes it cannot find
  as `unreconciled` after its lag, which is the signal that the pipeline is stuck.
- **Trees across the lookback.** A descendant whose agent started before the lookback has no agent
  in the spool and gets no verdict. Raise `--lookback` if your agents run for days.
- **Credentials are powerful.** The source credentials read EDR telemetry of the whole tenant (or
  index); the target credentials write the lookup the rules trust. Whoever can change the lookup can
  make an agent look verified to the verdict rules. Use one credential per connector with the least
  privilege each page lists, keep the state directory private, and treat the machine that runs the
  connectors like the EDR console.
- **The spool holds telemetry.** It is on the disk of the machine that runs reconcile, for the
  lookback, mode 0600 in a 0700 directory.
- **Joins are by name.** Each product spells device names its own way (Defender's FQDN, Falcon's short
  `ComputerName`, Wazuh's enrolment name); the lookup carries the device as the telemetry recorded
  it, and the rules join on that spelling.
