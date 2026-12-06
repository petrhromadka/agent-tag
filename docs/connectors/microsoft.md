# Microsoft connectors (Defender, Defender agent inventory, Sentinel watchlist and logs, Defender externaldata)

Status: connector contract-tested against httptest servers that replay the documented response shapes, not live-tested (no tenant was available). The live-run runbook below is not executed: no live tenant.

| Type | Kind | What it does |
| --- | --- | --- |
| `defender` | source | Pulls DeviceProcessEvents with the advanced hunting query of `rules/kql/reconcile-export.kql` through Microsoft Graph `POST /v1.0/security/runHuntingQuery`. |
| `defender-agentsinfo` | source (inventory) | Pulls Defender's inventory of local AI agents (`AgentsInfo`, `Platform == "LocalAgents"`) with the query of `rules/kql/agentsinfo-export.kql` through the same endpoint. See [below](#defender-agentsinfo). |
| `defender-detections` | target | Deploys the verdict rules as Defender custom detection rules through Graph `/v1.0/security/rules/detectionRules`. Deploys content, ignores the verdict rows. |
| `sentinel-watchlist` | target | Replaces a Microsoft Sentinel watchlist (default alias `agent-tag-verdicts`, SearchKey `device`) with `lookup.csv`, the data `rules/kql/verdicts/*.watchlist.kql` read. |
| `https-csv` | target | PUTs `lookup.csv` byte for byte to an HTTPS URL (an Azure Blob SAS URL), the file the `externaldata` rules read. |
| `sentinel-logs` | event target | Sends the events of `agent-tag forward` to the custom table `AgentTag_CL` through the Azure Monitor Logs Ingestion API. See [below](#sentinel-logs-events-to-agenttag_cl). |

## Configuration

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
    "watchlist": {
      "type": "sentinel-watchlist",
      "tenant_id": "00000000-0000-0000-0000-000000000000",
      "client_id": "22222222-2222-2222-2222-222222222222",
      "client_secret": "env:AGENT_TAG_SENTINEL_SECRET",
      "subscription_id": "33333333-3333-3333-3333-333333333333",
      "resource_group": "rg-security",
      "workspace": "law-sentinel"
    },
    "blob": {
      "type": "https-csv",
      "url": "file:secrets/lookup-write-sas-url",
      "headers": { "x-ms-blob-type": "BlockBlob", "x-ms-version": "2023-11-03" }
    },
    "rules": {
      "type": "defender-detections",
      "tenant_id": "00000000-0000-0000-0000-000000000000",
      "client_id": "44444444-4444-4444-4444-444444444444",
      "client_secret": "env:AGENT_TAG_RULES_SECRET",
      "lookup_url": "file:secrets/lookup-read-sas-url",
      "rules": ["claim-invalid", "agent-not-verified"]
    }
  }
}
```

Secrets are `env:NAME` or `file:PATH` references; a literal secret in the file is refused. Anything that grants access is a secret: the client secrets, and the SAS URLs (a URL with a signature in its query).

## Options

`defender` source:

| Option | Default | Meaning |
| --- | --- | --- |
| `tenant_id` | required | Tenant GUID or domain. |
| `client_id` | required | Application (client) ID of the app registration. |
| `client_secret` | required | SecretRef of the client secret. |
| `query_file` | embedded `reconcile-export.kql` | Replacement query. It must contain the lines `let lookback = ...;`, `let windowEnd = ...;` and `let windowStart = ...;` (one each), which the connector rewrites to `datetime()` literals for the slice; otherwise the connector refuses to start and says so. |
| `slice` | `6h` | Longest time slice per query (at least `1m`). Use slices of at least a few hours: a launch is judged from records that must be in the same reconcile run. |
| `page_limit` | `10000` | Rows per query (1 to 99999). The query ends with `| take <page_limit+1>`; when more than `page_limit` rows come back the slice is split in halves until each fits. A slice of one second that still overflows is an error. |
| `graph_url` | `https://graph.microsoft.com` | Graph endpoint (national clouds, tests). The token scope is `<graph_url>/.default`. |
| `login_url` | `https://login.microsoftonline.com` | Token endpoint host. |
| `tls.ca_file` | none | Extra CA bundle. |

### `defender-agentsinfo`

An inventory, not events: reconcile joins it with the verdicts and reports `inventoried-untagged`,
`tagged-not-inventoried` and `auto-approve` ([Defender's inventory](../reconcile.md#defenders-inventory-of-local-agents-agentsinfo)).
It uses the same app registration, permission and Graph endpoint as `defender`, so one app can
serve both; name both in `--from`:

```json
"defender-agents": {
  "type": "defender-agentsinfo",
  "tenant_id": "00000000-0000-0000-0000-000000000000",
  "client_id": "11111111-1111-1111-1111-111111111111",
  "client_secret": "env:AGENT_TAG_DEFENDER_SECRET"
}
```

```sh
agent-tag reconcile --from defender --from defender-agents --push watchlist
```

| Option | Default | Meaning |
| --- | --- | --- |
| `tenant_id`, `client_id`, `client_secret`, `graph_url`, `login_url`, `tls.ca_file` | as `defender` | |
| `lookback` | `30d` | How far back the newest record of each profile is looked for, from `1h` to `30d` (Defender keeps 30 days of advanced hunting data). |
| `query_file` | embedded `agentsinfo-export.kql` | Replacement query. It must contain the lines `let lookback = ...;`, `let partCount = ...;` and `let partIndex = ...;` (one each), which the connector rewrites; otherwise the connector refuses to start and says so. It must return the columns the reader takes (`AgentId`, `AgentName` or `Name`, `DeviceName`, `AccountName`, ...; see `internal/telemetry/agentsinfo`). |
| `page_limit` | `10000` | Rows per query (1 to 99999). The query ends with `| take <page_limit+1>`. |

The API has no cursor. The query keeps the agents whose `hash(AgentId, partCount)` equals `partIndex`; the
connector reads one part first and splits a part that comes back with more than `page_limit` rows
into two (up to 1024 parts), so the parts add up to the inventory. Whether Defender writes a new
record for a profile that has not changed is not documented; a profile that did not change for
longer than the hunting window may be missing, and is then reported as not inventoried.

, `client_id`, `client_secret`, `graph_url`, `login_url`, `tls` as above, and

| Option | Default | Meaning |
| --- | --- | --- |
| `lookup_url` | required, SecretRef | The URL the rules read their `externaldata` from (a read-only SAS URL). It replaces the placeholder `https://REPLACE-ME.example.com/agent-tag/lookup.csv` in the query text, so it is stored in the rule: whoever can read the rules can read it. Use a read-only SAS with a lifetime you can renew. |
| `rules` | `claim-invalid`, `agent-not-verified` | Any of `claim-invalid` (high), `agent-not-verified` (medium), `llm-egress` (low). The owner and inventory queries are hunting queries, not detections, and are refused. |
| `schedule` | `PT1H` | ISO 8601 frequency (`PT1H`, `PT3H`, `PT12H`, `P1D`). Keep it at or above the reconcile interval. |
| `enabled` | `true` | `false` creates or sets the rules disabled. |

`sentinel-watchlist` target: `tenant_id`, `client_id`, `client_secret`, `tls`, and

| Option | Default | Meaning |
| --- | --- | --- |
| `subscription_id`, `resource_group`, `workspace` | required | Where the Sentinel workspace is. |
| `alias` | `agent-tag-verdicts` | Watchlist alias; the shipped `.watchlist.kql` rules read this one. |
| `display_name` | `agent-tag verdicts` | Display name of the watchlist. |
| `arm_url` | `https://management.azure.com` | Resource Manager endpoint (national clouds, tests); the scope is `<arm_url>/.default`. |
| `login_url` | public cloud | As above. |

`https-csv` target:

| Option | Default | Meaning |
| --- | --- | --- |
| `url` | required, SecretRef | Writable upload URL, e.g. a blob SAS URL with create and write permission. Must be `https`. |
| `headers` | none | Extra non-secret headers. Azure Blob Put Blob requires `x-ms-blob-type: BlockBlob`; set `x-ms-version` when the request is not authorized by a SAS. Credential headers (`Authorization`, `Cookie`, `X-Api-Key`) are refused: the URL is the only secret. |
| `tls.ca_file` | none | Extra CA bundle. |

Content-Type is `text/csv` unless `headers` sets another.

## Behaviour and limits

Defender source (Graph docs read 2026-12-04):

- The API takes `Query`, optional `Timespan` and `workspaceId`. The connector sends no Timespan; the time range is in the query. The API reads 30 days; a window older than that returns nothing.
- Limits: 100,000 rows and 50 MB per response, three minutes per request, at least 45 calls per minute per tenant (varies with tenant size), and a CPU allocation per tenant that blocks queries until the next 15 minute cycle. 429 means the call rate or the CPU allocation; the body says which. The HTTP client honours `Retry-After` when there is one and backs off exponentially otherwise (8 attempts, a wait longer than 15 minutes is an error that says how long was asked for).
- No cursor: slicing as described under `page_limit`. Completed slices move the checkpoint (`Through`), so a failure keeps the earlier slices.
- Data appears in the table some minutes after the event. Each checkpointed pull starts `--overlap` (15 minutes by default) before the previous one ended, so a late record is picked up by the next run; raise it if your tenant's delay is longer.

`defender-detections`:

- Graph v1.0 `security/rules/detectionRules` (global cloud only: not US Government or China). Application permission `CustomDetection.ReadWrite.All` creates and updates; `CustomDetection.Read.All` only lists.
- Rule fields set: `id` (`agent-tag-<rule>`, client-provided), `displayName` (`agent-tag: <rule>`), `status`, `queryCondition.queryText`, `schedule.frequency`, `detectionAction.alertTemplate` (title, description, severity, recommendedActions, `entityMappings.hosts` from DeviceId and DeviceName). v1.0 has no `category` or `impactedAssets` member.
- Idempotent: lists the rules (following `@odata.nextLink`), matches by `displayName`, creates when missing, PATCHes only when the query text (line ends and outer blanks ignored), the frequency or the enabled state differ (a rule the service set to `autoDisabled` is enabled again), never deletes and never touches other rules. Nothing changed means one list request. If the service normalizes query text more than that, every run PATCHes (harmless, logged as an update).
- One failing rule does not stop the others; the error says how many of how many failed.

`sentinel-watchlist` (ARM api-version 2025-09-01):

- Replace = wait until a running upload is finished (a watchlist with uploadStatus InProgress cannot be deleted), DELETE (202 Accepted, the watchlist disappears later: polled until 404), PUT with `rawContent` and `contentType: text/csv` (200 or 201, asynchronous: polled until `uploadStatus` is `Complete`; an answer without uploadStatus counts as complete, because the documented samples carry none). Polling is every 5 seconds, up to 5 minutes.
- Why delete first: the documentation does not say that a PUT with rawContent on an existing alias replaces its items. The price is a short gap in which the watchlist does not exist and the verdict rules see no rows; a failure after the delete says so in the error.
- A local upload is limited to 3.8 MB. A larger CSV is refused before anything is deleted. Larger watchlists (up to 500 MB) come from a Blob SAS URL, which this target does not do: use `https-csv` and the `externaldata` rules instead. 10 million active items per workspace across all watchlists.
- Needs the role Microsoft Sentinel Contributor on the workspace (or a custom role with `Microsoft.SecurityInsights/watchlists/read`, `write`, `delete`).

`https-csv`: one PUT of `Verdicts.CSV`, byte for byte (header, CRLF and quoting as `reconcile --format csv` writes them). 429, 502, 503 and 504 are retried with the server's `Retry-After`. Errors carry the URL without its query; a 403 body is redacted. There is no read-back check: a 201 is trusted.

## `sentinel-logs`: events to `AgentTag_CL`

The watchlist holds the verdicts of the last reconcile run. The `sentinel-logs` event target sends
what happened, as it is written: [`agent-tag forward`](../connectors.md#event-targets-agent-tag-forward)
posts the verdicts, findings, enforcement records, tool calls, approvals and gateway decisions of
the launch, action and gateway logs to a custom table, `AgentTag_CL`, of a Log Analytics workspace
(the Sentinel workspace), through the Azure Monitor Logs Ingestion API. Status: contract-tested
against an `httptest` server that replays the documented API; not live-tested.

**Set up.**

1. `agent-tag sentinel dcr --out agent-tag-dcr.json` writes an Azure Resource Manager template. It
   creates the table `AgentTag_CL` in an existing workspace (the columns are those of
   [the event model](../siem-formats.md), `TimeGenerated` first; the ten columns of the verdict
   lookup keep their names, so a rule reads `device`, `pid`, `start`, `verdict`, `reason`, `tag_id`,
   `owner`, `agent`, `purpose` and `mine` from the table as it reads them from the watchlist), a
   data collection endpoint, and a data collection rule with the stream `Custom-AgentTag_CL` that
   passes the records through unchanged (`transformKql` is `source`).
2. Deploy it into the workspace's resource group:

   ```sh
   az deployment group create --resource-group rg-security --template-file agent-tag-dcr.json \
     --parameters workspaceName=law-sentinel principalId=<object id of the app's service principal>
   ```

   With `principalId` it also gives that service principal the role Monitoring Metrics Publisher on
   the rule, the one role the API needs; without it, assign the role yourself. The outputs are
   `endpoint` and `dcr_id`.
3. Register an app (as for the other connectors) and a client secret, and add the target:

   ```json
   "sentinel-events": {
     "type": "sentinel-logs",
     "tenant_id": "00000000-0000-0000-0000-000000000000",
     "client_id": "55555555-5555-5555-5555-555555555555",
     "client_secret": "env:AGENT_TAG_SENTINEL_LOGS_CLIENT_SECRET",
     "endpoint": "https://agent-tag-dce-abcd.westeurope-1.ingest.monitor.azure.com",
     "dcr_id": "dcr-0123456789abcdef0123456789abcdef"
   }
   ```

4. `agent-tag forward --to sentinel-events --once` (cron) or without `--once` (a service).

| Option | Meaning |
| --- | --- |
| `endpoint` | The host of the data collection endpoint (or of the rule's own `logsIngestion` endpoint, for a rule created with `"kind": "Direct"`), no path. Plain `http` only to a loopback address. |
| `dcr_id` | The rule's immutable id, `dcr-` and 32 hex digits. |
| `stream` | The stream of the rule, default `Custom-AgentTag_CL`. |
| `tenant_id`, `client_id`, `client_secret` | The app registration; the secret is `env:NAME` or `file:PATH`. The token is fetched with the client credentials grant for the audience `https://monitor.azure.com` (`monitor_url` changes it for another cloud: `https://monitor.azure.us`, `https://monitor.azure.cn`), cached and fetched again once when the API rejects it. |
| `login_url` | The Entra authority, default `https://login.microsoftonline.com`. |
| `max_batch_events` | The records of one call, default 1000. A call is also cut at 1,000,000 bytes, the documented 1 MB (compressed or not). |

A call is `POST {endpoint}/dataCollectionRules/{dcr_id}/streams/{stream}?api-version=2023-01-01`
with a JSON array of records and `Authorization: Bearer <token>`. The API answers 204. 429 (the
rule takes 2 GB and 12,000 requests per minute) is retried after the wait `Retry-After` names, 5xx
and network errors after 1 s, 2 s, 4 s and so on, at most 8 tries; 400 (a column the stream does not
declare, malformed JSON) and 401 and 403 are not retried and stop the forward with Azure's message.
The API does not deduplicate: every record has `event_id`, the same for the same record, for a rule
to deduplicate on (`summarize arg_max(TimeGenerated, *) by event_id`).

**Queries.** The verdict rules read the watchlist; the same projection reads the table:

```kusto
AgentTag_CL
| where kind == "verdict" and verdict == "claim-invalid" and TimeGenerated > ago(1d)
| project device, pid, start = todatetime(start), verdict, reason, tag_id, owner, agent, purpose, mine
```

Tool calls the tag's scope or a deny rule refused, with the ATLAS and OWASP ids:

```kusto
AgentTag_CL
| where kind == "action" and decision startswith "denied" and TimeGenerated > ago(1d)
| project TimeGenerated, device, agent, tag_id, tool, summary, decision, scope, frameworks
```

## Least privilege per connector

Use one app registration per connector so a leaked secret opens only that door.

| Connector | App permission (admin consent) | Other |
| --- | --- | --- |
| `defender` source | Microsoft Graph application permission `ThreatHunting.Read.All` | Reads all advanced hunting tables the query touches (DeviceProcessEvents, DeviceFileCertificateInfo). |
| `defender-agentsinfo` source | Microsoft Graph application permission `ThreatHunting.Read.All` | Reads the `AgentsInfo` table only; the same app registration as `defender` may serve both. |
| `defender-detections` | Microsoft Graph application permission `CustomDetection.ReadWrite.All` | Can create and edit every custom detection of the tenant, so keep it apart from the source. |
| `sentinel-watchlist` | none in Graph | Azure RBAC: Microsoft Sentinel Contributor on the workspace resource (narrower: a custom role limited to watchlists). |
| `https-csv` | none | A SAS URL for one blob with create and write only, short lifetime. Rules read through a separate read-only SAS URL. |
| `sentinel-logs` | none in Graph | Azure RBAC: Monitoring Metrics Publisher on the data collection rule only. It can write records into `AgentTag_CL` and nothing else, so a leaked secret can add events to the table but not read it or change a rule. |

## Live-run runbook for Defender (not executed: no live tenant)

1. App registration for the source: Entra admin center, App registrations, New registration, single tenant. Note the Application (client) ID and the Directory (tenant) ID. API permissions, Add a permission, Microsoft Graph, Application permissions, `ThreatHunting.Read.All`, Grant admin consent. Certificates and secrets, New client secret, and put it in a file with mode 0600 or an environment variable (`AGENT_TAG_DEFENDER_SECRET`).
2. First look at the query in the portal: run `rules/kql/reconcile-export.kql` in Advanced hunting for a short window and check that rows come back and that the signer columns are filled.
3. Write the config above (source `defender` only first). Check it over a short window without touching any checkpoint: `agent-tag reconcile --connectors conf.json --from defender --since <an hour ago, RFC 3339> --launcher <your agent-tag build>` prints the summary (the flags are described in [connectors.md](../connectors.md#command-line)).
4. Check in the tenant: the app's sign-ins (Entra, Sign-in logs, Service principal sign-ins); in Advanced hunting the same query for the same window returns rows for the same devices and processes as the reconcile report lists; no 429 in the log (else lower the slice or raise `--interval`).
5. Push, in this order, one at a time:
   - `agent-tag reconcile --connectors conf.json --from defender --push watchlist` (Sentinel path): in Sentinel, Configuration, Watchlist, `agent-tag-verdicts` shows the item count of the run; in Logs run `_GetWatchlist('agent-tag-verdicts') | count`. Items appear a few minutes after the upload.
   - or `--push blob` (externaldata path): download the blob with a read SAS and compare it with `reconcile --format csv` output (`cmp`); in Advanced hunting run the `externaldata` block of a verdict rule alone.
   - `--push rules` once, after the lookup exists: in the Defender portal, Hunting, Custom detection rules, the rules `agent-tag: claim-invalid` and `agent-tag: agent-not-verified` appear, enabled, with the schedule; open one and confirm the query reads your read URL. Run it once from the portal; run `--push rules` again and confirm nothing is reported as updated.
6. Provoke a known case: start an agent without `agent-tag run`, reconcile again and confirm the process is listed `untagged`/`unverified` and that the rule raises an alert after its next run.
7. Record the result: the date, the tenant (its name only), the connector and Graph/ARM versions, the number of rows pulled, the number of slices and splits, any 429, the watchlist or blob item count, the alert id of step 6, and any deviation from this page, in the project's live-test log; then change the status of this section from "not live-tested" to "live-tested on <date>" only for the connectors that passed.

## Sources read (2026-12-04; the inventory source 2026-12-06)

- https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery (request body, permissions ThreatHunting.Read.All)
- https://learn.microsoft.com/en-us/graph/api/resources/security-api-overview (100,000 rows, 45 calls per minute, 3 minutes, 50 MB, 429 on the CPU allocation)
- https://learn.microsoft.com/en-us/graph/api/security-rulesroot-post-detectionrules, security-rulesroot-list-detectionrules, security-detectionrule-update, resources security-detectionrule, security-alerttemplate, security-ruleschedule, security-hostentitymapping (v1.0; CustomDetection.ReadWrite.All; global cloud only)
- https://learn.microsoft.com/en-us/rest/api/securityinsights/watchlists/create-or-update?view=rest-securityinsights-2025-09-01 and .../delete (202, uploadStatus InProgress cannot be deleted)
- https://learn.microsoft.com/en-us/azure/sentinel/watchlists-create (3.8 MB local upload, 500 MB through Azure Storage)
- https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob (x-ms-blob-type required, x-ms-version, 201 Created)
- 2026-12-06, for `sentinel-logs`: https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview (the URI, `api-version=2023-01-01`, the token audience, the JSON array body, the DCE and the DCR's own `logsIngestion` endpoint since 2024-03-31, TLS 1.2 from 2026-03-01, column names: 45 characters, `id` `Type` `Title` `TenantId` `UniqueId` reserved), https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/service-limits (1 MB per call, 64 KB per field, 2 GB and 12,000 requests per minute per rule, `Retry-After`), https://learn.microsoft.com/en-us/azure/azure-monitor/logs/set-up-logs-ingestion-api-prerequisites (Monitoring Metrics Publisher, role id 3913510d-42f4-4e42-8a64-420c390055eb), https://learn.microsoft.com/en-us/azure/templates/microsoft.operationalinsights/2022-10-01/workspaces/tables (the table resource). The template validates as JSON and carries the columns above; it was not deployed.
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-agentsinfo-table (the `AgentsInfo` columns, `LifecycleStatus` values) and https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/now-generally-available-discover-local-ai-agents-with-microsoft-defender/4568216 (local agent discovery, general availability 2026-10-29)
- https://zerototrust.tech/discover-local-ai-agents-microsoft-defender-endpoint/, https://securesein.com/blog/defender-local-ai-agent-protection/ and https://en.ittrip.xyz/windows-defender/defender-ai-agent-discovery (practitioners' queries: the members of `RawAgentInfo.localAgentMetadata`, `autoApprove` and `trustedProcess` as strings, one record per change of a profile)
