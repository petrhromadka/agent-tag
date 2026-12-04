# CrowdStrike Falcon connectors (Next-Gen SIEM, LogScale)

Status: connector contract-tested against httptest servers that replay the documented response shapes, not live-tested (no tenant was available). The live-run runbook below is not executed: no live tenant.

| Type | Kind | What it does |
| --- | --- | --- |
| `falcon` | source | Runs the export query of `rules/crowdstrike/reconcile-export.txt` (Option 1) as a query job of Falcon Next-Gen SIEM through the CrowdStrike API, or of a standalone Falcon LogScale cluster, and reads the ProcessRollup2 and SyntheticProcessRollup2 events with the Falcon adapter. |
| `falcon-lookup` | target | Replaces the lookup file `agent-tag-lookup.csv` (the `lookup.csv` of the run) that `rules/crowdstrike/llm-egress.txt` reads with `match()`. Or writes the CSV to a local path for a manual upload. |

## Configuration

```json
{
  "v": 1,
  "sources": {
    "falcon": {
      "type": "falcon",
      "api_url": "https://api.crowdstrike.com",
      "client_id": "0123456789abcdef0123456789abcdef",
      "client_secret": "env:AGENT_TAG_FALCON_SECRET",
      "repository": "search-all",
      "host_filter": "ComputerName=/^BUILD-/i",
      "slice": "1h",
      "page_limit": 10000
    },
    "logscale": {
      "type": "falcon",
      "logscale_url": "https://logscale.example.com",
      "token": "file:secrets/logscale-token",
      "repository": "base_sensor",
      "tls": { "ca_file": "logscale-root-ca.pem" }
    }
  },
  "targets": {
    "falcon-lookup": {
      "type": "falcon-lookup",
      "api_url": "https://api.crowdstrike.com",
      "client_id": "fedcba9876543210fedcba9876543210",
      "client_secret": "env:AGENT_TAG_FALCON_LOOKUP_SECRET"
    },
    "falcon-csv": {
      "type": "falcon-lookup",
      "file": "out/agent-tag-lookup.csv"
    }
  }
}
```

Secrets are `env:NAME` or `file:PATH` references; a literal secret in the file is refused. The client secret and the LogScale token are secrets; the OAuth access tokens the connector fetches are registered with the redactor as well and never appear in a log line or an error.

## Options

Where the API is (`falcon` and `falcon-lookup`), exactly one of the two forms:

| Option | Default | Meaning |
| --- | --- | --- |
| `api_url` | | CrowdStrike cloud base URL: `https://api.crowdstrike.com` (US-1), `https://api.us-2.crowdstrike.com`, `https://api.eu-1.crowdstrike.com`, `https://api.laggar.gcw.crowdstrike.com` (US-GOV-1). Uses the Next-Gen SIEM API with an OAuth 2.0 client credentials token from `<api_url>/oauth2/token`. |
| `client_id`, `client_secret` | required with `api_url` | The API client. `client_secret` is a secret reference. |
| `member_cid` | none | Child CID, when the API client belongs to a Flight Control parent. |
| `logscale_url` | | Base URL of a standalone LogScale cluster. Uses `/api/v1/...` (no `/humio` prefix) and an API token. |
| `token` | required with `logscale_url` | LogScale API token (secret reference), sent as `Authorization: Bearer`. |
| `repository` | `search-all` (required with `logscale_url`) | The repository or view the query runs in, or the repository a lookup file is uploaded to. |
| `tls.ca_file` | system roots | PEM file of extra certificate authorities (a LogScale cluster with a private CA). There is no option to skip verification. Plain `http` is accepted only for loopback hosts. |

`falcon` source:

| Option | Default | Meaning |
| --- | --- | --- |
| `query` / `query_file` | the export query | A LogScale query of your own (inline or a file next to the configuration). It must return the fields listed in `rules/crowdstrike/reconcile-export.txt`, `event_simpleName` or `#event_simpleName` and `ComputerName` included. |
| `host_filter` | none | A filter added to the default query, e.g. `ComputerName=/^BUILD-/i`. Not with `query` or `query_file`. The reconciler rebuilds process trees: filter by host, never by image name. |
| `slice` | `1h` | Longest time range of one query job (Go duration). |
| `page_limit` | `10000` | The connector ends the query with `head(limit=page_limit)`. A job that returns that many events is taken for truncated, and its slice is halved and queried again until every slice fits (down to one second; a full page at one second is an error). |
| `poll_interval` | `1s` | Wait between polls when the server names none (it names one in `metaData.pollAfter`); doubles up to 10 s. |
| `job_timeout` | `10m` | How long one job may run. The connector gives up on it, and deletes it. |

`falcon-lookup` target:

| Option | Default | Meaning |
| --- | --- | --- |
| `file_name` | `agent-tag-lookup.csv` | The lookup file name in Falcon. This is the name `rules/crowdstrike/llm-egress.txt` reads (the v9 brief suggested `agent-tag-verdicts.csv`; the shipped rule already reads `agent-tag-lookup.csv`, so that is the default). |
| `api` | `lookup-files` with `api_url`, `repository` with `logscale_url` | `lookup-files`: the Next-Gen SIEM content API (`POST /ngsiem-content/entities/lookupfiles/v1`, multipart `search_domain`, `filename`, `file`; on 409 `PATCH` on the same path). `repository`: the LogScale files API (`POST /humio/api/v1/repositories/<repository>/files` under the CrowdStrike API, `POST /api/v1/repositories/<repository>/files` on LogScale), one multipart part `file` whose file name is the lookup name. |
| `search_domain` | `all` | `lookup-files` only: `all`, `falcon`, `falcon-for-it`, `third-party` or `parsers-repository`. |
| `file` | none | Write the CSV to this path instead of uploading (relative to the configuration file), for a manual upload in the console. Replaced atomically. Not with an endpoint. |

## What is pulled and pushed

`falcon` creates a query job per slice, polls it, and always deletes it:

```
POST   <base>/humio/api/v1/repositories/<repository>/queryjobs        {"queryString":..., "start":<epoch ms>, "end":<epoch ms>, "isLive":false}
GET    <base>/humio/api/v1/repositories/<repository>/queryjobs/<id>   {"done":..,"events":[..],"metaData":{"pollAfter":..}}
DELETE <base>/humio/api/v1/repositories/<repository>/queryjobs/<id>
```

On LogScale the paths start at `/api/v1/`. The window `[From, To)` is the job's start and end, matched against `@timestamp`. The events become NDJSON and go through `internal/telemetry/falcon`, which owns the field mapping and says what Falcon does not record (no parent pid, no code signature, `ImageFileName` as a kernel device path, a `UserName` without its domain).

A filter query without an aggregate returns at most 200 events in LogScale, so the connector appends `head(limit=...)`, which returns the oldest events first. `page_limit` must stay below what the cluster returns for one query: `QueryResultRowCountLimit` and `StateRowLimit` default to 200000 rows, and the documented limit of `head()`, `tail()` and `sort()` on LogScale Cloud is 20000 events. A cluster that cuts a result below `page_limit` cuts it without notice.

Rate limits: CrowdStrike allows 6000 requests per minute per CID, reports `X-RateLimit-Limit` and `X-RateLimit-Remaining`, and answers 429 with `X-RateLimit-RetryAfter`, the epoch second at which a request will pass; LogScale answers 429 with `Retry-After`. The connector waits as the answer says (up to 15 minutes) and retries, up to 8 attempts. An expired OAuth token (401) is replaced once per request. A job is polled after the `pollAfter` the server asks for, never later than 30 s (LogScale deletes a job that is not polled for 90 s).

`falcon-lookup` uploads the CSV once per run. The same file name replaces the previous file, so the lookup is the state of the last run. A rejected upload (an HTTP error, or an `errors` member in a 2xx answer) is an error that names the file and its row count and says Falcon still has the previous file. A CSV above 200 MB (LogScale's default `MaxCsvFileUploadSizeBytes`) is refused before it is sent. LogScale allows about 5 lookup uploads per 30 seconds; one run uploads once.

## Least privilege

Create the API client in the Falcon console, Support and resources, API clients and keys (Falcon Next-Gen SIEM must be enabled for the CID).

| Use | Scope | Why |
| --- | --- | --- |
| `falcon` source | NGSIEM: Read and Write | Read for the poll of a job; the create and the delete of a job are Write (falconpy StartSearchV1, StopSearchV1 are `NGSIEM: WRITE`, GetSearchStatusV1 is `NGSIEM: READ`). |
| `falcon-lookup`, `api: lookup-files` | NGSIEM Lookup Files: Write | CreateLookupFile and UpdateLookupFile. |
| `falcon-lookup`, `api: repository` | NGSIEM: Write | UploadLookupV1. |

Use two API clients, one for the source and one for the lookup target, so the pull credentials cannot replace a lookup file. The LogScale token needs permission to run searches in the repository (and to upload files, for the target).

## Live-run runbook (not executed: no live tenant)

1. In the Falcon console create an API client `agent-tag-reconcile` with the scopes of the table (NGSIEM Read and Write for the source; NGSIEM Lookup Files Write for the lookup, preferably as a second client). Note the client id and secret, and the cloud of the console URL (`falcon.us-2.crowdstrike.com` is US-2 and `https://api.us-2.crowdstrike.com`). Put the secrets in the environment: `export AGENT_TAG_FALCON_SECRET=...`.
2. Write `conf.json` as above. Check the query first: in Next-Gen SIEM, Advanced event search, run Option 1 of `rules/crowdstrike/reconcile-export.txt` (with your host filter) over a short window and confirm the columns, `ComputerName` included.
3. Pull and reconcile, no push yet:
   `agent-tag reconcile --connectors conf.json --from falcon --format md`
   Check that the run lists the processes of your test host and that the unverified/verified counts match what you started (a verified launch through `agent-tag run` should be `verified`).
4. Push to a local file first:
   `agent-tag reconcile --connectors conf.json --from falcon --push falcon-csv`
   Open `out/agent-tag-lookup.csv` (columns `device,pid,start,verdict,reason,tag_id,owner,agent,purpose,mine`).
5. Push to Falcon:
   `agent-tag reconcile --connectors conf.json --from falcon --push falcon-lookup`
6. In the console, Next-Gen SIEM, Data connectors... Lookup files: check that `agent-tag-lookup.csv` exists with the expected rows and an update time of now. Open the file in the console to see its first rows, then uncomment the four `match(file="agent-tag-lookup.csv", ...)` lines of `rules/crowdstrike/llm-egress.txt` and check that a verified agent of your test host drops out of the result.
7. Run it a second time: the file is replaced, not appended (row count equals the new run). If the first upload answers 409 or the second creates `agent-tag-lookup (1).csv`, record the answer; the connector falls back to `PATCH` on 409 only.
8. Record the result: tenant cloud, date, connector version (commit), the scopes granted, number of events pulled and slices used, the HTTP statuses seen, and deviations from this section (in particular: whether start and end are accepted as epoch numbers, whether `search-all` is accepted as the repository of a file upload, the status of a repeated create) in this page under a new heading "Falcon live run", and change the status line from "not live-tested" only for what passed.

Tenants whose API client cannot get a lookup scope: use the `file` target and upload the CSV in the console by hand (Lookup files, Import file), under the same name.

## Limits, honestly

- Contract-tested, not live-tested. The paths, bodies and scopes follow CrowdStrike's published API reference and falconpy's NGSIEM collection; real tenants may differ.
- Not verified against a tenant: whether the query job accepts `start` and `end` as numbers on the CrowdStrike API (the LogScale documentation shows numbers; falconpy's swagger types them as strings), whether `search-all` accepts a file upload, whether a create of an existing name replaces the file (CrowdStrike's lookup-files skill says it does, silently) or answers 409, and the tenant's row limit.
- The query output depends on the repository: raw sensor events that lack `ComputerName` make the adapter fail with the record number. Add the commented `aid_master_main.csv` match of the export query to your `query`.
- Falcon records no parent pid, no code signature and no domain of `UserName`: some verdict reasons that need them cannot be reached from Falcon data (see the Falcon adapter).
- The lookup is the whole current state. Rows of processes outside the pulled window are not in it.

## Sources read (2026-12-04)

| URL | Finding |
| --- | --- |
| https://library.humio.com/logscale-api/api-search-query-create.html | QueryJobInput: `queryString` required, `start`, `end`, `isLive` (default false). |
| https://library.humio.com/logscale-api/api-search-query-poll.html | QueryResult: `done`, `cancelled`, `events`, `metaData`; partial results until done. |
| https://github.com/CrowdStrike/logscale-community-content (Misc/queryjobs-pagination) | "The QueryJobs API returns a result buffer of 200 events (for filter queries)"; poll waits `metaData.pollAfter`; DELETE ends the job. |
| https://library.humio.com/falcon-logscale-cloud/configuration-dynamic-config-settingdetails-query_result_row_count_limit.html | `QueryResultRowCountLimit` default 200000 rows; "As of version 1.260, the queryjobs endpoint always uses pagination". |
| https://library.humio.com/logscale-gdo/writing-queries-tail.html | A query without an aggregate gets `tail(200)` added. |
| https://library.humio.com/falcon-logscale-cloud/limits.html | Max CSV lookup file 200 MB; `head()`/`tail()`/`sort()` 20000 events. |
| https://library.humio.com/logscale-api/api-lookup.html | Files upload as multipart, part named `file`; "Uploading a file with the same name will replace the original file". |
| https://github.com/CrowdStrike/falconpy src/falconpy/_endpoint/_ngsiem.py | `StartSearchV1` POST, `GetSearchStatusV1` GET, `StopSearchV1` DELETE `/humio/api/v1/repositories/{repository}/queryjobs[/{id}]`; `UploadLookupV1` POST `/humio/api/v1/repositories/{repository}/files`; `CreateLookupFile` POST and `UpdateLookupFile` PATCH `/ngsiem-content/entities/lookupfiles/v1` (form: `search_domain`, `filename`, `file`). |
| https://developer.crowdstrike.com/api-reference/collections/ngsiem/ | Scopes: StartSearchV1 `NGSIEM: WRITE`, GetSearchStatusV1 `NGSIEM: READ`, UploadLookupV1 `NGSIEM: WRITE`, Create/UpdateLookupFile `NGSIEM Lookup Files: WRITE`. |
| https://github.com/CrowdStrike/fusion-skills (skills/lookup-files/SKILL.md, 2026-10-01) | "Importing an existing name overwrites it silently"; "5 uploads / 30s"; update is content-only. |
| https://developer.crowdstrike.com/falcon-mcp/getting-started/credentials/ and Okta, Torq docs (2026-10-29) | Cloud base URLs US-1, US-2, EU-1, US-GOV-1 (`api.laggar.gcw.crowdstrike.com`). |
| https://github.com/CrowdStrike/gofalcon falcon/api_client.go; tines.com and d3security.com API descriptions | `X-RateLimit-RetryAfter` is a Unix epoch; limit 6000 requests per minute per CID; 15 requests per minute per IP for invalid tokens. |
