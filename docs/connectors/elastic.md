# Elastic: source `elastic` and target `elastic-lookup`

Status: contract-tested against documented response shapes, and integration-tested in CI against a
single-node Elasticsearch 9.5.7 container (`scripts/validate-elastic.sh`, job `elastic`). Not
live-tested against a production deployment or Elastic Cloud. To watch the whole loop once, with a
tagged agent, an impostor and an untagged agent, run the [EDR lab](../demo-lab.md#edr-detection-lab-elastic)
(`docker compose -f deploy/demo/compose.edr.yaml up --build --abort-on-container-exit`); it uses
this connector with the privileges below.

## Configuration

```json
{
  "v": 1,
  "sources": {
    "es": {
      "type": "elastic",
      "url": "https://es.example.com:9200",
      "api_key": "env:AGENT_TAG_ES_SOURCE_KEY",
      "index": "logs-endpoint.events.process-*",
      "slice": "1h",
      "page_limit": 5000,
      "tls": {"ca_file": "es-ca.pem"}
    }
  },
  "targets": {
    "es-lookup": {
      "type": "elastic-lookup",
      "url": "https://es.example.com:9200",
      "username": "agent-tag-lookup",
      "password": "file:/etc/agent-tag/es-password",
      "index": "agent-tag-verdicts"
    }
  }
}
```

```
agent-tag reconcile --from es --push es-lookup --me <key> --launcher <build>
```

## Options

Both types:

| Option | Meaning |
| --- | --- |
| `url` | Elasticsearch endpoint, `https://host:9200`. Plain `http` is accepted for loopback addresses only (credentials are never sent in clear to another host). Elastic Cloud IDs are not supported: use the endpoint URL. |
| `api_key` | Secret reference (`env:NAME` or `file:PATH`) to the `encoded` value of Create API key. Sent as `Authorization: ApiKey <key>`. |
| `username`, `password` | Basic authentication; `password` is a secret reference. Give `api_key` or `username` and `password`, not both. |
| `tls.ca_file` | PEM file with the CA of a private Elasticsearch certificate. There is no option to skip verification. |

Source `elastic`:

| Option | Default | Meaning |
| --- | --- | --- |
| `index` | `logs-endpoint.events.process-*` | Index, data stream or pattern (comma separated) the default query reads. Elastic Defend's process data stream by default; Winlogbeat, Auditbeat and other ECS process sources work with their index and `"filter": false`. |
| `filter` | `true` | Keep only what the reconciler needs, as `rules/kql/reconcile-export.kql` does: launchers, command lines with the shape of a launch claim (`run`, `wrap` or `attach` then `--tag`), catalog agents (process name, interpreter plus package marker, npm shim) and the processes whose parent is a launcher, an agent or a claim. `false` pulls every process start. |
| `query` | the default | Replaces the `FROM ... WHERE ...` part. Must start with `FROM`; cannot be combined with `index` or `filter`. The connector adds the window, `SORT @timestamp ASC` and `LIMIT`. Use `FROM idx METADATA _source` (the documents arrive whole) or return the ECS fields as columns with their dotted names, `@timestamp` included. |
| `slice` | `1h` | Longest time slice of one query (Go duration). |
| `page_limit` | `5000` | Rows a query may return before its slice is split in halves, 1 to 9999. The query asks for `page_limit + 1` rows to see that a page is full, which must stay within ES\|QL's default cap of 10,000 rows. |

Target `elastic-lookup`:

| Option | Default | Meaning |
| --- | --- | --- |
| `index` | `agent-tag-verdicts` | Lookup index, one lower case name. |
| `bulk_size` | `5000` | Documents per `_bulk` request. |

## What it does

Source. For every time slice of the window `[from, to)` it sends `POST /_query?drop_null_columns=true`
with the ES|QL text and the window as a Query DSL `range` filter on `@timestamp` (so the window applies
to the source documents whatever the query does). The default query is

```
FROM logs-endpoint.events.process-* METADATA _source
| WHERE event.category : "process" AND event.type : "start"
| WHERE TO_LOWER(process.name) IN (...) OR (interpreter AND package marker) OR (shim) OR (claim shape)
    OR TO_LOWER(process.parent.name) IN (...) OR (parent claim shape)
| SORT @timestamp ASC
| LIMIT 5001
| KEEP _source
```

Each row is a document; the documents go through the ECS adapter (`internal/telemetry/elastic`), which
reads the same fields as for `--input elastic:<file>`. `event.category` and `event.type` are compared
with the match operator `:`, because `==` on a multi-valued field yields null and drops the row without
an error. The default query returns `_source` rather than a field list because ES|QL fails a `KEEP` of a
field or pattern that no queried index maps. It does fail on a `WHERE` field that is not mapped: for an
index without `process.parent.command_line`, set `"filter": false` or write a `query`.

Target. `GET /<index>` (404: `PUT /<index>` with `rules/elastic/verdicts-index.json`, `index.mode:
lookup`; an existing index of another mode is an error), then `POST /<index>/_bulk` in chunks with one
document per process (`_id` = hash of device, pid and start; fields `host.name`, `process.pid`,
`verdict_start`, `verdict`, `verdict_reason`, `tag_id`, `owner`, `agent`, `purpose`, `mine`, and `run_id`),
`POST /<index>/_refresh`, and `POST /<index>/_delete_by_query` for the documents of other runs
(`conflicts=proceed`). The lookup is the state of the last successful run.

The documents join with `LOOKUP JOIN agent-tag-verdicts ON host.name, process.pid`
(`rules/elastic/llm-egress.ndjson`). `LOOKUP JOIN` with a list of join fields needs Elastic Stack 9.2 or
later (a single field: 9.1); the lookup index must have `index.mode: lookup` (a single shard). The source
itself uses ES|QL with the match operator `:`, `CONTAINS`, `RLIKE` and `TO_LOWER`; it was tested on 9.5.7 only, so treat older 9.x as untested.

## Privileges (least privilege)

Source: an API key restricted to the process indices.

```
POST /_security/api_key
{"name": "agent-tag-source",
 "expiration": "90d",
 "role_descriptors": {"agent-tag-source": {
   "indices": [{"names": ["logs-endpoint.events.process-*"],
                "privileges": ["read", "view_index_metadata"]}]}}}
```

Target: a role limited to the lookup index, for a user (or an API key with the same descriptor).

```
PUT /_security/role/agent-tag-lookup
{"indices": [{"names": ["agent-tag-verdicts"],
  "privileges": ["create_index", "index", "delete", "read", "view_index_metadata", "maintenance"]}]}
```

`create_index` is only needed for the first run (or create the index yourself and drop it),
`index` writes, `delete` and `read` serve `_delete_by_query`, `view_index_metadata` the `GET /<index>`
check, `maintenance` the refresh. A rule that reads the lookup needs `read` on it as well. The
end-to-end test (`e2e/elastic_test.go`) runs with exactly these privileges. The API key must be the
`encoded` value of the response. In Kibana, "Stack Management > API keys" creates the same.

## Limits

- ES|QL has no pagination and returns at most 10,000 rows per query (default
  `esql.query.result_truncation_max_size`), whatever the `LIMIT`. The connector slices the window and
  splits a slice whose page is full, down to one second; a full page at one second is an error. Keep
  `page_limit + 1` below the cluster's limit: a cluster configured below it truncates silently and the
  connector cannot see it.
- A partial result (`is_partial: true`) is an error: rows are missing. Warning headers of the response
  are logged.
- An API key cannot be refreshed. A 401 stops the run with a message that says the key is expired,
  revoked or invalid and how to create a new one. Rotate keys before their `expiration`.
- A run in which any source failed pushes nothing: the lookup keeps the rows of the last complete run.
  A failed `_bulk` (any item rejected) stops before the old rows are removed; the index then holds a
  mix of two runs until the next successful run.
- `host.name` in the lookup is reconcile's device column: it must be spelled as the join side spells it.
- No async queries, no Elastic Cloud ID, no cross-cluster options.

## Sources (read 2026-12-04)

| URL | Date | Finding |
| --- | --- | --- |
| https://www.elastic.co/docs/reference/query-languages/esql/esql-rest | current docs | `POST /_query` body `query`, `filter`, `params`, `columnar`; response `columns` and `values`; `drop_null_columns` adds `all_columns`; async queries with `wait_for_completion_timeout`. |
| https://www.elastic.co/docs/reference/query-languages/esql/limitations | current docs | "By default, an ES|QL query returns up to 1,000 rows. You can increase the number of rows up to 10,000 using the LIMIT command." Settings `esql.query.result_truncation_default_size` and `_max_size`. No pagination. |
| https://www.elastic.co/docs/reference/query-languages/esql/commands/lookup-join | current docs | "Indices used for lookups must be configured with the `lookup` index mode"; join on a field list. |
| https://www.elastic.co/docs/reference/query-languages/esql/esql-unmapped-fields | current docs | Default: "The query fails when it references a field that is not mapped in any queried index"; `SET unmapped_fields="nullify"` is generally available from 9.4. |
| Test against Elasticsearch 9.5.7 (tar.gz, sha512 checked), 2026-12-04 | 2026-12-04 | `KEEP` of a pattern that matches nothing is an error ("No matches found for pattern"); `METADATA _source` returns the document as an object in a column of type `_source`; `wildcard` fields work with `RLIKE`; `:` matches multi-valued keyword fields. Measurement; wins over docs where they differ. |
| https://discuss.elastic.co/t/elasticsearch-8-19-26-9-4-10-9-5-7-security-update-esa-2026-r2xp-mvhw/391846 | 2026-11-23 | 9.5.7 fixes ESA-2026-r2xp-mvhw (affects 9.4.0 to 9.4.9 and 9.5.0 to 9.5.6). |
| https://www.elastic.co/blog/whats-new-elastic-9-6-0 | 2026-11-23 | 9.6 on serverless; self-managed "expected in early December". The image is pinned to 9.5.7. |
| docker.elastic.co registry API, manifest of `elasticsearch/elasticsearch:9.5.7` | 2026-12-04 | `Docker-Content-Digest: sha256:8aa3b18f6a26880f4c2fa1ffb37a48213e201b0b6a1a47412c66b1f5d533de91` (manifest list). |
