# KQL test data

Every `.kql` file under `rules/kql` is run in the Azure Data Explorer (Kusto) emulator against the
synthetic tables below, and its full result is compared with `expected/`. The test is
`TestKustoEmulator` in `rules/kql_test.go`; `scripts/validate-kql.sh` starts the emulator and runs it.

```
scripts/validate-kql.sh                # compare
scripts/validate-kql.sh -update-kql    # rewrite expected/ from what the emulator returns, then review the diff
```

The fixtures are synthetic. They follow the documented schema of each Defender table (Microsoft
Learn, read 2026-12-04) but none was exported from a live tenant. `now()` is fixed to
`2026-12-01T12:00:00Z` (the `query_now` request property, or a `set query_now` statement when the
emulator does not take the property), so `ago()` and every lookback window are the same on every run.

## The world

It is the shared reconcile scenario (`internal/reconcile/testdata/README.md`). The process events are
`internal/telemetry/defender/testdata/export.csv` plus `fixtures/DeviceProcessEvents.extra.csv`, and
the verdict lookup is `internal/telemetry/defender/testdata/defender-csv.golden.csv`, exactly what
`agent-tag reconcile` writes for that export. So a change of the scenario changes the expected rows
here, and the rules are checked against what reconcile really produces.

| Fixture | Content |
| --- | --- |
| `export.csv` | cases 1 to 10 of the scenario: verified, fake launcher, wrong binary, wrong user, other host, revoked, unknown id, untagged shim chain, other owner, and the MCP server of a verified agent |
| `DeviceProcessEvents.extra.csv` | gemini.exe before and inside the reconcile lag (11001, 11002); a launcher with neither hash (12001) and its children; a renamed launcher with the claim shape (12002); `agent-tag rerun --tag ...` (12003) and `agent-tag verify --tag ... run` (12004), which are not launches; `run --tag=<v1 id>` of a foreign key (12005); a launch of the revoked T2 before it was revoked (15001); a launch of T1 whose command line names the revoked T2 second (15002: `revoked-id.kql` checks every id, not the first); a shim chain under a launcher that wrote its marker (14001 to 14003) |
| `DeviceNetworkEvents.csv` | model API connections of verified, claim-invalid, untagged and other-owner agents; of processes with no verdict inside and outside the lag; of browsers and editors (`chrome.exe`, `Code.exe`, `Code Helper (Renderer)`, `firefox-bin`); a URL form of RemoteUrl; wildcard hosts; look-alike hosts that must not match; a connection outside the lookback |
| `DeviceFileEvents.csv` | marker files of launchers (`<tag id>.<pid>.json`), and ones that must be ignored (modified, wrong folder, not made by a launcher) |
| `DeviceFileCertificateInfo.csv` | signer records, two for one hash (the newest wins), a signed but untrusted one, an unsigned one |
| `AgentsInfo.csv` | Defender's local agent profiles: two records of one agent, a profile whose device is a short host name and whose account has a domain, a deleted profile, a profile of another platform, an agent the catalog does not map. It is also what `agentsinfo-export.kql` runs on (`expected/agentsinfo-export.csv`), and `internal/telemetry/agentsinfo` reconciles it with the scenario's Defender export |
| `UnsafeProcessEvents.csv` | its own process table for the permission bypass rules (`kqlTestValues` points them at it), so that no other rule's result changes: a verified launch with the flag (1002), the fake launcher with the claim shape (2002), an untagged `node` of Claude Code with `--permission-mode bypassPermissions` (8002), `gemini --yolo` and `gemini -y` the lookup does not know, `--approval-mode auto_edit` inside the reconcile lag, a plan-mode claude and a PowerShell that names the flag, which are not reported |
| `revoked.csv` | what `agent-tag list --revoked --format csv` prints: `tag_id,kid,revoked_at,reason` |

`Watchlist` and `_GetWatchlist` are built by the test: the Microsoft Sentinel `Watchlist` table
(documented columns) holds the same verdicts as items of the watchlist `agent-tag-verdicts`, plus an
older version of one item and a deleted item, and `_GetWatchlist` is the function body Sentinel uses
(newest row per item, no deleted items, `bag_unpack` of the item), so both variants of a verdict rule
return the same rows and share one expected file.

## What the harness changes in a rule

Nothing else than the following, each in one place of `rules/kql_test.go`:

- **The lookup URLs.** `https://REPLACE-ME.example.com/agent-tag/lookup.csv` and `.../revoked.csv` are
  replaced by a Go https server on the runner that serves the fixture files, reached from the
  container as `host.docker.internal`. The emulator speaks only TLS to external URLs (plain http
  fails with "TLS error"), so `scripts/validate-kql.sh` makes a throwaway CA and a certificate for
  `host.docker.internal` and adds the CA to the container's trust store; `externaldata` then reads
  the fixtures for real, and the script requires that (`AGENT_TAG_KUSTO_EXTERNALDATA=https`). Without
  it (`=datatable`, or no openssl) every `externaldata(...)[url]` is replaced by a `datatable` of the
  same rows, and each rule's real `externaldata` text is still run once to prove that it parses and
  binds (the log says `EXTERNALDATA FALLBACK`).
- **REPLACE placeholders** that match nothing (`kqlTestValues`): the owner key of `foreign-tag.kql`
  and `inventory.kql`, and the launcher hashes of `launcher-hash-not-published.kql`, are set to the
  scenario's values. Without them every tag is foreign and every launcher unpublished.
- **The order of the NRT rules.** A Continuous (NRT) query keeps no `order by`, so the harness appends
  `| order by Timestamp asc, ReportId asc`.
- **The columns compared for `reconcile-export.kql`**, whose result has about 50 columns copied from
  the fixtures: only those that carry its logic (`kqlCompareColumns`).

What is normalized in a result: datetimes are written as RFC 3339 in UTC with the shortest fraction,
and dynamic values as compact JSON. Everything else is compared as the emulator returns it, in order.

## The cases the expected files pin down

- `has " run "`: the subtest `has-run-semantics` runs it in the engine next to `has "run"` and the
  claim-shape regex. The padded needle needs a space on both sides: it matches any space-delimited
  `run`, launch or not (`agent-tag verify run --json`), and misses a `run` at the end of the line,
  which the bare term matches. The rules use the claim-shape regex
  `(^|\s)(run|wrap)\s(.*\s)?-{1,2}tag(\s|=)` instead (the subtest pins that it finds `wrap`, which
  the padded needle misses). `rerun` (12003) and
  `verify --tag ... run` (12004) must not be read as launches by `foreign-tag.kql`, `inventory.kql`
  and `revoked-id.kql`; `run --tag=<v1 id>` (12005) must be.
- Package markers such as `@anthropic-ai/claude-code` have slashes, a Windows command line has
  backslashes: the rules match a copy of the command line with the backslashes turned into slashes,
  or the untagged shim chain (case 8) would not be recognized.
- Reconcile lag: a process with no verdict is reported as `unreconciled` (or `no-verdict` for network
  events) only when it is older than one hour before now; 11002 and 13002 are inside the lag.
- `other-owner` is accepted by default (case 10 is not reported by `agent-not-verified` and
  `llm-egress`).
