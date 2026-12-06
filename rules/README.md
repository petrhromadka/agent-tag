# Detection rules

Queries and rules that use what agent-tag leaves behind (launcher command lines, marker files, the
launch log) and what `agent-tag reconcile` decides, for Microsoft Defender, Sigma, Sysmon,
CrowdStrike Falcon, Elastic, osquery and Wazuh. [docs/detection.md](../docs/detection.md) explains
how to deploy them; [What EDR sees](../docs/edr-traces.md) says which traces each EDR actually records.

Two kinds of rules:

- **Claim rules** read a tag id, an image name, a hash or a DNS name that a process shows. EDR
  cannot verify signatures and a tag id is not signed, so a match is a claim to look at.
- **Verdict rules** (`kql/verdicts/`) join the lookup table that `agent-tag reconcile` writes
  (`lookup.csv`) on device, process id and start time. Their verdicts come from checks of the
  launcher's hash or signer, the tag's signature, validity, revocation and bindings against what
  the EDR recorded.

**Status: not tested against live tenants.** Every rule says so in its header. What CI does run:

- **Kusto emulator** (`scripts/validate-kql.sh`, CI job "KQL rules (Kusto emulator)"): every `.kql`
  file runs in the Azure Data Explorer emulator on synthetic Defender tables (the reconcile
  scenario with every attack case, plus edge cases; [kql/testdata](kql/testdata/README.md)) and must
  return exactly its expected rows. `externaldata` reads the fixture CSVs over https; the watchlist
  variants read a `_GetWatchlist` with Sentinel's function body.
- **Sysmon and Chainsaw** (`e2e/sysmon_test.go`, CI job "Sigma rules on Sysmon events"): on a
  Windows runner with Sysmon 15 and [sysmon/agent-tag-sysmon.xml](sysmon/agent-tag-sysmon.xml), a
  genuine `run` and `wrap` launch, the lab's fake launcher, a stolen tag through an older build, an untagged agent,
  a refused launch of a revoked tag and a program that resolves a model API host run for real; the
  Sysmon log is exported and Chainsaw 2.18.1 hunts through it with the Sigma rules.
- **sigma check and pySigma** (`scripts/validate-sigma.sh`, CI job "Sigma rules"): every Sigma
  rule passes `sigma check` and converts to Kusto, Splunk and ES|QL; the conversions are a CI
  artifact.
- **osquery** (`osqueryi` 5.24.1, Linux and macOS) and **Wazuh** (`wazuh-logtest` of
  `wazuh-manager` 4.14.11, Linux).
- **`go test ./rules`**: every rule lists every catalog agent, model API host, browser and editor it
  should; JSON content parses; the two variants of a verdict rule differ only in their source.

## Rules

Validated: **E** Kusto emulator, **S** Sysmon with Chainsaw on Windows, **C** sigma check and
conversions only, **T** `go test` consistency checks only, **O** `osqueryi`, **W** `wazuh-logtest`.
Live tenant: no, for every rule.

### Microsoft Defender XDR (KQL)

| File | Kind | Cadence | Validated |
| --- | --- | --- | --- |
| [`kql/verdicts/claim-invalid`](kql/verdicts/) (`.externaldata.kql`, `.watchlist.kql`) | Detection (verdicts): a launch whose claim failed, with the reason | Scheduled | E |
| [`kql/verdicts/agent-not-verified`](kql/verdicts/) | Detection (verdicts): agent processes that are `claim-invalid`, `untagged` or not reconciled | Scheduled | E |
| [`kql/verdicts/llm-egress`](kql/verdicts/) | Detection (verdicts, heuristic): model API connections of non-browser, non-editor processes without an accepted verdict | Scheduled | E |
| [`kql/verdicts/inventory-owners`](kql/verdicts/) | Hunting (verdicts): verified agents by tag, owner, agent and purpose | Scheduled or on demand | E |
| [`kql/verdicts/agentsinfo-owners`](kql/verdicts/) | Hunting (verdicts): Defender's `AgentsInfo` local agents with their verified owners | On demand | E |
| [`kql/launcher-hash-not-published.kql`](kql/launcher-hash-not-published.kql) | Detection (claim): a launcher whose SHA-1 and SHA-256 are not published builds | NRT | E |
| [`kql/launcher-unsigned.kql`](kql/launcher-unsigned.kql) | Detection (claim): an agent-tag initiating process without a valid signature; only for organizations that sign their builds | NRT | E |
| [`kql/revoked-id.kql`](kql/revoked-id.kql) | Detection (claim): a revoked tag id on a command line or marker, from `list --revoked --format csv` | Scheduled | E |
| [`kql/untagged-agent.kql`](kql/untagged-agent.kql) | Detection (claim): a known agent without a launcher parent or grandparent | Scheduled | E |
| [`kql/unsafe-permission-bypass.kql`](kql/unsafe-permission-bypass.kql) | Detection (claim, generated from the catalog's `unsafe_modes`): a known agent started with a flag that skips or lowers its permission prompts, unless a launcher with a tag claim started it | Scheduled | E |
| [`kql/agent-config-written.kql`](kql/agent-config-written.kql) | Detection (generated from the catalog's `config` paths and `catalog/sensitive-paths.json`): a process that is not an agent, an editor or git wrote an agent's hooks, MCP, skills or rules file; `AfterPackageManager` when its parent is npm, pnpm, yarn or bun | Scheduled or NRT | E |
| [`kql/verdicts/unsafe-mode`](kql/verdicts/) | Detection (verdicts): the same, minus the launches reconcile verified (a valid tag whose `modes` binding allows the mode) | Scheduled | E |
| [`kql/foreign-tag.kql`](kql/foreign-tag.kql) | Detection (claim): a launch that claims an owner key that is not yours | Scheduled | E |
| [`kql/inventory.kql`](kql/inventory.kql) | Hunting (claim): tagged launches by tag id and claimed owner | On demand | E |
| [`kql/reconcile-export.kql`](kql/reconcile-export.kql) | Export for `agent-tag reconcile`, no alert | On demand | E |
| [`kql/agentsinfo-export.kql`](kql/agentsinfo-export.kql) | Export of Defender's `AgentsInfo` local agents for `agent-tag reconcile`, no alert | On demand | E |

### Sigma and Sysmon

| File | Kind | Validated |
| --- | --- | --- |
| [`sigma/untagged-ai-agent-windows.yml`](sigma/untagged-ai-agent-windows.yml) | Claim: a known agent without `agent-tag.exe run` or `wrap` as its parent (`product: windows`; keeps the id of the former `untagged-ai-agent.yml`) | S, C |
| [`sigma/unsafe-permission-bypass-windows.yml`](sigma/unsafe-permission-bypass-windows.yml), [`-linux`](sigma/unsafe-permission-bypass-linux.yml), [`-macos`](sigma/unsafe-permission-bypass-macos.yml) | Claim, generated from the catalog's `unsafe_modes`: a known agent started with a permission bypass or auto-approve flag, not as the child of an `agent-tag run` or `wrap` with a tag claim | S (Windows), C |
| [`sigma/agent-config-written-windows.yml`](sigma/agent-config-written-windows.yml), [`-linux`](sigma/agent-config-written-linux.yml), [`-macos`](sigma/agent-config-written-macos.yml) | Detection (generated): the same write as a `file_event` (Sysmon event 11 on Windows); the Windows rule runs against Sysmon in CI | S (Windows), C |
| [`sigma/untagged-ai-agent-linux.yml`](sigma/untagged-ai-agent-linux.yml), [`-macos.yml`](sigma/untagged-ai-agent-macos.yml) | The same for Linux and macOS | C |
| [`sigma/agent-tag-launcher-hash-not-published.yml`](sigma/agent-tag-launcher-hash-not-published.yml) | Claim: a launcher whose Sysmon `Hashes` holds no published SHA-256 (`product: windows`) | S, C |
| [`sigma/agent-tag-revoked-tag-id.yml`](sigma/agent-tag-revoked-tag-id.yml) | Claim: a revoked tag id on a command line | S, C |
| [`sigma/llm-egress-unknown-process.yml`](sigma/llm-egress-unknown-process.yml) | Claim, heuristic: a DNS query for a model API host by a process that is not an agent, browser or editor (Sysmon Event 22) | S, C |
| [`sigma/foreign-agent-tag.yml`](sigma/foreign-agent-tag.yml) | Claim: a launch that claims an owner key that is not yours | S (stays silent for your own key), C |
| [`sigma/agent-tag-inventory.yml`](sigma/agent-tag-inventory.yml) | Inventory: every `agent-tag run` and `wrap` | S, C |
| [`sigma/agent-tag-marker.yml`](sigma/agent-tag-marker.yml) | Inventory: marker files created | S (runs; not asserted), C |
| [`sysmon/agent-tag-sysmon.xml`](sysmon/agent-tag-sysmon.xml) | Sysmon configuration for the rules above; merge it into yours | S (installed by Sysmon 15.22) |

In the Sysmon test the fake launcher fires the launcher-hash rule, the untagged agent fires the
untagged rule, the refused launch fires the revoked-id rule and the resolving program fires the
egress rule (a program named `chrome.exe` that resolves the same host does not); the genuine `run`
and `wrap` launches fire nothing but the informational inventory rule. A stolen tag run through an older build you
publish also fires only the inventory rule: Sigma cannot see bindings, and only `reconcile` finds
that launch (`binding-mismatch:exe`).

### CrowdStrike Falcon

| File | Kind | Validated |
| --- | --- | --- |
| [`crowdstrike/revoked-tag-ioa.txt`](crowdstrike/revoked-tag-ioa.txt) with [`.json`](crowdstrike/revoked-tag-ioa.json) and [`.tf`](crowdstrike/revoked-tag-ioa.tf) | Custom IOA rule (Process Creation, Detect by default) for revoked tag ids, from `list --revoked --format falcon` | T |
| [`crowdstrike/revoked-tag.txt`](crowdstrike/revoked-tag.txt) | Hunting: revoked tag ids in `ProcessRollup2` | T |
| [`crowdstrike/llm-egress.txt`](crowdstrike/llm-egress.txt) | Hunting, heuristic: `DnsRequest` for model API hosts joined to the process; optional verdict lookup | T |
| [`crowdstrike/untagged-agent.txt`](crowdstrike/untagged-agent.txt) | Hunting: a known agent without a launcher parent | T |
| [`crowdstrike/foreign-tag.txt`](crowdstrike/foreign-tag.txt) | Hunting: a launch that claims an owner key that is not yours | T |
| [`crowdstrike/inventory.txt`](crowdstrike/inventory.txt) | Hunting: tagged launches by tag id and claimed owner | T |
| [`crowdstrike/reconcile-export.txt`](crowdstrike/reconcile-export.txt) | Export for `agent-tag reconcile`, no alert | T |

### Elastic

| File | Kind | Validated |
| --- | --- | --- |
| [`elastic/revoked-tag.ndjson`](elastic/revoked-tag.ndjson) with [`revoked-index-template.json`](elastic/revoked-index-template.json) | Indicator match rule: `process.args` holds a revoked tag id (`--tag <id>` or `--tag=<id>`), from `list --revoked --format elastic` | T |
| [`elastic/llm-egress.ndjson`](elastic/llm-egress.ndjson) with [`verdicts-index.json`](elastic/verdicts-index.json) | Two ES\|QL rules, heuristic: DNS lookups of model API hosts by non-browser, non-editor processes; the second drops verified processes with `LOOKUP JOIN` | T |

| [`elastic/unsafe-permission-bypass.ndjson`](elastic/unsafe-permission-bypass.ndjson) | Two rules generated from the catalog's `unsafe_modes`: an EQL rule for the flags, and an ES\|QL rule that drops the launches whose reconcile verdict is `verified` (same lookup index as `llm-egress`) | T |
| [`elastic/agent-config-written.ndjson`](elastic/agent-config-written.ndjson) | One EQL rule, generated: agent configuration written by a process that is not an agent, an editor or git | T |

[`elastic/install.txt`](elastic/install.txt) has the API calls.

### osquery and Wazuh

| File | Kind | Validated |
| --- | --- | --- |
| [`osquery/agent-tag.conf`](osquery/agent-tag.conf) | Query pack: catalog agents with parent, grandparent, hash and claimed tag; `agent_tag_unsafe_mode` (agents with a permission bypass flag, generated from the catalog); launchers; `AGENT_TAG_ID` from `process_envs` (Linux, macOS); marker files. Every row is a claim. See [docs/scan.md](../docs/scan.md#osquery-pack) | O (the Windows marker query has not run) |
| [`wazuh/agent-tag_rules.xml`](wazuh/agent-tag_rules.xml) | Rules for the launch log (`start`, `stop`, `attach`, `refused`), the verdict records of `watch`, `scan --jsonl` and `reconcile --jsonl`, tag ids in the CDB list `list --revoked --cdb` writes, launches whose reconcile verdict is in the CDB list the `wazuh-cdb` connector pushes (100830-100833), the gateway log (100840-100850) and the active response (100860-100863); levels and MITRE ATT&CK ids per rule. Setup, dashboard and active response: [docs/connectors/wazuh.md](../docs/connectors/wazuh.md) | W (the log collector, the API and the active response too) |

## Cadence in Defender

A Continuous (NRT) custom detection may read one table and may not contain comments, joins,
unions or `externaldata`. Only `launcher-hash-not-published.kql` and `launcher-unsigned.kql` fit:
paste the text below their `// QUERY STARTS HERE` line. Everything that joins the verdicts or reads
`externaldata` is a scheduled rule, at best hourly.

The rules find a launch on a command line with the shape reconcile reads, the regular expression
`(^|\s)(run|wrap)\s(.*\s)?-{1,2}tag(\s|=)` (`run` and `wrap` start the agent as their child; the
launcher-hash rules and the export add `attach`, which a forged launcher can claim too), not with
the v1 rules' `has " run "`, which missed `wrap` launches altogether. The emulator settles
the open question (subtest `has-run-semantics`): the padded needle needs a space on both sides, so
it matches any space-delimited `run`, launch or not (`agent-tag verify run --json`), and misses a
`run` at the end of the line; it is not the same as the bare term `has "run"`, which matches both.

## Before you use the owner rules

- Replace the placeholder key id `000000000000` with the 12 hex `key id` values printed by
  `agent-tag keygen`. Until you do, every tag counts as foreign.
- Every rule recognizes both tag id formats: v1 `agt_<12 hex key id>_<12 hex random>` and v2
  `agt2_<32 hex key fingerprint>_<16 hex random>`. The owner key id the rules extract is the 12 hex
  short key id for both (for v2 the first 12 hex characters of the fingerprint), so your one list
  of key ids covers both formats; the Sigma filter lists `'agt_<key id>_'` and `'agt2_<key id>'`
  per key. Putting the full fingerprint in the list would add no proof, because a tag id on a
  command line is an unsigned claim either way. The full fingerprint matters where signatures are
  verified (`agent-tag verify`), not in EDR. The KQL and Falcon owner queries also output a
  `TagFormat` column (`v1` or `v2`).
- Fill the launcher hash lists of the launcher-hash rules with the SHA-1 and SHA-256 of every
  agent-tag build you accept, and the revoked-id lists from `agent-tag list --revoked`.
- EDR cannot verify signatures, and a tag id is not signed: any process can put any tag id,
  with your key id or another, on its command line or in a file name. A rule match shows a
  launcher or file name that *claims* a tag, and filtering out your key ids does not prove those
  launches are yours. See "Security considerations" in [docs/spec.md](../docs/spec.md).

## Export queries for reconcile

Three files are not detections but exports for [`agent-tag reconcile`](../docs/reconcile.md), which
verifies the launch claims the claim rules can only find. They raise no alert.

| File | Exports |
| --- | --- |
| [`kql/reconcile-export.kql`](kql/reconcile-export.kql) | Defender `DeviceProcessEvents` of agents, launchers, launch claims and their children, with the code signers from `DeviceFileCertificateInfo`. Read as `--input defender:<file>`. The `defender` connector runs it through Microsoft Graph. |
| [`kql/agentsinfo-export.kql`](kql/agentsinfo-export.kql) | Defender's inventory of local AI agents (`AgentsInfo`, `Platform == "LocalAgents"`): the newest record of each agent that is not deleted or uninstalled, with the device, account, process, `TrustedProcess`, `AutoApprove` and MCP servers as plain columns. Read as `--input agentsinfo:<file>`. The `defender-agentsinfo` connector runs it through Microsoft Graph. |
| [`crowdstrike/reconcile-export.txt`](crowdstrike/reconcile-export.txt) | Falcon `ProcessRollup2` and `SyntheticProcessRollup2` of the chosen hosts, in LogScale and legacy Event Search syntax. Read as `--input falcon:<file>`. The `falcon` connector runs its LogScale query. |

Sysmon, osquery and Elastic need no query file; their export steps are in
[docs/reconcile.md](../docs/reconcile.md). The connectors embed these files in the binary, so a
change to them starts the connectors' checkpoints over ([docs/connectors.md](../docs/connectors.md)).

## Extending the lists

The agent list is the agent catalog, [`catalog/agents.json`](../catalog/agents.json), which
`reconcile` uses too, and so are the model API hosts of the LLM-egress rules. Those lists are
**generated**: run `go run ./cmd/rulegen` after you change the catalog, and it rewrites the text
between the `GENERATED BEGIN` and `GENERATED END` comment lines of every rule file (the KQL queries,
the Sigma rules, the Sysmon configuration, the CrowdStrike searches) and, because JSON has no
comments, the agent query of the osquery pack and the host lists of the Elastic rules.
`go test ./rules` fails when a rule file differs from what the generator writes, and when a rule
misses an entry of the catalog. The browsers and editors of the LLM-egress rules are still kept in
sync by hand, at the spots marked `EXTEND HERE`; the other `EXTEND HERE` spots (launcher builds,
revoked ids) are yours to fill in. [catalog/README.md](../catalog/README.md#adding-an-agent) has the
steps to add an agent.

The MITRE ATLAS and OWASP ids of every rule are generated too, from
[`frameworks.json`](frameworks.json) (Sigma `tags`, an Elastic `threat` member and tags, comment
lines in the KQL, CrowdStrike and Wazuh files, between `GENERATED BEGIN frameworks` and `GENERATED END
frameworks`); `go test ./internal/framework` fails for a rule file that has no entry there. What the
ids mean and what agent-tag does not cover: [docs/threat-model.md](../docs/threat-model.md).
