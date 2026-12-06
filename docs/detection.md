# Detection content

The rules in [rules/](../rules/) come in two kinds, and the difference matters:

- **Claim rules** read what a process shows: a tag id on a command line, a marker file name, an
  image name, a hash, a DNS name. EDR records these from the kernel, but a tag id is not signed and
  EDR cannot verify signatures, so a claim rule finds a *claim* to look at. The untagged, foreign,
  inventory, launcher-hash, revoked-id and LLM-egress rules are claim rules.
- **Verdict rules** read what `agent-tag reconcile` decided: they join its lookup table
  (`lookup.csv`) with the EDR's process events on device, process id and start time. A verdict is
  the result of checking the launcher's hash or signer, the tag's signature, its validity and
  revocation at the process start, and its bindings, all against what the EDR recorded. The
  Defender rules under [rules/kql/verdicts/](../rules/kql/verdicts/) are verdict rules.

[rules/README.md](../rules/README.md) lists every rule, its cadence and how it is validated. This
page explains how to deploy them. None of them has run against a live tenant.

## Rules at a glance

Which rule covers which check, per product. [rules/README.md](../rules/README.md) lists every rule
with its cadence and how CI validates it. None of them has run against a live tenant.

| Check | Microsoft Defender (KQL) | Sigma (Sysmon) | CrowdStrike Falcon | Elastic |
| --- | --- | --- | --- | --- |
| Agent whose launch claim failed, or that is untagged, by reconcile's verdict | [`kql/verdicts/claim-invalid`, `agent-not-verified`](../rules/kql/verdicts/) | - | - | - |
| Defender's own AI agent inventory with verified owners | [`kql/verdicts/agentsinfo-owners`](../rules/kql/verdicts/) | - | - | - |
| Launcher that is not a build you publish | [`kql/launcher-hash-not-published.kql`](../rules/kql/launcher-hash-not-published.kql) (NRT) | [`sigma/agent-tag-launcher-hash-not-published.yml`](../rules/sigma/agent-tag-launcher-hash-not-published.yml) | - | - |
| Revoked tag id | [`kql/revoked-id.kql`](../rules/kql/revoked-id.kql) | [`sigma/agent-tag-revoked-tag-id.yml`](../rules/sigma/agent-tag-revoked-tag-id.yml) | [Custom IOA](../rules/crowdstrike/revoked-tag-ioa.txt) | [indicator match](../rules/elastic/revoked-tag.ndjson) |
| Unknown process talking to a model API (custom agents) | [`kql/verdicts/llm-egress`](../rules/kql/verdicts/) | [`sigma/llm-egress-unknown-process.yml`](../rules/sigma/llm-egress-unknown-process.yml) | [`crowdstrike/llm-egress.txt`](../rules/crowdstrike/llm-egress.txt) | [ES\|QL](../rules/elastic/llm-egress.ndjson) |
| Known agent running without an agent-tag launcher | [`kql/untagged-agent.kql`](../rules/kql/untagged-agent.kql) | [`sigma/untagged-ai-agent-windows.yml`](../rules/sigma/untagged-ai-agent-windows.yml), [`-linux`](../rules/sigma/untagged-ai-agent-linux.yml), [`-macos`](../rules/sigma/untagged-ai-agent-macos.yml) | [`crowdstrike/untagged-agent.txt`](../rules/crowdstrike/untagged-agent.txt) | - |
| Known agent started with a permission bypass or auto-approve flag (`--dangerously-skip-permissions`, `--yolo`, ...), unless a tag allows it | [`kql/unsafe-permission-bypass.kql`](../rules/kql/unsafe-permission-bypass.kql), [`kql/verdicts/unsafe-mode`](../rules/kql/verdicts/) | [`sigma/unsafe-permission-bypass-windows.yml`](../rules/sigma/unsafe-permission-bypass-windows.yml), [`-linux`](../rules/sigma/unsafe-permission-bypass-linux.yml), [`-macos`](../rules/sigma/unsafe-permission-bypass-macos.yml) | - | [`elastic/unsafe-permission-bypass.ndjson`](../rules/elastic/unsafe-permission-bypass.ndjson) |
| Launch that claims an owner key that is not yours | [`kql/foreign-tag.kql`](../rules/kql/foreign-tag.kql) | [`sigma/foreign-agent-tag.yml`](../rules/sigma/foreign-agent-tag.yml) | [`crowdstrike/foreign-tag.txt`](../rules/crowdstrike/foreign-tag.txt) | - |
| Inventory of tagged launches by tag id and claimed owner | [`kql/inventory.kql`](../rules/kql/inventory.kql), [`kql/verdicts/inventory-owners`](../rules/kql/verdicts/) | [`sigma/agent-tag-inventory.yml`](../rules/sigma/agent-tag-inventory.yml), [`sigma/agent-tag-marker.yml`](../rules/sigma/agent-tag-marker.yml) | [`crowdstrike/inventory.txt`](../rules/crowdstrike/inventory.txt) | - |

What CI proves: every KQL file runs in an Azure Data Explorer (Kusto) emulator on synthetic
Defender tables that hold every attack case of the reconcile scenario, and returns exactly the
expected rows; on a Windows runner with Sysmon and
[`rules/sysmon/agent-tag-sysmon.xml`](../rules/sysmon/agent-tag-sysmon.xml), the Sigma rules fire for
the lab's fake launcher, an untagged agent, a refused launch of a revoked tag and a program that
resolves a model API host, and stay silent for a genuine `run` or `wrap` launch; every Sigma rule passes `sigma
check` and converts to Kusto, Splunk and ES|QL. The Falcon and Elastic rules are only checked to
parse; the Elastic connector job in CI creates the lookup index from
[`rules/elastic/verdicts-index.json`](../rules/elastic/verdicts-index.json) in a real Elasticsearch
and joins it with `LOOKUP JOIN`, but runs its own query, not the shipped rules. Only the two
launcher rules can run near real time in Defender: everything that joins the verdicts is a
scheduled rule, at best hourly.

The untagged-agent rules look for an agent-tag parent, so they still flag an agent that `attach`
tagged from its hook: they match one process event at a time and do not look at a process's
children. The verdict rules (`kql/verdicts/agent-not-verified`) tell attached agents apart,
because reconcile judges the attach below the agent.

For fleets without one of those EDRs, [`osquery/agent-tag.conf`](../rules/osquery/agent-tag.conf)
is an osquery pack (catalog agents with their parents and claimed tag, launchers, processes with
`AGENT_TAG_ID` in their environment, marker files), and
[`wazuh/agent-tag_rules.xml`](../rules/wazuh/agent-tag_rules.xml) holds Wazuh rules for the launch
log, the `watch` and `scan --jsonl` verdicts and the gateway log, with MITRE ATT&CK ids, a rule for tag
ids in a CDB list of revoked tags, and rules for launches whose reconcile verdict the `wazuh-cdb`
connector pushed as a CDB list by launch id. [deploy/wazuh/](../deploy/wazuh/) adds the shared
agent configuration, a manager install script, a dashboard and an active response that is off by
default. See [Scan and watch](scan.md#osquery-pack) and [connectors/wazuh.md](connectors/wazuh.md).

The agent list is the agent catalog, [catalog/agents.json](../catalog/agents.json) (20 agents, and the editor
VS Code, which has no process of its own; list it with `agent-tag catalog`), which `reconcile` reads too; see [catalog/README.md](../catalog/README.md).
The rules are **generated** from it: `go run ./cmd/rulegen` rewrites the process names, command-line
markers, shims and model API hosts of every rule, and `go test ./rules` fails when a rule file
differs. The same command writes the MITRE ATLAS and OWASP ids of each rule (Sigma `tags`, Elastic
`threat`, comment lines in the others) from [rules/frameworks.json](../rules/frameworks.json); see
[the threat model](threat-model.md). Process names are best-effort and should be checked on your fleet. The editors themselves
(`Cursor.exe`, the Antigravity and Windsurf editors) are not in the list: they are editors, not
launched agents, and would flag every IDE session.

## Verdicts in Microsoft Defender

### 1. Make the lookup

Export the process events, reconcile them, and write the lookup table (see
[reconcile.md](reconcile.md)):

```sh
agent-tag reconcile --registry https://example.com/alice/registry \
    --input defender:processes.json --out verdicts/
# verdicts/lookup.csv: device,pid,start,verdict,reason,tag_id,owner,agent,purpose,mine
```

Run it on a schedule that is at least as frequent as the rules (every hour is the default the rules
assume). The connectors do both steps: `agent-tag reconcile --from defender --push lookup-csv`
pulls the events from Defender through Microsoft Graph and publishes the lookup, and the recipes in
[deploy/](../deploy/) run it every hour ([connectors.md](connectors.md)).

### 2. Put it where Defender can read it

Each verdict rule exists in two variants that differ only in the block between `VERDICT SOURCE
BEGIN` and `VERDICT SOURCE END`:

| Variant | Source | When |
| --- | --- | --- |
| `<rule>.externaldata.kql` | `externaldata` reads `lookup.csv` from an HTTPS URL | Defender without Sentinel |
| `<rule>.watchlist.kql` | `_GetWatchlist('agent-tag-verdicts')` | Microsoft Sentinel, or Defender with Sentinel data |

- **externaldata**: publish `lookup.csv` at a URL Defender can fetch, for example an Azure Blob
  Storage object with a read-only SAS token, and replace `https://REPLACE-ME.example.com/...` in the
  rule. The file holds owner names and purposes: keep the URL private and rotate the token. The
  `https-csv` connector uploads it on every run; the `defender-detections` connector can deploy
  the rules as custom detections with the URL filled in.
- **Watchlist**: create the watchlist `agent-tag-verdicts` from `lookup.csv` with `device` as the
  SearchKey, and replace it on every reconcile run; the `sentinel-watchlist` connector does that.
  Local uploads are limited to 3.8 MB; use `externaldata` for larger lookups.

See [connectors/microsoft.md](connectors/microsoft.md) for the permissions each connector needs.

Rules that read `externaldata` or join tables cannot run with the Continuous (NRT) frequency. The
verdict rules are scheduled rules; the hour of delay is the price of verification.

### 3. The rules

| Rule | What it reports |
| --- | --- |
| `agent-not-verified` | Agent processes (catalog names, interpreter packages, npm shims) whose verdict is `claim-invalid`, `untagged`, or missing from the lookup (`unreconciled`). `other-owner` is accepted by default (`AcceptedVerdicts`). Processes younger than `ReconcileLag` (1 hour) without a verdict are left for the next run. |
| `claim-invalid` | Every process of a launch whose claim failed, with the reason: forged launcher, stolen tag on the wrong binary, wrong account or host, revoked, expired, unknown or badly signed tag. The high-severity one. |
| `inventory-owners` | Verified and other-owner agents by tag, owner, agent and purpose, with devices, accounts and first and last seen. Hunting, not an alert. |
| `agentsinfo-owners` | Defender's own inventory of local AI agents (`AgentsInfo`, `Platform == "LocalAgents"`) with the owners agent-tag verified for the same device, account and agent. Hunting: `AgentsInfo` has no `ReportId`. |
| `llm-egress` | Connections to model API hosts from processes that are not browsers or editors and have no accepted verdict. See [LLM egress](#llm-egress-heuristic). |

`agentsinfo-owners` adds owners to Defender's inventory; it cannot write into it. It matches the
device by its first host label and the account without its domain or UPN suffix, because the
inventory and the process events spell them differently. Agents Defender lists that the catalog
does not know (editors such as Cursor and Windsurf, extensions) get no owner, and Microsoft's two
documentation pages disagree on whether the name column is `Name` or `AgentName`; the rule reads
whichever exists.

## Near-real-time rules in Defender

Two rules read one table and need no lookup, so they can run with the Continuous (NRT) frequency.
NRT rules may not contain comments, joins, unions or `externaldata`: paste only the text below the
line `// QUERY STARTS HERE`.

- [`launcher-hash-not-published.kql`](../rules/kql/launcher-hash-not-published.kql): a process
  named agent-tag, or any process whose command line has the shape of a launch claim (`run`,
  `wrap` or `attach` with `--tag`), whose image SHA-1 and SHA-256 are both outside your lists of
  accepted agent-tag builds. Defender often leaves SHA-256 empty and records SHA-1 reliably, so list
  both:

  ```sh
  sha1sum agent-tag; sha256sum agent-tag                  # Linux
  shasum -a 1 agent-tag; shasum -a 256 agent-tag          # macOS
  Get-FileHash agent-tag.exe -Algorithm SHA1; Get-FileHash agent-tag.exe -Algorithm SHA256  # Windows
  ```

  A forged launcher is caught here the moment it starts; a genuine build used with a stolen tag is
  not (that is `binding-mismatch` in reconcile).
- [`launcher-unsigned.kql`](../rules/kql/launcher-unsigned.kql): an agent-tag initiating process
  whose signature status is not `Valid`. agent-tag's own builds are not code-signed, so this rule
  is only for organizations that sign the builds they deploy, and it cannot check *who* signed
  (that needs a join with `DeviceFileCertificateInfo`).

## Revoked tag ids

agent-tag refuses a revoked tag on every machine that has the current revocation list. The
revoked-id content catches the rest: machines that did not pull yet, and launchers that are not
agent-tag. Every list comes from one command on a machine that pulls your registries:

| Product | Content | List |
| --- | --- | --- |
| Defender | [`kql/revoked-id.kql`](../rules/kql/revoked-id.kql), scheduled, `externaldata` | `agent-tag list --revoked --format csv`, published like `lookup.csv` |
| CrowdStrike Falcon | Custom IOA rule ([`crowdstrike/revoked-tag-ioa.txt`](../rules/crowdstrike/revoked-tag-ioa.txt), `.json`, `.tf`); hunting query [`crowdstrike/revoked-tag.txt`](../rules/crowdstrike/revoked-tag.txt) | `--format falcon`: one command-line regex per line |
| Elastic | Indicator match rule on `process.args` ([`elastic/install.txt`](../rules/elastic/install.txt)) | `--format elastic`: `_bulk` lines for the `agent-tag-revoked` index |
| Wazuh | CDB rule 100820 on the launch log ([docs/scan.md](scan.md#wazuh)) | `--format cdb` |
| Sigma | [`sigma/agent-tag-revoked-tag-id.yml`](../rules/sigma/agent-tag-revoked-tag-id.yml) | paste the ids into the rule |

The Defender rule alerts only for events at or after the revocation time. The Falcon regex and the
Sigma rule match any command line that names a revoked id, so `agent-tag verify <id>` matches too:
start Falcon with Detect, not Block. Elastic matches the id as a separate argument (`--tag <id>`)
and as `--tag=<id>`. A tag passed as a file or token has no id on the command line and is caught by
none of them.

## LLM egress heuristic

Agents built on a model SDK (`python agent.py`, `node bot.js`) match no catalog name. What they do
have in common is that they call a model API. The LLM-egress content reports processes that talk
to a model API host and are neither a browser nor an editor:

- the hosts are the model and agent backends of the [endpoint catalog](../catalog/README.md#the-endpoint-catalog)
  (`catalog/endpoints.json`, about 170 of them: Anthropic, OpenAI, Gemini, Vertex AI, Azure OpenAI and
  Foundry, Bedrock, Mistral, Cohere, Groq, xAI, DeepSeek, Alibaba, Moonshot, inference platforms such as
  Together, Fireworks, Cerebras and Hugging Face's inference providers, aggregators such as OpenRouter,
  gateways, resellers and the backends of the coding agents) and every agent's `llm_domains`. Web assistants
  (claude.ai, chatgpt.com's chat), agent infrastructure and model downloads are in the catalog but not in the
  rules; `reconcile` counts them ([AI egress attribution](reconcile.md#ai-egress-attribution));
- browsers and editors (the catalog's `browsers` and `editors`) are left out: a person on a chat
  website is not an agent, and editor-embedded agents run inside the editor process.

| Product | Content | Source of the connection | Verdict filter |
| --- | --- | --- | --- |
| Defender | [`kql/verdicts/llm-egress.*`](../rules/kql/verdicts/) | `DeviceNetworkEvents.RemoteUrl` | Yes: processes with an accepted verdict are dropped |
| Sigma (Sysmon) | [`sigma/llm-egress-unknown-process.yml`](../rules/sigma/llm-egress-unknown-process.yml) | Event 22 (DNS query), Windows | No: Sigma cannot join. Catalog agents are left out (the untagged rules judge them) |
| CrowdStrike Falcon | [`crowdstrike/llm-egress.txt`](../rules/crowdstrike/llm-egress.txt) | `DnsRequest` joined to `ProcessRollup2` | Optional, commented: a lookup file of `lookup.csv` |
| Elastic | [`elastic/llm-egress.ndjson`](../rules/elastic/llm-egress.ndjson) | Elastic Defend DNS events (Linux from 9.3) | A second rule with `LOOKUP JOIN` on the `agent-tag-verdicts` index (9.2 or later) |

These rules say which process talked to a model API. They cannot say whether it is an agent anyone
vouches for: that is what [`reconcile`'s network inputs](reconcile.md#ai-egress-attribution) add. They join
Sysmon, Defender, Elastic, Zeek and proxy telemetry with the verdicts and report `egress-unattributed` (nothing valid
stands behind the process), `egress-outside-scope` (a verified agent went where its tag's `hosts` scope does not
allow) and `relay-candidate` (an agent pointed at a host no catalog lists), and a shared host never makes a finding.

It is a heuristic. It also reports desktop chat apps, editor helper processes the catalog does not
list, CLI tools that call a model API once, and anything that only resolves a host. It misses
agents that reach a model through a gateway or proxy on another host, through a host the catalog
does not list, or through a renamed browser. `openrouter.ai` is also a website. Use it to find
candidates, then tag them or ask their owners.

## Agent configuration written by a process that is not the agent

The Tensorlake worm (stepsecurity.io, 2026-10-08) runs from an install script and writes `.claude/settings.json` and `.vscode/tasks.json`, so that the next agent
session runs a planted command. The rule files below look for the write itself: a file whose path is a configuration file of an agent (the `config` member of
every agent of the catalog, and the agent-config classes of [`catalog/sensitive-paths.json`](../catalog/sensitive-paths.json)), created, overwritten or renamed onto
by a process that is not an agent, an editor of the catalog, git or agent-tag. All of them are generated by `go run ./cmd/rulegen`; a new agent in the catalog extends them.

| Product | File |
| --- | --- |
| Sigma `file_event` | [`windows`](../rules/sigma/agent-config-written-windows.yml) (Sysmon event 11), [`linux`](../rules/sigma/agent-config-written-linux.yml), [`macos`](../rules/sigma/agent-config-written-macos.yml) |
| Microsoft Defender (KQL, one table, NRT-capable) | [`kql/agent-config-written.kql`](../rules/kql/agent-config-written.kql): `DeviceFileEvents` writes, with `AfterPackageManager` when the writer's parent is npm, pnpm, yarn or bun |
| Elastic (EQL) | [`elastic/agent-config-written.ndjson`](../rules/elastic/agent-config-written.ndjson) |
| osquery | the query `agent_tag_config_written` of [`osquery/agent-tag.conf`](../rules/osquery/agent-tag.conf) (`process_file_events`, Linux, needs the audit flags) |
| Sysmon | a `FileCreate` rule group of [`rules/sysmon/agent-tag-sysmon.xml`](../rules/sysmon/agent-tag-sysmon.xml) logs exactly these paths |

CI: the Kusto emulator runs the KQL rule on synthetic `DeviceFileEvents` (an npm install, a shell, the agent itself, an editor, a README, a delete); on the Windows
runner a stub that writes `.claude\settings.json` fires the Sigma rule and the same stub named `claude.exe` does not. The other rules are checked against
the catalog and converted, not run. What they cannot do: the writer is judged by its image name (an agent that runs under `node` is reported when it writes its
own settings), Sysmon event 11 is not logged for a change in place, and a rule sees one event: `agent-tag reconcile --input sysmon-file:` joins the same events
with the process tree and names the package manager above the writer ([Secret access and agent configuration writes](reconcile.md#secret-access-and-agent-configuration-writes),
[limits](limits.md#secret-access-and-agent-configuration-writes)).

## Sigma and Sysmon

Sigma is the canonical form of every rule it can express. The untagged-agent rule exists per
operating system (`untagged-ai-agent-windows.yml`, `-linux.yml`, `-macos.yml`), each with that
system's image forms and `product`; the rules whose logic is the same everywhere (foreign tag,
inventory, marker, revoked id) stay generic, so your key ids and revoked ids live in one file.
Sigma sees only the direct parent and joins nothing, so:

- a fake launcher named `agent-tag.exe` makes its own agent look tagged; the launcher-hash rule
  catches the launcher itself;
- a stolen tag launched through a build you publish raises no Sigma alert: only the
  informational inventory rule records the launch, and only `reconcile` finds the mismatch
  (`binding-mismatch:exe`).

[`rules/sysmon/agent-tag-sysmon.xml`](../rules/sysmon/agent-tag-sysmon.xml) is a minimal Sysmon
configuration for these rules: process creations of launchers, agents and claim-shaped command
lines with SHA-1 and SHA-256 hashes, marker files created and deleted, and DNS queries for the
model API hosts. Merge it into your own configuration (for example SwiftOnSecurity's or
sysmon-modular); on its own it logs nothing else.

`scripts/validate-sigma.sh <dir>` runs `sigma check` and converts every rule to Kusto, Splunk and
ES|QL with pinned pySigma backends; CI uploads the conversions as the `sigma-conversions` artifact.

## How the content is validated

| Check | What it proves | What it does not |
| --- | --- | --- |
| Kusto emulator (`scripts/validate-kql.sh`, CI job "KQL rules (Kusto emulator)") | Every KQL file parses and runs in the Azure Data Explorer engine and returns exactly the expected rows on synthetic Defender tables that hold every attack case of the reconcile scenario; the verdict lookup is what reconcile writes for those events | That Defender's portal accepts a rule as a custom detection or as NRT, that the tables in a live tenant look like the documented schema, or that `externaldata` reaches your URL |
| Sysmon and Chainsaw (`e2e/sysmon_test.go`, CI job "Sigma rules on Sysmon events") | On a Windows runner with Sysmon and the shipped config, the Sigma rules fire for the fake launcher, the untagged agent, a refused launch of a revoked tag and a process resolving a model API host, and stay silent for a genuine `run` and a genuine `wrap` launch | That a SIEM's conversion of the rules behaves the same as Chainsaw, or that a fleet's Sysmon configuration logs the same events |
| sigma check and conversions (`scripts/validate-sigma.sh`) | Every Sigma rule is valid and converts to Kusto, Splunk and ES\|QL | That a converted query finds anything |
| `go test ./rules` | Every rule lists every catalog agent, host, browser and editor it should; the JSON content parses; both verdict variants are identical outside their source block | Anything about a product |

Falcon and Elastic content is checked by `go test ./rules` only. Nothing has run against a live
Defender, Sentinel, Falcon or Elastic tenant; every rule file says so.
