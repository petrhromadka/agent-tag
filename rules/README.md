# Detection rules

Queries that use what `agent-tag run` leaves behind (launcher command line, marker file) to find
AI agents running without a tag, launches that claim owner keys that are not yours, and an
inventory of tagged launches. See the main [README](../README.md) for the overview, including
which traces each EDR actually records.

**Status: not tested against live EDR tenants.** Every rule says so in its header. The Sigma files
pass `sigma check` (sigma-cli); the KQL and Falcon queries follow the documented schemas but have
not been run on real data. Run them as hunting queries first and expect to adjust field names.
The osquery pack and the Wazuh rules run in CI (`osqueryi` 5.24.1 on Linux and macOS,
`wazuh-logtest` of `wazuh-manager` 4.14.11 on Linux), but not on a live fleet.

| Directory | Platform | Notes |
| --- | --- | --- |
| `kql/` | Microsoft Defender XDR advanced hunting | The untagged-agent query also checks the grandparent through the marker file, so launch chains such as `agent-tag` -> `claude.cmd` -> `node` are covered. It uses joins, so as a custom detection it must be scheduled (Continuous/NRT rules cannot join), and Defender's capped file events can drop the marker it joins on. |
| `sigma/` | Sigma, convert for your SIEM/EDR | Direct parent only (Sigma `process_creation` has no grandparent). |
| `crowdstrike/` | CrowdStrike Falcon Event Search | Direct parent in the main query; an optional grandparent join is included as a comment. |
| `osquery/` | osquery query pack (`agent-tag.conf`) | Scheduled snapshots, not events: catalog agents with parent, grandparent, image hash and the tag id a launcher above claims; launchers; `AGENT_TAG_ID` from `process_envs` (Linux, macOS); marker files. Every row is a claim. See [docs/scan.md](../docs/scan.md#osquery-pack). |
| `wazuh/` | Wazuh rules for the launch log | Decoded by Wazuh's built-in JSON decoder. Rules for `start`, `stop`, `attach`, `refused`, the `agent-start`/`agent-change`/`agent-stop` verdicts of `agent-tag watch`, and tag ids in the CDB list of revoked tags that `agent-tag list --revoked --cdb` writes. Sample lines with their expected rules are in `wazuh/testdata/`. See [docs/scan.md](../docs/scan.md#wazuh). |

## Export queries for reconcile

Two files are not detections but exports for [`agent-tag reconcile`](../docs/reconcile.md), which
verifies the launch claims these rules can only find. They raise no alert.

| File | Exports |
| --- | --- |
| [`kql/reconcile-export.kql`](kql/reconcile-export.kql) | Defender `DeviceProcessEvents` of agents, launchers, launch claims and their children, with the code signers from `DeviceFileCertificateInfo`. Read as `--input defender:<file>`. |
| [`crowdstrike/reconcile-export.txt`](crowdstrike/reconcile-export.txt) | Falcon `ProcessRollup2` and `SyntheticProcessRollup2` of the chosen hosts, in LogScale and legacy Event Search syntax. Read as `--input falcon:<file>`. |

Sysmon, osquery and Elastic need no query file; their export steps are in
[docs/reconcile.md](../docs/reconcile.md).

## Extending the agent list

The agent list is the agent catalog, [`catalog/agents.json`](../catalog/agents.json), which
`reconcile` uses too; see [catalog/README.md](../catalog/README.md).

1. Add the agent to the catalog: its process names and, if it runs under `node`, `bun` or
   similar, the package name that appears on its command line.
2. Add the same names to the three `untagged-agent` rules and to `kql/reconcile-export.kql`, at
   the spots marked `EXTEND HERE`, and to the `agent_tag_agents` query of
   `osquery/agent-tag.conf` (JSON has no comments): process names in its `p.name IN (...)` list,
   command-line markers as `LIKE '%<marker>%'` with `_` in place of `/`.
3. Run `go test ./rules`. It fails when a rule file is missing a name from the catalog.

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
- EDR cannot verify signatures, and a tag id is not signed: any process can put any tag id,
  with your key id or another, on its command line or in a file name. A rule match shows a
  launcher or file name that *claims* a tag, and filtering out your key ids does not prove those
  launches are yours. See "Security considerations" in [docs/spec.md](../docs/spec.md).
