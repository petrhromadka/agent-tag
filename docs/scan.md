# Scan and watch: verify running agents without an EDR

`agent-tag reconcile` verifies agent launches in telemetry that an EDR exported. Many people and
machines have no EDR: a developer laptop, a home server, a build machine. `agent-tag scan` gives
them the same verdicts from the operating system's own process table, and `agent-tag watch`
keeps doing it and writes every change to the launch log, where log shippers, Wazuh and SIEMs
pick it up. `agent-tag top` shows the same scan live, full screen ([top.md](top.md)). For machines
that run osquery or Wazuh, an [osquery pack](#osquery-pack) and [Wazuh rules](#wazuh) ship in
[rules/](../rules/).

```sh
agent-tag scan
# 4 agents on build-1 at 2026-12-04T10:00:05Z: 1 verified (1 mine), 0 other owner, 2 claim invalid, 1 untagged
#
# Mine
#   claude  pid 4243  started 2026-12-04T10:00:00.11Z  run by pid 4242
#     tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815: Platform team, release-bot (release automation)
#     account builder (1001)
#     node  pid 4250
#       npx  pid 4255
#
# Claim invalid
#   claude  pid 5002  started 2026-12-04T10:01:00.2Z  run by pid 5001
#     launcher-not-genuine: the launcher /tmp/x/agent-tag (sha256 ffff...) is not a known agent-tag build
#     tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815: Platform team, release-bot (release automation) [claims your key]
#   evil  pid 6002  started 2026-12-04T10:02:00.3Z  run by pid 6001
#     binding-mismatch:exe: the launched process runs /tmp/x/evil (sha256:e1e1...; signature not recorded); the tag allows sha256:c1c1...
#     tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815: Platform team, release-bot (release automation) [claims your key]
#
# Untagged
#   claude  pid 7001  started 2026-12-04T10:03:00.4Z
#     Claude Code (by process name) with no agent-tag launcher among its recorded ancestors
#     account builder (1001)
```

Each agent is listed under its verdict with the processes it started below it. `scan --json`
prints the full report in the format of reconcile's `reconcile.json`
([schema](schema/reconcile.schema.json)), with one row per process of a launch or an untagged
agent, so scripts and dashboards read one format.

## How scan decides

Scan takes a snapshot of the process table and turns every process into the normalized process
event that reconcile reads ([reconcile.md](reconcile.md#inputs)), source `scan`:

| OS | Process table | Image path | Start time | Account | Code signature |
| --- | --- | --- | --- | --- | --- |
| Linux | `/proc` (kernel threads left out) | `/proc/<pid>/exe` | `/proc/<pid>/stat` | real uid | none (Linux has none) |
| macOS | `sysctl` `KERN_PROC_ALL` (`kinfo_proc`) | `KERN_PROCARGS2` | `kinfo_proc` | real uid | `codesign`: signer and team id, valid only when the chain ends at Apple's root |
| Windows | Toolhelp32 snapshot | `QueryFullProcessImageName` | `GetProcessTimes` | the token's SID | WinVerifyTrust (embedded Authenticode signatures) |

It then runs the snapshot through the reconciler, exactly as reconcile does with an EDR export
([how a verdict is decided](reconcile.md#how-a-verdict-is-decided)), with what this machine
trusts: the keys you trust or the machine policy's, the registries you pulled, your revocation
lists. The verdicts mean the same as reconcile's: `verified` (and `mine` for your own keys),
`other-owner`, `claim-invalid` with a reason, `untagged`. Every process an agent starts inherits
the agent's verdict.

Facts scan reads itself instead of taking them from an EDR:

- **Image hashes** of the processes a verdict depends on: processes whose command line claims a
  tag, the processes a `run` or `wrap` claim started, the processes above an attach claim, the
  agents the [catalog](../catalog/README.md) recognizes, and the processes the launch log names.
  On Linux the hash is read through `/proc/<pid>/exe`, the file the process really runs, even
  when its path was replaced since. Each file is hashed once per scan, and `watch` keeps the hash
  until the file changes.
- **Genuine launchers.** A launcher is genuine when its image hash is a build you trust: the
  agent-tag binary that runs the scan, the machine policy's
  `launcher_hashes`, the `launcher_hashes` of the claimed key's pulled registry, or a build named
  with `--launcher` (for example the build that started agents before you upgraded agent-tag).
- **Command lines** keep their argument boundaries on Linux and macOS (an argument with spaces
  or quotes is quoted), so that a shell running `sh -c "agent-tag run --tag ..."` is not taken
  for a launcher itself.
- **The launch log** (`launches.jsonl` next to the marker directory, or `$AGENT_TAG_LAUNCH_LOG`)
  is read for the records of processes that still run, as a join key: the tag id of a launch whose
  command line names a tag file or a default tag, and the agent an attach named. It is
  self-reported and never makes a launch verified.

Run scan as root (administrator on Windows) to verify every account's agents. As another user it
still lists their processes, but cannot read their images (Linux, macOS) or, on Windows, often
not even their start times; such agents cannot be verified, and scan says so.

## Servers: listening sockets and detached daemons

`scan` also reads the TCP sockets each agent process listens on and, for a process that left the
tree of its launcher, the launch id in its environment. A row has `listens` and, for a joined daemon,
`detached`; the findings `exposed-listener`, `runner-untagged` and `detached-agent` say what needs a
look. [Runners, listeners and daemons](runners.md) has the rules and the limits of each, and the
platform readers (Linux `/proc`, Windows `GetExtendedTcpTable`, macOS `lsof`).

## What scan cannot verify

- **Attached agents.** `agent-tag attach` runs for a moment from the agent's hook and exits, so
  no snapshot contains it. An attached agent is therefore `claim-invalid` with reason
  `launcher-not-genuine` and the detail "no telemetry records the attach process; only the launch
  log claims it": the attach record in the launch log is self-reported, and anything that runs as
  you can write one. `agent-tag list` shows the attach as a claim (`attached`). Only a sensor that
  records process starts (an EDR, Sysmon, osquery `process_events`) can show the attach process,
  so verify attached agents with [reconcile](reconcile.md). Agents started through `run` or
  `wrap` keep their launcher as their parent, so scan verifies them.
- **The machine it runs on.** Scan trusts the kernel it reads and the agent-tag binary it runs as.
  Anyone with root, or who can replace that binary (a binary in your home directory can be
  replaced by anything that runs as you), can make it lie. Install agent-tag where only
  administrators can write and run scan as root for the strongest local check; where the endpoint
  itself is in question, use an EDR and reconcile.
- **Same-user code is you**, as everywhere in agent-tag: code that runs as the bound account can
  run the genuine launcher with the bound executable under your tag, and scan reports it as
  `verified`.
- **Agents that are no process on this machine**: agents inside editors and browsers beyond their
  process, and cloud agents.
- **Agents the catalog does not know** are not listed unless something launched them under a tag.
  To add your own, copy [catalog/agents.json](../catalog/agents.json), add them, and pass the copy
  with `--catalog`, which replaces the built-in catalog.

## Watch

```sh
agent-tag watch                       # scans every 10 s until stopped (Ctrl-C, SIGTERM)
agent-tag watch --interval 1m
```

Watch scans every interval and appends a record to the launch log when an agent appears
(`agent-start`), when its verdict changes while it runs (`agent-change`, for example after `agent-tag
pull` brought the tag's registry, or after a session-start hook attached a tag), and when it is
gone (`agent-stop`, with its last verdict). It prints each record on stdout as one line:

```
2026-12-04T10:00:05Z agent-start claude (pid 4243): verified, mine, tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 of Platform team
2026-12-04T10:03:05Z agent-start claude (pid 7001): untagged (Claude Code)
2026-12-04T11:00:05Z agent-stop claude (pid 4243): verified, mine, tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 of Platform team
```

A restarted watch reads its earlier records back from the launch log: it does not record an agent
again that it already recorded and that still runs, and records the stop of an agent that exited
while it was not running. Only one watch at a time can write a launch log; a second one exits with
an error. The records name agent processes; they claim no tag, and reconcile's launch log reader
ignores them.

Watch is meant to run as a service. On Linux, as a systemd user service of the account whose
agents it watches:

```ini
# ~/.config/systemd/user/agent-tag-watch.service
[Unit]
Description=agent-tag watch

[Service]
ExecStart=/usr/local/bin/agent-tag watch --interval 30s
Restart=on-failure

[Install]
WantedBy=default.target
```

`systemctl --user enable --now agent-tag-watch`. Use a launchd agent on macOS and a scheduled
task at log on in Windows the same way.

Run as root (with `AGENT_TAG_LAUNCH_LOG=/var/log/agent-tag/launches.jsonl`, for example), watch
can verify every account's agents. It then trusts what root trusts: the machine policy, and the
registries pulled as root or with `agent-tag pull --machine`. It reads only its own launch log, not the accounts'.
Launches with the tag id on their command line need none. Launches with a tag file or a default
tag show as `claim-invalid` `unknown-tag`, and attached agents as `untagged`.

### Watch records

The records are launch log lines (spec section 7.5), version 1, with these members:

| Member | Meaning |
| --- | --- |
| `event` | `agent-start`, `agent-change` or `agent-stop`; with `--enforce` also `enforced` and `enforce-suspended` (below) |
| `time` | when watch saw the change |
| `host` | the host name |
| `agent_pid`, `agent_start` | the agent process |
| `exe_path`, `exe_sha256`, `user` | its image and account, as scan read them |
| `catalog_agent` | the agent product the catalog recognizes in it, if any |
| `verdict`, `reason`, `detail`, `mine` | the verdict, as in reconcile |
| `tag_id`, `kid`, `owner`, `agent`, `kind`, `purpose`, `launch` | the claimed tag and launch mode, when there is one |
| `launcher_pid`, `launcher_start`, `launch_id` | the launcher, or the attach process of an attach |
| `action`, `outcome`, `pids` | `enforced` and `enforce-suspended` records only: see [Enforce](#enforce-revocation-that-reaches-running-agents) |

## Enforce: revocation that reaches running agents

A tag is checked when an agent starts. Revoking it afterwards, or letting it expire, changes
nothing for an agent that already runs: `scan` and `reconcile` say "revoked after this launch" in a
note, and the agent goes on. `watch --enforce` and `agent-tag enforce` close that gap: every
interval they check each running agent against the revocation lists, registries and expiry this
machine has **now**, and act on the ones whose tag no longer holds.

```sh
agent-tag watch --enforce                        # report only: log and alert, stop nothing (the default)
agent-tag watch --enforce=stop --grace 10s       # end the agents whose tag no longer holds
agent-tag enforce                                # once: what would be stopped
agent-tag enforce --stop                         # once: stop it
agent-tag watch --enforce --alert-exec /usr/local/bin/page-oncall --notify
```

![The overview with two agents on a tag that no longer holds](img/enforce/overview-enforce-light.png)

**What counts.** An agent is acted on when its tag was revoked (before the launch, or since),
expired (before the launch, or since), is not yet valid, or fails a binding (`binding-mismatch:host`,
`:user`, `:exe`, `:launch`). Every other failing claim is reported by the scan and **never**
enforced: `launcher-not-genuine` (a process that writes `run --tag <id>` on its command line is not
an agent the owner withdrew), `unknown-tag` (this machine may simply not have the owner's registry
yet) and `bad-signature`. Untagged agents are never touched unless the machine policy says
`untagged: stop`. Processes that are not agents are never signalled.

**Fresh data.** Watch reads the registries and revocation lists from the machine's stores on every
scan, so a `pull` (or `pull --machine` as a schedule, or a registry that arrives some other way)
reaches the next scan. Watch does not fetch anything itself: schedule `agent-tag pull` as often as
you want revocations to reach running agents (the interval of watch bounds the rest). A scan that
cannot read the stores fails as a whole and enforces nothing.

**Report first.** Without `--enforce=stop` (and without `enforce: stop` in the machine policy)
nothing is ever signalled. Report mode appends one `enforced` record for the agent and the reason,
runs `--alert-exec` and `--notify`, and says so on stdout:

```
2026-12-06T10:00:05Z enforced claude (pid 4243): revoked, reported (report), tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 of Platform team
```

**Stop.** With `stop`, the agent and every process below it (read from the same snapshot, found by
parent process id; a child counts only when it did not start before its parent) get SIGTERM. After
`--grace` (default 10 s) what still runs gets SIGKILL, together with the processes the tree
started in the meantime. On Windows there is no request that a process without a window honors:
`TerminateProcess` ends each process of the tree at once, and `--grace` has no effect. Before
every signal the process id **and its start time** are checked again, so a process id that was
reused is never hit (on Linux kernels that have pidfd, through one, which cannot change hands). The record then says
what happened:

| `outcome` | Meaning |
| --- | --- |
| `reported` | report mode: nothing was signalled |
| `terminated` | the whole tree exited after SIGTERM, within the grace period |
| `killed` | part of the tree had to be killed (Windows: always) |
| `denied` | the account that runs agent-tag may not signal the agent, which runs as another account: nothing was ended. Run as root or administrator |
| `failed` | processes still ran after the kill |
| `gone` | the agent exited before it was signalled |
| `skipped` | this agent-tag process runs inside the agent's tree, so the agent was left alone |

A record is written once per agent, reason and outcome: a report-mode watch that sees the same
agent every interval says it once, and a restarted watch reads its earlier `enforced` records back.
`denied` and `failed` are the exceptions that matter: they are the agents you must act on yourself,
and `agent-tag enforce` exits 1 when it meets one.

**Circuit breaker.** Stopping a process cannot be undone, and the verdicts come from a clock and from
lists that can be wrong in bulk. In stop mode one pass therefore stops at most `--max-stops N` agents
(default 10, `0` for no limit): the rest are not touched, they are found again by the next pass, and
an `enforce-suspended` record with `reason` `max-stops` and `outcome` `limited` says how many were held
back (`pids` are theirs). Separately, when three or more agents turn expired in one pass and they are
more than half of the verified agents on the machine, nothing at all is stopped in that pass, because
that is what a clock that jumped ahead looks like (a virtual machine resumed from a snapshot, a wrong
`date`): the `enforce-suspended` record has `reason` `clock-jump` and `outcome` `suspended`, and the
detail says how many of how many. Fix the clock; if the tags really expired together, renew them, or
run with `--no-clock-guard`. A watch writes the record once while the condition goes on, and again
when it changes; `agent-tag enforce --stop` writes it on every run and exits 1. Report mode stops
nothing and is not limited. The findings of an [emergency halt](halt.md) are never held back: a
person ordered them. The record goes to the launch log, `--alert-exec` and `--notify` like an
`enforced` one. It is not in the SIEM formats, `top` or the dashboard yet ([Limits](limits.md), limit 7).

**The machine policy.** `policy.json` can set `"enforce": "report"` or `"enforce": "stop"` and
`"untagged": "stop"` ([Machine policy](reference/policy.md)). A command line can raise the
enforcement but never lower the policy's: `watch` started without `--enforce` on a machine whose
policy says `stop` stops. The policy file is administrator-owned, so a user cannot turn it off.

**Alerts.** `--alert-exec <program>` runs the program (no shell, no arguments, 10 s limit) for
every `enforced` record, with the record as one JSON line on its standard input:

```json
{"v":1,"event":"enforced","time":"2026-12-06T10:00:05.6Z","host":"build-1","agent_pid":4243,"agent_start":"2026-12-06T08:46:00.3Z","reason":"revoked","action":"stop","outcome":"terminated","pids":[4243,4250],"tag_id":"agt2_...","owner":"Platform team","verdict":"verified","detail":"the tag was revoked at 2026-12-06T10:00:01Z, while the agent runs; 2 processes ended after the request to exit"}
```

`--notify` shows a desktop notification with what the operating system ships: `notify-send` on
Linux (libnotify), `osascript` on macOS, a PowerShell toast on Windows. The text reaches the helper
as arguments or environment variables, never inside a script. It needs the desktop user's session:
a watch that runs as a system service or as root has none, and prints one note that the
notification failed. Neither alert changes what enforcement does.

**Where it shows.** `top` and the dashboard show the state on every agent whose tag no longer holds,
before and after watch acted: `Revoked · not enforced` (nothing acts on it yet), `reported`,
`stopped`, `not permitted`, `still running` ([Top](top.md#enforcement-state),
[Dashboard](dashboard.md#enforcement-state)). The `enforced` records are in the Launch log tab and the Launch
log page.

![The dashboard's detail of an agent that runs on a revoked tag](img/enforce/agents-enforce-light.png)

**Limits.** Enforcement here is a process that polls: an agent runs on a revoked tag for up to one
`pull` plus one `--interval`, and a watch that is stopped, killed or run by the agent's own account
(which can end it) enforces nothing. It does not stop what an agent already did, nor the processes
that left the tree (a daemon that double-forked). See [Limits](limits.md), limit 7.

## A snapshot for reconcile

`scan --events <file>` also writes the snapshot as normalized process events, one per line,
readable only by you (it holds every process's command line). Reconcile reads it as the `events`
input format, for example on an analyst's machine with the owners' registries:

```sh
agent-tag scan --events build-1.ndjson             # on the machine
agent-tag reconcile --registry https://example.com/alice/registry \
    --input events:build-1.ndjson --input launchlog:launches.jsonl --out verdicts/
```

Reconcile then needs to know your agent-tag build: publish your registry with `--launcher`, or
pass `--launcher`.

## osquery pack

[rules/osquery/agent-tag.conf](../rules/osquery/agent-tag.conf) is an osquery query pack for
fleets that run osquery. Add it to the `packs` of your osquery configuration:

```json
{"packs": {"agent-tag": "/etc/osquery/packs/agent-tag.conf"}}
```

| Query | Platforms | Returns |
| --- | --- | --- |
| `agent_tag_agents` | all | AI agent processes of the catalog with image SHA-256, account, parent and grandparent, and `claimed_tag`: the tag id a launcher shows on the parent's or grandparent's command line. Empty for an agent no launcher started. |
| `agent_tag_launchers` | all | processes that claim a tag as a launcher does (`run`, `wrap` or `attach` and a tag id on the command line), and processes named agent-tag, with their SHA-256 and the tag id |
| `agent_tag_environment` | Linux, macOS | processes with `AGENT_TAG_ID` in their environment (an agent `run` or `wrap` started and everything it starts), with `AGENT_TAG_LAUNCH_ID` |
| `agent_tag_markers_linux`, `_darwin`, `_windows` | one each | marker files in the default marker directories, with the tag id and pid from the file name |
| `agent_tag_enforced` | Linux | the `enforced` records of [`watch --enforce` and `enforce`](#enforce-revocation-that-reaches-running-agents) (action `report` or `stop`, outcome, reason, tag id, agent pid), read from the `syslog` table: see [below](#enforced-records-in-osquery) |

Everything the pack returns is a claim: osquery cannot check signatures. A launcher is genuine
only when its `sha256` is a build you trust; compare it with your `launcher_hashes`, or export
`process_events` and run [reconcile](reconcile.md#osquery-osquery), which checks it all. osquery
reads the image, command line and environment of other accounts' processes only as root, which
is how osqueryd runs. The marker queries cover the default directories only, not a marker
directory moved with `$XDG_STATE_HOME` or `$AGENT_TAG_MARKER_DIR`.

The description of every query ends with `Framework ids:` and the MITRE ATLAS and OWASP ids of its
entry in `rules/frameworks.json` ([threat model](threat-model.md)); `go run ./cmd/rulegen` writes
them and `go test ./rules -run Frameworks` checks them.

### Enforced records in osquery

osquery 5.24.1 has no table that reads the lines of a file (there is no `file_lines`), and the launch
log is a file, so `agent_tag_enforced` reads the records from the `syslog` event table, which has to be
switched on: `agent-tag forward --to syslog` with `format: cef` sends the launch log to rsyslog,
rsyslog writes each message to osquery's pipe (`/var/osquery/syslog_pipe`, an `ompipe` action with the
`OsqueryCsvFormat` template from [osquery's syslog page](https://github.com/osquery/osquery/blob/master/docs/wiki/deployment/syslog.md)),
and `osqueryd` runs with `--enable_syslog --disable_events=false`. Without that the query returns no
rows. An enforcement record is a CEF message with the name `enforcement:report` or `enforcement:stop`
([formats](siem-formats.md)); the query cuts `action`, `outcome`, `reason`, `tag_id` (`cs1`),
`agent_pid` (`spid`) and `agent` (`sproc`) out of it. `outcome` `failed` or `denied` is the row to
page on: the agent still runs. The record is the tracker's own, and anything that can write to syslog
can forge one.

## Wazuh

[rules/wazuh/agent-tag_rules.xml](../rules/wazuh/agent-tag_rules.xml) holds Wazuh rules (ids 100800 to
100863) for the launch log, the verdict records of `scan --jsonl` and `reconcile --jsonl`, the gateway
log and the results of the active response, with MITRE ATT&CK ids on the alerts that matter. Wazuh's
built-in JSON decoder decodes the lines; no decoder of its own is possible (see
[Wazuh](connectors/wazuh.md#why-there-is-no-decoder)). The rules for an endpoint's own records:

| Rule | Level | Fires on |
| --- | --- | --- |
| 100801 | 3 | `start`: a launcher started an agent under a tag (self-reported) |
| 100802 | 2 | `stop` |
| 100803 | 3 | `attach` (self-reported) |
| 100804 | 7 | `refused`: a launcher or attach refused a tag |
| 100805 | 10 | `refused` because the tag was revoked or expired (T1550.001) |
| 100806 | 12 | five `refused` records on one host within ten minutes (T1550.001) |
| 100810 | 3 | watch or scan: an agent runs under a verified tag |
| 100811 | 5 | an agent runs under another trusted owner's tag |
| 100812 | 10 | an agent claims a tag and the claim does not hold (`claim-invalid`, T1036) |
| 100813 | 7 | a known agent runs untagged (T1059) |
| 100814 | 2 | an agent is gone |
| 100815 | 12 | the claim is forged or stolen: the launcher is not genuine, the binding or signature does not match (T1036) |
| 100816 | 12 | the tag is revoked (T1550.001) |
| 100817 | 8 | the tag is expired or not yet valid (T1550.001) |
| 100818 | 8 | enforcement (`watch --enforce`, `enforce`): a running agent's tag no longer holds; the base rule, which alone fires for report mode (`reported`) (T1550.001) |
| 100819 | 12 | enforcement could not stop it (`failed`, `denied`): the agent still runs (T1550.001) |
| 100821 | 10 | enforcement stopped the agent (`terminated`, `killed`) (T1550.001) |
| 100822 | 3 | enforcement had nothing to stop (`gone`, `skipped`) |
| 100820 | 12 | any record of a tag id in the CDB list of revoked tags (T1550.001) |
| 100830-100833 | 11, 6, 3, 4 | a record of a launch by the verdict in the CDB list `agent-tag-verdicts` the [`wazuh-cdb` connector](connectors/wazuh.md) pushes |
| 100840-100850 | 5 to 12 | gateway log records, by the verdict of the launch proof ([Gateway](gateway.md)) |
| 100860-100863 | 5 to 8 | results of the [active response](connectors/wazuh.md#active-response) |

The step-by-step setup (rules and lists on the manager, one block of shared `agent.conf` for every
endpoint, the dashboard, the active response) is in [Wazuh](connectors/wazuh.md); the files are in
[deploy/wazuh/](../deploy/wazuh/). The short form for one endpoint without the manager's shared
configuration is a `localfile` of the Wazuh agent:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/home/*/.local/state/agent-tag/launches.jsonl</location>
</localfile>
```

(macOS: `/Users/*/Library/Application Support/agent-tag/launches.jsonl`; Windows:
`C:\Users\*\AppData\Local\agent-tag\launches.jsonl`; or the `$AGENT_TAG_LAUNCH_LOG` of a watch run
as a service.) `scan --jsonl FILE` and `reconcile --jsonl FILE` append one `agent-verdict` record per
agent to a file a Wazuh agent can collect; `-` writes them to standard output. On the manager, the
rules, the list of revoked tag ids and the verdict list are installed by `deploy/wazuh/install-manager.sh`:

```sh
sh deploy/wazuh/install-manager.sh
agent-tag pull https://example.com/alice/registry   # the owners' registries, with their revocation lists
agent-tag list --revoked --cdb > /var/ossec/etc/lists/agent-tag-revoked
```

`agent-tag list --revoked` lists the revoked tag ids of every revocation list this machine
verifies (yours, the pulled registries', the machine policy's); `--cdb` writes one
`<tag id>:revoked` line each. Regenerate it after each pull, for example from the same scheduled
job.

The same list feeds the revoked-id content for other products, through `--format`:

| `--format` | Output | Used by |
| --- | --- | --- |
| `text` (default) | A table | People |
| `json` (or `--json`) | JSON | Scripts |
| `cdb` (or `--cdb`) | `<tag id>:revoked` lines | The Wazuh CDB rule above |
| `csv` | `tag_id,kid,revoked_at,reason` | The Defender `externaldata` rule and any SIEM lookup ([docs/detection.md](detection.md#revoked-tag-ids)) |
| `falcon` | One command-line regex per line, at most `--max-pattern` characters (default 2000) | A Falcon Custom IOA rule per line ([rules/crowdstrike/revoked-tag-ioa.txt](../rules/crowdstrike/revoked-tag-ioa.txt)) |
| `elastic` | `_bulk` request lines for the `agent-tag-revoked` indicator index | The Elastic indicator match rule ([rules/elastic/install.txt](../rules/elastic/install.txt)) |

With no revoked ids, `csv` prints only its header and `falcon` and `elastic` print nothing (an
empty alternation would match every command line).

## Validation

What CI checks:

- **scan** (Linux, macOS, Windows; `e2e/scan_test.go`): four stub agents run at once: a genuine
  `agent-tag run` of the binary the tag is bound to, the lab's fake launcher (a program named
  agent-tag that verifies nothing) claiming the same tag, the stolen tag launched through an
  older genuine build that does not enforce bindings (a stub the scan accepts with `--launcher`,
  standing for a real older build, which agent-tag never had for format 2 tags) running the wrong
  binary, and an untagged stub named `claude`. `scan --json` reports them as `verified`,
  `claim-invalid` `launcher-not-genuine`, `claim-invalid` `binding-mismatch:exe` and `untagged`.
- **enforce** (Linux, macOS, Windows; `e2e/enforce_test.go`): a stub agent with a child runs under a tag that is then revoked and pulled. `watch --enforce` records and alerts once and leaves both processes running; `--enforce=stop` ends both within the interval plus the grace period; an untagged agent next to them is untouched. `enforce` without `--stop` stops nothing, and with `--stop` kills an agent that ignores SIGTERM after the grace period. A machine policy with `enforce: stop` and `untagged: stop` stops an untagged agent. Unit tests cover the other-account case (denied, nothing signalled) and which verdicts are enforced.
- **watch** (Linux, macOS, Windows; `e2e/watch_test.go`): `agent-start` with `unknown-tag` before
  the owner's registry is pulled, `agent-change` to `verified` after, `agent-stop`, no duplicate
  after a restart, stops recorded after a restart, and a second watch refused.
- **osquery** (Linux and macOS, osquery 5.24.1; `e2e/osquery_test.go`): every query of the pack
  for the platform runs with `osqueryi --json` while a genuine launch runs. The agents query
  returns the stub with its claimed tag, its hash and its launcher; the launchers query the
  launcher with the tag and its hash; on Linux the environment query the stub's `AGENT_TAG_ID`.
  The Windows marker query has not run on Windows. `agent_tag_enforced` runs on Linux against an
  empty `syslog` table (the table is not switched on in CI); its extraction of the fields was checked
  by hand against the CEF line of `internal/siemfmt/testdata/golden/enforcement-stop.cef`.
- **Wazuh** (Linux; `scripts/validate-wazuh.sh`): in a `wazuh/wazuh-manager` 4.14.11 container,
  `wazuh-logtest` decodes every sample line of
  [rules/wazuh/testdata/logtest.txt](../rules/wazuh/testdata/logtest.txt) and every event a real
  agent-tag wrote (launches, refusals, `watch`, `enforce` and `enforce --stop` on an agent whose
  tag was revoked while it ran, `scan --jsonl`, a gateway) with the JSON decoder, and
  fires its rule at its level with its MITRE ids; the manager's log collector reads the same events
  from the files `deploy/wazuh/agent.conf` names into `alerts.json`; the `wazuh-cdb` connector pushes
  verdicts through the real API; the active response stops an untagged stub agent. `go test ./rules`
  checks that the sample lines are records of the current format. See [Wazuh](connectors/wazuh.md).

None of this ran on a live osquery fleet or Wazuh deployment.

## Configuration: `--inventory`

`agent-tag scan --inventory` also reads what the agents here are configured with (MCP servers, skills,
hooks, rules files, with the hash of each artifact) and flags every artifact that no allow-list of a
trusted owner approves, and a hook a project directory defines. The text output gains a
`Configuration` section and `--json` a `configuration` member next to the verdicts
([schema](schema/reconcile.schema.json)). `--project <dir>` names the project to read (scan reads none
by default), `--agent <kind>` limits it, `--allow-list <file>` adds a signed allow-list, and
`--all-users` reads every account. It is opt-in: it reads files in every user's home and hashes each
MCP server's executable, which `scan` itself does not. What it reads and what it cannot: [Inventory](inventory.md)
and [Limits](limits.md#agent-configuration).

With `--inventory` the scan also checks the administrator-owned settings files of the agents it found or that run now (Claude Code, Codex)
as `agent-tag managed verify` does: a `Managed settings` section, and a `managed` member in `--json`. `watch` says once per agent, on stderr,
when a running catalogued agent has neither an attach hook in its settings nor a managed file. See [Managed settings](managed.md).

## A report to hand on

`agent-tag report` turns a scan into a page you can open, print or send: `agent-tag report --out fleet/`
scans this machine and writes `fleet/report.html` and `fleet/report.md`; `agent-tag scan --json`
files from several machines go into one report. See [Fleet report](report.md).
