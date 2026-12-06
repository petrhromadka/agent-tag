# Fleet view

One machine's [dashboard](dashboard.md) answers "what runs here now". The fleet view answers the
questions of a team with many machines: which hosts are there, which ones need a look, how did the
picture change since last week, and which host stopped reporting. It is a read-only page over a
**directory of reports** that hosts drop by any transport: a file share, `rsync`, a CI artifact, an
object-store sync, or the push of a connector. No agent, server or database is added.

```sh
# on every host, from cron or a timer (as root or administrator, to see all accounts' agents)
agent-tag snapshot --out /srv/fleet/

# where the directory is
agent-tag dashboard --fleet /srv/fleet/
```

![The Fleet page, 500 hosts over 30 days](img/dashboard/fleet-desktop-light.png)

## What goes into the directory

Anything the rest of agent-tag already writes:

| File | From | Time of the report |
| --- | --- | --- |
| A snapshot | `agent-tag snapshot --out <dir>` | The `snapshot.time` member the command writes |
| A scan | `agent-tag scan --json > host.json` | The time in the file name (`host.20261206T090000Z.json`), else the file's modification time |
| A reconcile report | `agent-tag reconcile --format json` (or `--out`), for one host or many | As for a scan; every host in the file gets that time |
| A gateway log | `agent-tag gateway --log` | The time of each request; it gives the gateway numbers, not hosts |

Files may sit in the directory itself or up to four directories down (one directory per host is the
usual layout and what `snapshot` writes). Only files ending in `.json`, `.jsonl`, `.ndjson` or
`.log` are read; hidden files (a name starting with `.`, which is how `snapshot` and `rsync` name a
file while they write it) and symbolic links are skipped, so a half-written file is never read and a
link cannot lead out of the directory. A file that is neither a report nor a log, that is larger than
64 MiB or that is dated more than 36 hours ahead of the clock is skipped and named under "Problems"
on the Fleet page. The directory is read again when it changes; a new file shows within a few seconds.

`agent-tag snapshot` names the file `<host>.<UTC time>.json` in a directory named after the host,
writes it to a hidden temporary file and renames it, and puts three things into the reconcile
report that a plain scan lacks: the time, the host name and a **stable device id**.

Keep the directory as long as you want history and no longer: the dashboard reads every file once
and keeps a small summary of each in memory (see [limits](limits.md#fleet-view)). Deleting old
snapshots is a `find /srv/fleet -name '*.json' -mtime +90 -delete` of yours.

## Which host is which

A host is told by its **device id** when a report has one, and by its lower-cased name otherwise.

- `snapshot` uses the operating system's machine id (Linux `/etc/machine-id`, the macOS platform
  UUID, the Windows `MachineGuid`, FreeBSD `/etc/hostid`), hashed with the name of the program so it
  is not the id other software publishes: `ht1:` and 32 hex digits. `--device-id` or
  `AGENT_TAG_DEVICE_ID` set another one, for a container, a cloned image or an inventory that
  already has ids.
- EDR exports carry their own: `reconcile` copies Defender's `DeviceId`, Falcon's `aid` and
  Elastic's `host.id` into the `device_id` of each row.
- A host renamed between two reports is **one host** when both have its device id; the page shows
  its newest name and lists the old ones ("was build-1"). Without an id the rename makes a new
  host, which is how `agent-tag report` over several scans used to count it.
- A report without an id whose name is a name an id-host had is that host; a short name that is the
  first label of exactly one fully qualified name is that host. Two hosts with an id that share a
  name stay two.

[`agent-tag report`](report.md) uses the same identity: it counts a host once and says which other
names it went by.

## The pages

**Fleet.** The totals over the hosts that reported within the *silent-after* window, the hosts
to look at first, which untagged agents show up on many hosts, which other owners' tags, the hosts
that went quiet, and a day-by-day chart of the verdicts as an inline SVG: for each day, each host as
of its newest report that day or the days before it. "Needing a look" (claim invalid, untagged,
other owner) is the default chart because the verified agents are most of the fleet and hide a
change in the rest; "All agents" shows everything. The arrow keys and the pointer read each day, and
a table below the chart has the numbers. With gateway logs in the directory a second strip shows
requests per day with the refused ones hatched. When a report in the directory has a `cloud` member (`reconcile --input github-audit:...`, [Cloud agents](cloud-agents.md)), a **Cloud agents** card lists the sessions that need a look first and the repositories, joined across the reports: cloud agents belong to no host, so they are counted apart from the hosts, and a directory with only cloud reports shows this card alone.

![The Cloud agents card of the Fleet page](img/fleet-cloud-1280-light.png)

![Hosts](img/dashboard/hosts-desktop-light.png)

**Hosts.** One row per host: the last report, a status (current, late, silent), the verdict mix as
a bar with the numbers in words, 14 days of the number needing a look, and the gateway usage the logs
name for it. Search by name, old name or device id; filter by verdict and by status; sort. The
filters are in the address (`#/hosts?v=invalid&stale=silent`), so a view can be linked. A host opens
to its agents, its identity, its names and its reports.

**Changes.** What changed between two moments, which you choose from the days with reports (or "now"):

| List | Meaning |
| --- | --- |
| Tags that started failing | A claim that held on the host and fails now, or a new claim that fails, with the reason |
| New untagged agents | Untagged processes that were not there before, and are not a restart (below) |
| New foreign tags | Valid tags of another owner that the host did not show before; a tag of an owner no host had is marked |
| Hosts that went silent | Reported at the first moment, nothing within the window at the second |
| New hosts, hosts that came back | First report in between; reports again after being silent |
| Resolved | Untagged agents that are gone or tagged now; tags that stopped failing |

![What changed](img/dashboard/changes-desktop-light.png)

The fleet "at" a moment is each host as of its newest report at or before then, if that report is
no older than the window (`--stale-after`, 48 hours by default; a host is *current* within half of
it, *late* within it, *silent* beyond it). A process counts as the same process by its id and start
time on the same host. An untagged agent that restarts between the two moments is a new process, so
it is not told by that: an untagged process that is gone is paired with an untagged process that
was not there, when both run the same product for the same account on the same host. The pair is
neither "new" nor "resolved" and is counted as *restarted* (a note under the counts of the Changes
page, `restarted_untagged` in the JSON, one sentence in the report). Pairs are one to one: a second
untagged process of the product is still new, and a process that was tagged since is resolved.

## The same diff in a report

`agent-tag report --compare <earlier>` adds the *What changed* section to the HTML, Markdown and
JSON report: `<earlier>` is a scan, reconcile or snapshot file, or a directory of snapshots (the
newest report of each host counts), and the report's own inputs are the later state. Without input
files it compares with a scan of this machine.

```sh
agent-tag scan --json > monday.json
# ... a week later
agent-tag report --compare monday.json --out report/    # this machine now against Monday
agent-tag report --compare last-week/ this-week/ --md - # two directories of snapshots
```

## Running it

Cron:

```cron
*/30 * * * * root /usr/local/bin/agent-tag snapshot --out /srv/fleet/ >/dev/null
```

or the systemd timer in [`deploy/systemd`](../deploy/systemd/agent-tag-snapshot.timer). Getting the
directory to one place is yours: `rsync -a --partial-dir=.rsync-partial` from each host, a shared
mount, a CI artifact upload, or a job that copies the output of a connector. Every file is a
complete report, so the order and the delay of the transport do not matter, and a host that is
unreachable for a day is a host that went silent, which is the point.

The dashboard serves the directory under the same guard as everything else: loopback only, a token
on every request, a strict Content-Security-Policy, read-only. The directory is the one named with
`--fleet`; no request can name another path. For a team, run it on one machine and put TLS in front
of it, or use an SSH tunnel (see [Dashboard](dashboard.md#what-protects-it)).

A synthetic fleet to try the pages on, 500 hosts over 30 days (about 14,000 files, 70 MB):

```sh
go run ./scripts/fleetgen --out /tmp/fleet --hosts 500 --days 30
agent-tag dashboard --fleet /tmp/fleet --open
```

## What it cannot tell you

A report is the host's own account of itself, or the account of the EDR export it came from: a host
that is compromised, or one whose clock is wrong, writes whatever it likes, and a host that is not
running `snapshot` is invisible rather than flagged. Silence is only noticed for hosts that reported
before. See [limits](limits.md#fleet-view).
