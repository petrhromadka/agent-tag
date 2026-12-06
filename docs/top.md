# top: a live terminal view of the agents on this machine

`agent-tag top` is `agent-tag scan` that keeps running: a full-screen view of the AI agents on this
machine, refreshed every few seconds, each with its verdict (yours, another trusted owner's, a
claim that does not hold, or untagged), its owner, purpose, tag id, process id and uptime. It
runs the same scan and the same reconciler as [scan and watch](scan.md), so the verdicts are
identical, and it needs no EDR, no server and no new setting. Run it as root or administrator to
see the agents of other accounts.

```sh
agent-tag top                       # the live view
agent-tag top --once                # one plain table, then exit (also what a pipe gets)
agent-tag top --gateway-log gateway.jsonl   # add the gateway view to tab 2
```

A recording of a session (selecting, filtering, searching, both tabs, every theme) is in
[top-demo.cast](top-demo.cast); play it with `asciinema play docs/top-demo.cast`.

It is written for terminals on Linux, macOS and Windows (Windows Terminal, the console host of
Windows 10 and later, SSH sessions; see [what is tested](#what-is-tested)). Without a terminal on
both ends, in a pipe, a file or CI, it prints the plain table of `--once` and exits, so a script
can call it without a flag.

![top in the dark theme: the posture in the title bar, the fleet bar under it, the agents and the details of the selected one](img/top/top-dark.png)

The [help overlay](img/top/top-help.png) on a wide terminal.

## The Agents tab

```text
 agent-tag top  on build-1  │ ✗ 2 claims do not hold · 3/7 accounted for          1 Agents   2 Log
 ● 2 mine   ◐ 1 other   ✗ 2 invalid   ○ 2 untagged   ▒▒▒▒▒▒▒░░░░░░░▓▓▓███████          sort verdict
  VERDICT▾    AGENT        OWNER          PURPOSE / REASON      TAG                 PID   UPTIME
▶ ✗ invalid   release-bot  Platform team  launcher-not-genuine  agt2_56475aa7…     5002   14m00s
  ✗ invalid   evil         Platform team  binding-mismatch:exe  agt2_56475aa7…     6002    3h00m
  ○ untagged  Claude Code  –              –                     –                  7001    1d02h
  ○ untagged  Aider        –              –                     –                  7420      48s
  ◐ other     audit-bot    Acme Security  dependency audit      agt2_660e45fd…     6001    5m07s
  ● mine      release-bot  Platform team  release automation    agt2_56475aa7…     4243    2h14m
  ● mine      review-bot   Platform team  pull request review   agt2_56475aa7…     5120   31m00s





─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/7 ─
  verdict   ✗ invalid  it claims a tag, and the claim does not hold (claim-invalid)
  why       launcher-not-genuine: the launcher /tmp/x/agent-tag (sha256
            ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000) is not a known
            agent-tag build
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 [claims your key]
  owner     Platform team · agent release-bot · for release automation
  process   claude pid 5002 · started 2026-12-05 11:46:00 (14m00s ago) · account builder (1001)
  launch    run · by pid 5001 agent-tag · key 56475aa75463474c0285df5dbf2bcab7
  image     /usr/local/bin/claude
  started   no other process


                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  s sort  f filter  / search  Tab log  p pause  r refresh   ? help  q quit
```

- **The title bar** says in one sentence whether every agent is accounted for, worst first: how
  many agents run on a tag that lapsed since the launch, else how many claims do not hold, else how
  many agents have no tag, else `all N accounted for`, with the count of agents whose valid tag
  still holds (a narrow terminal keeps the count, or drops the sentence).
- **The summary line** counts the agents by verdict. The symbols and words are the whole story
  without colors: `●` mine, `◐` other trusted owner, `✗` invalid claim, `○` untagged. Next to
  the counts, when the line has room, a bar draws the fleet: each verdict its share, worst first,
  in its own color; without color (the `mono` theme) each verdict has its own fill (`▒` invalid,
  `░` untagged, `▓` other, `█` mine), and with `--charset ascii` it is `x . = #`.
- **The table** is sorted worst first: claims that do not hold, then untagged agents, then
  other owners', then yours. The `AGENT` column shows the agent the tag names, else the product
  the catalog recognizes by process name, else the process name. For a claim that does not hold,
  the `PURPOSE / REASON` column shows why (`launcher-not-genuine`, `binding-mismatch:exe`,
  `revoked`, ...). `TAG` is the tag id cut short; the detail pane has the whole id.
- **The detail pane** describes the selected row: the verdict and what it means, why a claim
  fails, the whole tag id (with `[claims your key]` when a claim you cannot trust names a key of
  yours), owner, agent and purpose, the process with its start time and account, how it was
  launched and by which process, the image path and hash, notes of the reconciler, and the
  processes the agent started as a tree. Enter shows it full screen:

```text
 agent-tag top  on build-1  │ ✗ 2 claims do not hold · 3/7 accounted for          1 Agents   2 Log
 ● 2 mine   ◐ 1 other   ✗ 2 invalid   ○ 2 untagged   ▒▒▒▒▒▒▒░░░░░░░▓▓▓███████          sort verdict
─ detail (Enter or Esc goes back) ──────────────────────────────────────────────────────────── 1/7 ─
  verdict   ✗ invalid  it claims a tag, and the claim does not hold (claim-invalid)
  why       launcher-not-genuine: the launcher /tmp/x/agent-tag (sha256
            ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000) is not a known
            agent-tag build
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 [claims your key]
  owner     Platform team · agent release-bot · for release automation
  process   claude pid 5002 · started 2026-12-05 11:46:00 (14m00s ago) · account builder (1001)
  launch    run · by pid 5001 agent-tag · key 56475aa75463474c0285df5dbf2bcab7
  image     /usr/local/bin/claude
  started   no other process















                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ scroll  [ ] prev/next  Enter back  t theme  n notes                             ? help  q quit
```

- **The status line** shows when the last scan ran and how often, `paused`, a scan error (the
  last good scan stays on screen, marked as stale), and `n: 1 note` when the scan has notes, such
  as processes it could not read. `n` shows them.
- **The help bar** lists the keys that work now. It shortens on a narrow terminal, and `?` and
  `q` always stay.

A claim that does not hold, selected:

```text
 agent-tag top  on build-1  │ ✗ 2 claims do not hold · 3/7 accounted for          1 Agents   2 Log
 ● 2 mine   ◐ 1 other   ✗ 2 invalid   ○ 2 untagged   ▒▒▒░░░▓▓████    sort verdict · filter: invalid
  VERDICT▾    AGENT        OWNER          PURPOSE / REASON      TAG                 PID   UPTIME
  ✗ invalid   release-bot  Platform team  launcher-not-genuine  agt2_56475aa7…     5002   14m00s
▶ ✗ invalid   evil         Platform team  binding-mismatch:exe  agt2_56475aa7…     6002    3h00m










─ detail ───────────────────────────────────────────────────────────────────────────────────── 2/2 ─
  verdict   ✗ invalid  it claims a tag, and the claim does not hold (claim-invalid)
  why       binding-mismatch:exe: the launched process runs /tmp/x/evil (sha256:e1e1...; signature
            not recorded); the tag allows sha256:c1c1...
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 [claims your key]
  owner     Platform team
  process   evil pid 6002 · started 2026-12-05 09:00:00 (3h00m ago) · account builder (1001)
  launch    run · key 56475aa75463474c0285df5dbf2bcab7
  image     /tmp/x/evil
  note      the tag expired after the launch
  started   no other process


                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  s sort  f filter  / search  Tab log  p pause  r refresh   ? help  q quit
```

On a narrow terminal the table drops the tag, then the purpose, then the owner column, and the
detail pane wraps:

```text
 agent-tag top  on build-1                    1 Agents   2 Log
 ● 2 mine   ◐ 1 other   ✗ 2 invalid   ○ 2 untagged     sort ve…
  VERDICT▾    AGENT      OWNER      PURPOSE        PID   UPTIME
▶ ✗ invalid   release-…  Platform…  launcher…     5002   14m00s
  ✗ invalid   evil       Platform…  binding-…     6002    3h00m
  ○ untagged  Claude C…  –          –             7001    1d02h
  ○ untagged  Aider      –          –             7420      48s
  ◐ other     audit-bot  Acme Sec…  dependen…     6001    5m07s
  ● mine      release-…  Platform…  release …     4243    2h14m
  ● mine      review-b…  Platform…  pull req…     5120   31m00s
─ detail ───────────────────────────────────────────────── 1/7 ─
  verdict   ✗ invalid  it claims a tag, and the claim does not
            hold (claim-invalid)
  why       launcher-not-genuine: the launcher /tmp/x/agent-tag
            (sha256
            ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000fff
            f0000ffff0000) is not a known agent-tag build
            … 10 more lines: Enter shows all
                        n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  s sort  f filter      ? help  q quit
```

## Enforcement state

Where a tag no longer holds while its agent runs (revoked or expired after the launch, or a
binding that does not match), `top` says so on the agent, before and after
[`agent-tag watch --enforce`](scan.md#enforce-revocation-that-reaches-running-agents) acted on it.
The summary line counts them (`⚠ 3 lapsed`), they sort above everything else, and the PURPOSE /
REASON column shows why the tag fails and what was done: `revoked: reported` (watch in report mode
logged and alerted), `revoked: denied` (watch may not end an agent of another account),
`revoked: terminated` (it ended it, for the moment the agent is still in the scan), and
`expired: not enforced` when no watch has acted on it. The detail pane says it in words, with the
time and the record's explanation.

```text
 agent-tag top  on build-1  │ ✗ 3 agents on lapsed tags · 0/7 accounted for       1 Agents   2 Log
 ● 2 mine   ◐ 1 other   ✗ 2 invalid   ○ 2 untagged   ⚠ 3 lapsed   ▒▒▒▒▒░░░░░▓▓█████    sort verdict
  VERDICT▾    AGENT        OWNER          PURPOSE / REASON       TAG                 PID   UPTIME
▶ ● mine      release-bot  Platform team  revoked: reported      agt2_56475aa7…     4243    2h14m
  ● mine      review-bot   Platform team  expired: not enforced  agt2_56475aa7…     5120   31m00s
  ◐ other     audit-bot    Acme Security  revoked: denied        agt2_660e45fd…     6001    5m07s
  ✗ invalid   release-bot  Platform team  launcher-not-genuine   agt2_56475aa7…     5002   14m00s
  ✗ invalid   evil         Platform team  binding-mismatch:exe   agt2_56475aa7…     6002    3h00m
  ○ untagged  Claude Code  –              –                      –                  7001    1d02h
  ○ untagged  Aider        –              –                      –                  7420      48s





─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/7 ─
  verdict   ● mine  the claim held when the agent started, and its tag no longer holds (verified)
  enforce   reported (report mode) 2026-12-05 11:59:20
  because   revoked: the tag was revoked at 2026-12-05T11:58:30Z, while the agent runs; report
            mode: the agent was not stopped
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  owner     Platform team · agent release-bot · for release automation
  process   claude pid 4243 · started 2026-12-05 09:46:00 (2h14m ago) · account builder (1001)
  launch    run · by pid 4242 agent-tag · key 56475aa75463474c0285df5dbf2bcab7
  image     /usr/local/bin/claude
  sha256    c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1
  started   node 4250
            … 2 more lines: Enter shows all
                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  s sort  f filter  / search  Tab log  p pause  r refresh   ? help  q quit
```

```text
 agent-tag top  on build-1  │ ✗ 3 agents on lapsed tags · 0/7 accounted for       1 Agents   2 Log
 ● 2 mine   ◐ 1 other   ✗ 2 invalid   ○ 2 untagged   ⚠ 3 lapsed   ▒▒▒▒▒░░░░░▓▓█████    sort verdict
─ detail (Enter or Esc goes back) ──────────────────────────────────────────────────────────── 1/7 ─
  verdict   ● mine  the claim held when the agent started, and its tag no longer holds (verified)
  enforce   reported (report mode) 2026-12-05 11:59:20
  because   revoked: the tag was revoked at 2026-12-05T11:58:30Z, while the agent runs; report
            mode: the agent was not stopped
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  owner     Platform team · agent release-bot · for release automation
  process   claude pid 4243 · started 2026-12-05 09:46:00 (2h14m ago) · account builder (1001)
  launch    run · by pid 4242 agent-tag · key 56475aa75463474c0285df5dbf2bcab7
  image     /usr/local/bin/claude
  sha256    c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1
  started   node 4250
               └─ npx 4255
            └─ git 4301












                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ scroll  [ ] prev/next  Enter back  t theme  n notes                             ? help  q quit
```

The Log tab shows the `enforced` records next to the others; their VERDICT column is the
outcome:

```text
 agent-tag top  on build-1  │ ✗ 3 agents on lapsed tags · 0/7 accounted for       1 Agents   2 Log
 9 launch log records            g gateway view · /home/alice/.local/state/agent-tag/launches.jsonl
  TIME         EVENT         VERDICT     AGENT        OWNER              PID  DETAIL
▶ 11:59:48     enforced      denied      gemini       Acme Security     6001  revoked: denied (sto…
  11:59:30     enforced      terminated  codex        Platform team     5990  revoked: terminated …
  11:59:20     enforced      reported    claude       Platform team     4243  revoked: reported (r…
  11:59:12     agent-start   ○ untagged  Aider        –                 7420  no launcher
  11:58:00     stop          –           –            –                 5990  exit 0
  11:54:53     start         –           gemini       Acme Security     6001  tag agt2_660e45fd…
  11:51:00     refused       ✗ refused   release-bot  Platform team        –  tag revoked: agt2_56…
  11:46:00     agent-start   ✗ invalid   Claude Code  Platform team     5002  launcher-not-genuine…
  09:46:00     start         –           claude       Platform team     4243  tag agt2_56475aa7…
─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/9 ─
  event     enforced 2026-12-05 11:59:48
  verdict   ◐ other  a tag of another trusted owner holds (other-owner)
  why       revoked: not permitted to end process 6001, which runs as audit (1002)
  enforce   denied (stop mode)
  tag       agt2_660e45fdcfe7ec4e450330e0bd437be6_ff6554eed4f5ce71
  owner     Acme Security · agent gemini
  process   pid 6001 · host build-1


                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  g gateway  Tab agents  p pause        ? help  q quit
```

## The Log tab

Tab 2 shows the recent records of the [launch log](spec.md): when `run`, `wrap` and `attach`
started an agent, when a launch was refused and why, when a launched agent stopped and with which
exit status, and the `agent-start`, `agent-change`, `agent-stop` and `enforced` records of
[`watch`](scan.md). Newest first. `agent-tag top` reads the log as it grows (and the rotated
`launches.jsonl.1` at the start), so records appear within a refresh. It never writes to the
log: running `top` next to `watch` is fine. `--launch-log FILE` shows another file.

```text
 agent-tag top  on build-1  │ ✗ 2 claims do not hold · 3/7 accounted for          1 Agents   2 Log
 6 launch log records            g gateway view · /home/alice/.local/state/agent-tag/launches.jsonl
  TIME         EVENT         VERDICT     AGENT        OWNER              PID  DETAIL
▶ 11:59:12     agent-start   ○ untagged  Aider        –                 7420  no launcher
  11:58:00     stop          –           –            –                 5990  exit 0
  11:54:53     start         –           gemini       Acme Security     6001  tag agt2_660e45fd…
  11:51:00     refused       ✗ refused   release-bot  Platform team        –  tag revoked: agt2_56…
  11:46:00     agent-start   ✗ invalid   Claude Code  Platform team     5002  launcher-not-genuine…
  09:46:00     start         –           claude       Platform team     4243  tag agt2_56475aa7…



─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/6 ─
  event     agent-start 2026-12-05 11:59:12
  verdict   ○ untagged  a known agent with no agent-tag launcher (untagged)
  why       no launcher
  owner     agent Aider
  process   pid 7420 · host build-1




                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  g gateway  Tab agents  p pause        ? help  q quit
```

`f` filters the records by kind (launch, watch, refused), `/` searches them, Enter shows a
record in full. The list keeps the last 2000 records.

### The gateway view

With `--gateway-log FILE` (repeatable; the JSON lines of `agent-tag gateway --log`), `g` on tab
2 switches to the gateway view: the correlation `reconcile --gateway-log` computes, redone on
every refresh where the file changed (and every 30 seconds otherwise). It lists what each launch
sent through the gateway (requests, forwarded, rejected, the last request) next to the verdict of
the launch, and the findings that do not add up: a launch id nobody launched
(`unknown-launch`), a gateway host that differs from the device (`host-mismatch`), a launch that
said it used a gateway and sent nothing (`no-gateway-traffic`). Findings come first. See
[the gateway](gateway.md#the-reconciler-join).

```text
 agent-tag top  on build-1  │ ✗ 2 claims do not hold · 3/7 accounted for      1 Agents   2 Gateway
 2 launches, 1 finding, 12 requests without a launch id                  u quota use · g launch log
  VERDICT     AGENT        OWNER             REQ     FWD     REJ  LAST         LAUNCH
▶ ! finding   unknown-launch  deadbeef  the gateway saw 4 requests of a launch no launch log or te…
  ● mine      release-bot  Platform team     148     146       2  11:59:20     0f3a9c5e
  ◐ other     audit-bot    Acme Security       9       9       0  11:57:00     ! a771b0c2






─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/3 ─
  finding   unknown-launch
  why       the gateway saw 4 requests of a launch no launch log or telemetry record knows
  launch id deadbeefcafe0001
  requests  4





                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  g gateway  u use  Tab agents          ? help  q quit
```

#### Quota use and refusals

`u` in the gateway view switches between the launches and the use view: how much of each quota
of the gateway policy (`quotas` in the `--policy` file, [the gateway](gateway.md#quotas)) a tag
has used, and why the gateway refused requests. A quota row has a gauge and the numbers for the
requests left in the bucket and for the tokens of the UTC day, the requests the quota refused
(`REFUSED`) and those an observe-mode gateway let through that it would have refused (`WOULD`).
Below the quotas come the refusals by reason and rule (`untagged`, `policy-denied`,
`quota-exceeded`, `digest-mismatch`, and so on). Both come from the same gateway log as the
launches, so they show the log's newest record of each quota and tag, not the live state of the
gateway. Tokens are only counted for requests a token quota applies to, from the `usage` object
of the response.

```text
 agent-tag top  on build-1  │ ✗ 2 claims do not hold · 3/7 accounted for      1 Agents   2 Gateway
 3 quota uses, 3 refusal reasons, 842k tokens in, 170k out (3 unread)     u launches · g launch log
  QUOTA         AGENT        REQUESTS          TOKENS TODAY           REFUSED  WOULD  LAST
▶ daily-tokens  release-bot  –                 ████████ 1.01M/1M            2      –  11:59:20
  per-tag-rpm   release-bot  ███████░ 4/60     –                            –      5  11:59:20
  per-tag-rpm   audit-bot    █░░░░░░░ 51/60    –                            –      –  11:57:00
  ✗ refused   quota-exceeded  daily-tokens                                                2 refused
  ✗ refused   untagged                                                                   12 refused
  ! observed  quota-exceeded  per-tag-rpm                                        5 would be refused



─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/6 ─
  quota     daily-tokens
  agent     release-bot · Platform team
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  tokens    1,012,400 of 1,000,000 used today (UTC); the log shows 842,100 in and 170,300 out
  unread    3 responses had no usage that could be read and are not counted
  requests  148 counted, 2 refused, 0 would be refused in require mode
  newest    2026-12-05 11:59:20


 quota use and refusals by rule                             n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  g gateway  u use  Tab agents          ? help  q quit
```

## Keys

Press `?` in the interface for this list. On a terminal 120 columns wide or more it shows in two
columns; any key closes it.

| Key | What it does |
| --- | --- |
| `↑` `↓` `j` `k` | Select a row. `PgUp` `PgDn` page, `Home` and `End` (or `G`) jump. |
| `Tab` `1` `2` | Switch between the Agents and the Log tab. |
| `Enter` `d` | Show the detail of the selected row full screen; `↑` `↓` scroll it, `[` `]` step to the previous and next row, `Esc` or `Enter` goes back. |
| `s` `S` | Sort the agents by the next column (verdict, agent, owner, pid, uptime), or reverse the order. |
| `f` | Filter by verdict (all, mine, other, invalid, untagged); on the Log tab by kind (all, launch, watch, refused). |
| `/` | Search: rows narrow as you type, every word must match (agent, owner, purpose, tag id, pid, reason, verdict, account, image). `Enter` keeps the search, `Esc` clears it. Plain `Esc` also clears the filter. |
| `g` | On the Log tab with `--gateway-log`: switch between the launch log and the gateway view. |
| `u` | In the gateway view: switch between the launches and the quota use and refusals by rule. |
| `p` `r` | Pause the automatic refresh, or resume it; refresh now. |
| `+` `-` | Refresh faster or slower (1s, 2s, 3s, 5s, 10s, 30s, 1m). |
| `t` | Next color theme. |
| `n` | Show the notes of the last scan. |
| `Ctrl-L` | Redraw the screen. |
| `?` | Help. |
| `q` `Ctrl-C` | Quit. A `SIGTERM` or a closed terminal also quits and restores the terminal. |

```text
 agent-tag top  on build-1  │ ✗ 2 claims do not hold · 3/7 accounted for          1 Agents   2 Log
 ● 2 mine   ◐ 1 other   ✗ 2 invalid   ○ 2 untagged   ▒▒▒▒▒▒▒░░░░░░░▓▓▓███████          sort verdict
  VERDICT▾    AGENT        OWNER          PURPOSE / REASON      TAG                 PID   UPTIME
▶ ✗ invalid ┌─ agent-tag top: keys ────────────────────────────────────────────────────┐  14m00s
  ✗ invalid │ Move                                                                     │   3h00m
  ○ untagged│ ↑ ↓  j k      select a row; PgUp PgDn page, Home End jump                │   1d02h
  ○ untagged│ Tab  1  2     Agents and Log tabs                                        │     48s
  ◐ other   │ Enter  d      full detail of the selected row; [ ] step through rows     │   5m07s
  ● mine    │ Find                                                                     │   2h14m
  ● mine    │ s  S          sort the agents by the next column; reverse it             │  31m00s
            │ f             filter by verdict (agents) or by kind (log)                │
            │ /             search; Esc clears the search and the filter               │
            │ g  u          Log tab: gateway view; u: quota use and refusals           │
            │ Screen                                                                   │
            │ p  r          pause the refresh; refresh now                             │
─ detail ───│ +  -          refresh faster or slower                                   │────── 1/7 ─
  verdict   │ t             next color theme (NO_COLOR picks mono)                     │
  why       │ n             notes of the last scan; Ctrl-L redraws                     │
            │ q             quit                                                       │nown
            │ Verdicts                                                                 │
  tag       │ ● mine        a tag of your key holds                                    │
  owner     │ ◐ other       a tag of another trusted owner holds                       │
  process   │ ✗ invalid     it claims a tag, and the claim does not hold               │ (1001)
  launch    │ ○ untagged    a known agent with no agent-tag launcher                   │
  image     ├──────────────────────────────────────────────────────────────────────────┤
  started   │ any key closes, q quits · line 2 draws the fleet, worst first            │
            └──────────────────────────────────────────────────────────────────────────┘

                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  s sort  f filter  / search  Tab log  p pause  r refresh   ? help  q quit
```

## Colors

The default theme, `ansi`, uses your terminal's own sixteen colors, so it follows your palette,
light or dark. `--theme` picks another one, and `t` cycles through them while the view runs:

| Theme | For |
| --- | --- |
| `ansi` | The default: the terminal's palette. Green mine, cyan other, bold red invalid, yellow untagged. |
| `dark` | 256 colors tuned for a dark background. |
| `light` | 256 colors tuned for a light background. |
| `contrast` | Bright colors, bold text and reverse-video verdict badges, for projectors and low-contrast displays. |
| `mono` | No colors: bold and reverse video only. The badge symbols and words carry the verdicts. |

`NO_COLOR` is honored as [no-color.org](https://no-color.org) describes: when it is set to any
non-empty value, the theme is `mono`, and so it is for `TERM=dumb`. Naming a theme overrides
that, because it is an explicit request: `--theme` first, then the `AGENT_TAG_THEME` environment
variable, then `NO_COLOR`, then the default. The plain table never has colors.

Symbols and lines are Unicode when the locale is UTF-8 (and on Windows Terminal and other modern
Windows consoles), and ASCII otherwise (the Linux console, `LANG=C`, the old Windows console
host): `+ ~ ! ?` for the four verdicts, `-` and `|` for lines. `--charset unicode` or `ascii`
forces one.

## The plain table

Without a terminal, or with `--once`, `top` prints what the Agents tab shows, once, with no escape
sequences, and the notes on stderr:

```text
7 agents on build-1: 2 mine, 1 other, 2 invalid, 2 untagged
VERDICT     AGENT        OWNER          PURPOSE / REASON      TAG                 PID   UPTIME
✗ invalid   release-bot  Platform team  launcher-not-genuine  agt2_56475aa7…     5002   14m00s
✗ invalid   evil         Platform team  binding-mismatch:exe  agt2_56475aa7…     6002    3h00m
○ untagged  Claude Code  –              –                     –                  7001    1d02h
○ untagged  Aider        –              –                     –                  7420      48s
◐ other     audit-bot    Acme Security  dependency audit      agt2_660e45fd…     6001    5m07s
● mine      release-bot  Platform team  release automation    agt2_56475aa7…     4243    2h14m
● mine      review-bot   Platform team  pull request review   agt2_56475aa7…     5120   31m00s
invalid: pid 5002 release-bot - launcher-not-genuine: the launcher /tmp/x/agent-tag (sha256 ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000) is not a known agent-tag build
invalid: pid 6002 evil - binding-mismatch:exe: the launched process runs /tmp/x/evil (sha256:e1e1...; signature not recorded); the tag allows sha256:c1c1...
```

The width is `$COLUMNS` (100 when it is not set). Exit status is 0 when the scan ran. For machine
readable output use `--json` (or `scan --json`).

## Flags

| Flag | Meaning |
| --- | --- |
| `--interval 3s` | Time between scans, at least 1s; `+` and `-` change it while running. |
| `--theme NAME` | `auto`, `ansi`, `dark`, `light`, `contrast` or `mono`. |
| `--charset auto\|unicode\|ascii` | Symbols and lines. |
| `--once` | Print one plain table and exit, also on a terminal. |
| `--json` | Print the full report of one scan, as `scan --json` does, and exit. |
| `--launch-log FILE` | The launch log of tab 2 (default: `launches.jsonl` next to the marker directory, or `$AGENT_TAG_LAUNCH_LOG`). |
| `--gateway-log FILE` | A gateway log for the gateway view (repeatable). |
| `--me`, `--launcher`, `--catalog`, `--home` | As for [`scan`](scan.md): which keys are yours, extra genuine launcher builds, the agent catalog, the state directory. |

## What is tested

The model and the view (sorting, filtering, search, selection, scrolling, tabs, themes, every
screen at many sizes, the escape-sequence cleaning) have unit tests that drive them with a fake
terminal; the screens in this page are the golden files of those tests
(`internal/tui/testdata`), so they cannot drift from what the code draws. The Linux job of CI
also runs the real binary on a pseudo-terminal: it checks the alternate screen, the verdicts of
real stub agents, the keys, a window resize, and that quitting and `SIGTERM` give the terminal back.
On macOS and Windows CI runs the unit tests and builds the terminal layer, but **no job drives a
real terminal there**: raw mode, key reading and the Windows console setup (virtual terminal
processing and the UTF-8 code page) are written to the documented APIs of `golang.org/x/term`
and `golang.org/x/sys/windows` and have not been seen on a Windows console. If a terminal draws
garbage, `--once` and `--charset ascii` are the fallbacks, and an issue with the terminal's name
is welcome.

## How it works, and what it does not do

- One scan per refresh runs in the background, so a slow scan (the first one hashes the
  executables of agents) never freezes the keys. A scan that fails, or even panics, shows on the
  status line and leaves the last good screen up.
- The scan is the one of `scan` and `watch`: the process table, the launch log records of the
  processes in it, the keys, registries and revocation lists of this machine. `top` adds nothing
  to what the verdicts rest on, and the same limits apply (see
  [scan](scan.md#what-scan-cannot-verify)): it trusts the machine it runs on.
- Everything it draws that comes from a process or a log (names, owners, reasons, paths) is cleaned
  first: control characters and bidirectional overrides become `?`, so a process cannot move the
  cursor, set the window title or reorder the text on your screen.
- Command lines are never drawn: they can hold secrets. The detail pane shows the image path and
  hash instead.
- It only reads. `top` does not write the launch log (`watch` does) and does not send anything
  anywhere.
- The terminal is switched to the alternate screen and raw mode, and restored on quit, on `SIGTERM`,
  `SIGHUP`, a closed terminal and a crash of the view. `SIGKILL` cannot be handled: if it ever
  leaves your terminal garbled, run `reset`.
- Redraws write only the rows that changed, so a refresh that changes one uptime rewrites one line,
  which also keeps SSH sessions light.
