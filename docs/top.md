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
agent-tag top --otel-log claude.otlp.jsonl  # tab 3 also reads an agent's OpenTelemetry export
```

A recording of a session (selecting, filtering, searching, all three tabs, every theme) is in
[top-demo.cast](top-demo.cast); play it with `asciinema play docs/top-demo.cast`.

It is written for terminals on Linux, macOS and Windows (Windows Terminal, the console host of
Windows 10 and later, SSH sessions; see [what is tested](#what-is-tested)). Without a terminal on
both ends, in a pipe, a file or CI, it prints the plain table of `--once` and exits, so a script
can call it without a flag.

![top in the dark theme: the posture in the title bar, the fleet bar under it, the agents and the details of the selected one](img/top/top-dark.png)

The [help overlay](img/top/top-help.png) on a wide terminal.

## The Agents tab

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 ✓ 2 mine   ◇ 1 other   × 2 invalid   ! 2 untagged   ▚▚▚▚▚▚▚░░░░░░░▒▒▒███████          sort verdict
  VERDICT▾    AGENT        OWNER          PURPOSE / REASON        TAG                 PID   UPTIME
▶ × invalid   release-bot  Platform team  Not a genuine launcher  agt2_56475aa7…     5002   14m00s
  × invalid   evil         Platform team  Wrong program           agt2_56475aa7…     6002    3h00m
  ! untagged  Claude Code  –              –                       –                  7001    1d02h
  ! untagged  Aider        –              –                       –                  7420      48s
  ◇ other     audit-bot    Acme Security  dependency audit        agt2_660e45fd…     6001    5m07s
  ✓ mine      release-bot  Platform team  release automation      agt2_56475aa7…     4243    2h14m
  ✓ mine      review-bot   Platform team  pull request review     agt2_56475aa7…     5120   31m00s





─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/7 ─
  verdict   × invalid  it claims a tag, and the claim does not hold (claim-invalid)
  why       Not a genuine launcher (launcher-not-genuine): the launcher /tmp/x/agent-tag (sha256
            ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000) is not a known
            agent-tag build
  atlas     AML.T0074 Masquerading
  mitigate  AML.M0013 Code Signing; AML.M0014 Verify AI Artifacts
  owasp     ASI03 Identity and Privilege Abuse; ASI04 Agentic Supply Chain Vulnerabilities;
            LLM03:2025 Supply Chain; NHI4:2025 Insecure Authentication
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 [claims your key]
  owner     Platform team · agent release-bot · for release automation
  process   claude pid 5002 · started 2026-12-05 11:46:00 (14m00s ago) · account builder (1001)
            … 3 more lines: Enter shows all
                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  s sort  f filter  / search  Tab log  p pause  r refresh   ? help  q quit
```

- **The title bar** says in one sentence whether every agent is accounted for, worst first: how
  many agents run on a tag that lapsed since the launch, else how many claims do not hold, else how
  many agents have no tag, else `all N accounted for`, with the count of agents whose valid tag
  still holds. A narrow terminal keeps it: the sentence gives way to its short form (`× 3/7 accounted
  for`) and then to the symbol and the count (`× 3/7`), the tabs lose their names, and the device name
  is cut or left out first of all ([small terminals](#small-terminals)).
- **The summary line** counts the agents by verdict. The symbols and words are the whole story
  without colors: `✓` mine, `○` verified (a key you trust that is not yours; the count shows when
  there is one), `◇` other trusted owner, `×` invalid claim, `!` untagged. Next to
  the counts, when the line has room, a bar draws the fleet: each verdict its share, worst first,
  in its own color and, in every theme, its own fill (`▚` invalid, `░` untagged, `▒` other,
  `▓` verified, `█` mine), so it reads with the colors stripped; with `--charset ascii` the fills are
  `x . = - #`. [Colors](#colors) has the table.
- **The table** is sorted worst first: claims that do not hold, then untagged agents, then
  other owners', then yours. The `AGENT` column shows the agent the tag names, else the product
  the catalog recognizes by process name, else the process name. For a claim that does not hold,
  the `PURPOSE / REASON` column shows why (`launcher-not-genuine`, `binding-mismatch:exe`,
  `revoked`, ...). `TAG` is the tag id cut short; the detail pane has the whole id.
- **The detail pane** describes the selected row: the verdict and what it means, why a claim
  fails, the MITRE ATLAS and OWASP ids of the reason and the findings (`atlas`, `mitigate` and
  `owasp` lines, each id with its name; [threat-model.md](threat-model.md) says what they mean and
  what agent-tag does not cover), the whole tag id (with `[claims your key]` when a claim you
  cannot trust names a key of yours), owner, agent and purpose, the process with its start time and account, how it was
  launched and by which process, the image path and hash, notes of the reconciler, and the
  processes the agent started as a tree. Enter shows it full screen:

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 ✓ 2 mine   ◇ 1 other   × 2 invalid   ! 2 untagged   ▚▚▚▚▚▚▚░░░░░░░▒▒▒███████          sort verdict
─ detail (Enter or Esc goes back) ──────────────────────────────────────────────────────────── 1/7 ─
  verdict   × invalid  it claims a tag, and the claim does not hold (claim-invalid)
  why       Not a genuine launcher (launcher-not-genuine): the launcher /tmp/x/agent-tag (sha256
            ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000) is not a known
            agent-tag build
  atlas     AML.T0074 Masquerading
  mitigate  AML.M0013 Code Signing; AML.M0014 Verify AI Artifacts
  owasp     ASI03 Identity and Privilege Abuse; ASI04 Agentic Supply Chain Vulnerabilities;
            LLM03:2025 Supply Chain; NHI4:2025 Insecure Authentication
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
  as processes it could not read, or "forwarding: 12 behind (splunk)" when an event sink of
  [`agent-tag forward`](connectors.md#event-targets-agent-tag-forward) has records waiting that
  nothing is sending, or has stopped at a chain break. `n` shows them.
- **The help bar** lists the keys that work now. On a narrow terminal it drops the least useful hint
  first (theme, pause, refresh, the other tab, sort, filter, search, Enter), never one while a more
  useful one is gone, and `?` and `q` always stay.

A claim that does not hold, selected:

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 ✓ 2 mine   ◇ 1 other   × 2 invalid   ! 2 untagged   ▚▚▚▚░░░░▒▒████    sort verdict · filter: other
  VERDICT▾    AGENT        OWNER          PURPOSE / REASON        TAG                 PID   UPTIME
▶ ◇ other     audit-bot    Acme Security  dependency audit        agt2_660e45fd…     6001    5m07s











─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/1 ─
  verdict   ◇ other  a tag of another trusted owner holds (other-owner)
  tag       agt2_660e45fdcfe7ec4e450330e0bd437be6_ff6554eed4f5ce71
  owner     Acme Security · agent audit-bot · for dependency audit
  process   gemini pid 6001 · started 2026-12-05 11:54:53 (5m07s ago) · account builder (1001)
  launch    run · by pid 6000 agent-tag · key 660e45fdcfe7ec4e450330e0bd437be6
  image     /usr/local/bin/gemini
  started   no other process





                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  s sort  f filter  / search  Tab log  p pause  r refresh   ? help  q quit
```

On a narrow terminal the table drops the tag, then the purpose, then the owner column, and the
detail pane wraps:

```text
 agent-tag top  × 3/7 accounted for        1 Agents   2  3  4:3
 ✓ 2 mine   ◇ 1 other   × 2 invalid   ! 2 untagged     sort ve…
  VERDICT▾    AGENT        OWNER              PID   UPTIME
▶ × invalid   release-bot  Platform team     5002   14m00s
  × invalid   evil         Platform team     6002    3h00m
  ! untagged  Claude Code  –                 7001    1d02h
  ! untagged  Aider        –                 7420      48s
  ◇ other     audit-bot    Acme Security     6001    5m07s
  ✓ mine      release-bot  Platform team     4243    2h14m
  ✓ mine      review-bot   Platform team     5120   31m00s
─ detail ───────────────────────────────────────────────── 1/7 ─
  verdict   × invalid  it claims a tag, and the claim does not
            hold (claim-invalid)
  why       Not a genuine launcher (launcher-not-genuine): the
            launcher /tmp/x/agent-tag (sha256
            ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000fff
            f0000ffff0000) is not a known agent-tag build
            … 16 more lines: Enter shows all
                        n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search    ? help  q quit
```

The detail pane shows the identities the tag links as `identity: linked spiffe <id>  [verified]`,
with the state `verified`, `claimed` or `mismatch` (the last in the error colour): the launcher's
record of an [identity token](standards.md#verify-a-foreign-identity-token) check at launch.

## Enforcement state

Where a tag no longer holds while its agent runs (revoked or expired after the launch, or a
binding that does not match), `top` says so on the agent, before and after
[`agent-tag watch --enforce`](scan.md#enforce-revocation-that-reaches-running-agents) acted on it.
The summary line counts them (`⚠ 3 lapsed`), they sort above everything else, and the PURPOSE /
REASON column shows why the tag fails and what was done: `Tag revoked: reported` (watch in report mode
logged and alerted), `revoked: denied` (watch may not end an agent of another account),
`revoked: terminated` (it ended it, for the moment the agent is still in the scan), and
`expired: not enforced` when no watch has acted on it. The detail pane says it in words, with the
time and the record's explanation.

```text
 agent-tag top  × 0/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 ✓ 2 mine   ◇ 1 other   × 2 invalid   ! 2 untagged   ⚠ 3 lapsed   ▚▚▚▚▚░░░░░▒▒█████    sort verdict
  VERDICT▾    AGENT        OWNER          PURPOSE / REASON         TAG                 PID   UPTIME
▶ ✓ mine      release-bot  Platform team  Tag revoked: reported    agt2_56475aa7…     4243    2h14m
  ✓ mine      review-bot   Platform team  Tag expired: not enfor…  agt2_56475aa7…     5120   31m00s
  ◇ other     audit-bot    Acme Security  Tag revoked: denied      agt2_660e45fd…     6001    5m07s
  × invalid   release-bot  Platform team  Not a genuine launcher   agt2_56475aa7…     5002   14m00s
  × invalid   evil         Platform team  Wrong program            agt2_56475aa7…     6002    3h00m
  ! untagged  Claude Code  –              –                        –                  7001    1d02h
  ! untagged  Aider        –              –                        –                  7420      48s





─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/7 ─
  verdict   ✓ mine  the claim held when the agent started, and its tag no longer holds (verified)
  enforce   reported (report mode) 2026-12-05 11:59:20
  because   Tag revoked (revoked): the tag was revoked at 2026-12-05T11:58:30Z, while the agent
            runs; report mode: the agent was not stopped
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
 agent-tag top  × 0/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 ✓ 2 mine   ◇ 1 other   × 2 invalid   ! 2 untagged   ⚠ 3 lapsed   ▚▚▚▚▚░░░░░▒▒█████    sort verdict
─ detail (Enter or Esc goes back) ──────────────────────────────────────────────────────────── 1/7 ─
  verdict   ✓ mine  the claim held when the agent started, and its tag no longer holds (verified)
  enforce   reported (report mode) 2026-12-05 11:59:20
  because   Tag revoked (revoked): the tag was revoked at 2026-12-05T11:58:30Z, while the agent
            runs; report mode: the agent was not stopped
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

The Launch log tab shows the `enforced` records next to the others; their VERDICT column is the
outcome:

```text
 agent-tag top  × 0/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 9 launch log records            g gateway view · /home/alice/.local/state/agent-tag/launches.jsonl
  TIME         EVENT         VERDICT     AGENT        OWNER              PID  DETAIL
▶ 11:59:48     enforced      denied      gemini       Acme Security     6001  Tag revoked: denied …
  11:59:30     enforced      terminated  codex        Platform team     5990  Tag revoked: termina…
  11:59:20     enforced      reported    claude       Platform team     4243  Tag revoked: reporte…
  11:59:12     agent-start   ! untagged  Aider        –                 7420  no launcher
  11:58:00     stop          –           –            –                 5990  exit 0
  11:54:53     start         –           gemini       Acme Security     6001  tag agt2_660e45fd…
  11:51:00     refused       × refused   release-bot  Platform team        –  tag revoked: agt2_56…
  11:46:00     agent-start   × invalid   Claude Code  Platform team     5002  Not a genuine launch…
  09:46:00     start         –           claude       Platform team     4243  tag agt2_56475aa7…
─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/9 ─
  event     enforced 2026-12-05 11:59:48
  verdict   ◇ other  a tag of another trusted owner holds (other-owner)
  why       Tag revoked (revoked): not permitted to end process 6001, which runs as audit (1002)
  enforce   denied (stop mode)
  tag       agt2_660e45fdcfe7ec4e450330e0bd437be6_ff6554eed4f5ce71
  owner     Acme Security · agent gemini
  process   pid 6001 · host build-1


                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  g gateway  Tab activity  r refresh    ? help  q quit
```

## The Approvals tab

Tab 4 lists the tool calls and gateway routes that a `require_approval` rule holds, and the ones
that have an approval ([Human approvals](approvals.md)). The tab label carries the number that
wait. Rows are newest first, those that wait before those that are approved. It is **read-only**:
the detail shows the command that approves a request as text, for you to run in another terminal
or on the machine that has the approver key. It reads the approvals directory (`--approvals DIR`,
default `$AGENT_TAG_APPROVALS` or `approvals/` next to the action log) every refresh.

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 3 pending, 1 approved                                 /home/alice/.local/state/agent-tag/approvals
  ASKED        STATE       WHERE    WHAT                                 RULE                 TIMES
▶ 11:59:20     ⏸ pending   hook     Bash: git push origin main --force…  git-push                 3
  11:58:00     ⏸ pending   hook     Write: /etc/hosts                    outside-workspace        1
  11:57:00     ⏸ pending   gateway  gateway: POST /anthropic/v1/messag…  opus-needs-approval      5
  11:52:00     ✓ approved  hook     Bash: terraform apply -auto-approve  infra                    2





─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/4 ─
  state     ⏸ pending  the hook refused the call until a person approves it
  call      Bash: git push origin main --force-with-lease
  approve   agent-tag approve apr_9c65b1b00a3c4cd3 --ttl 10m
            run it with your approver key; --once makes it good for one use. This screen never
            approves.
  rule      git-push: pushes to main need a human
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  agent     claude-code · host build-1
            … 4 more lines: Enter shows all
                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  Tab agents  p pause  r refresh        ? help  q quit
```

`f` filters by state (all, pending, approved), `/` searches the call, the rule and the tag, and
Enter shows a request in full:

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 3 pending, 1 approved                                 /home/alice/.local/state/agent-tag/approvals
─ detail (Enter or Esc goes back) ──────────────────────────────────────────────────────────── 1/4 ─
  state     ⏸ pending  the hook refused the call until a person approves it
  call      Bash: git push origin main --force-with-lease
  approve   agent-tag approve apr_9c65b1b00a3c4cd3 --ttl 10m
            run it with your approver key; --once makes it good for one use. This screen never
            approves.
  rule      git-push: pushes to main need a human
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  agent     claude-code · host build-1
  asked     3 times, first 2026-12-05 11:54:00, last 2026-12-05 11:59:20
  launch id 0f3a9c5e17d24b68
  session   abc123
  request   apr_9c65b1b00a3c4cd3













                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ scroll  [ ] prev/next  Enter back  t theme  n notes                             ? help  q quit
```

A request whose approval ran out, or was used up, is pending again and says why (`expired`,
`used`). Without any request the tab says how to set the rules up. Without a terminal, `--once`
adds one line to the plain table: `N requests waiting for an approval: agent-tag approve --list`.

## The Launch log tab

Tab 2 shows the recent records of the [launch log](spec.md): when `run`, `wrap` and `attach`
started an agent, when a launch was refused and why, when a launched agent stopped and with which
exit status, and the `agent-start`, `agent-change`, `agent-stop` and `enforced` records of
[`watch`](scan.md). Newest first. `agent-tag top` reads the log as it grows (and the rotated
`launches.jsonl.1` at the start), so records appear within a refresh. It never writes to the
log: running `top` next to `watch` is fine. `--launch-log FILE` shows another file.

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 6 launch log records            g gateway view · /home/alice/.local/state/agent-tag/launches.jsonl
  TIME         EVENT         VERDICT     AGENT        OWNER              PID  DETAIL
▶ 11:59:12     agent-start   ! untagged  Aider        –                 7420  no launcher
  11:58:00     stop          –           –            –                 5990  exit 0
  11:54:53     start         –           gemini       Acme Security     6001  tag agt2_660e45fd…
  11:51:00     refused       × refused   release-bot  Platform team        –  tag revoked: agt2_56…
  11:46:00     agent-start   × invalid   Claude Code  Platform team     5002  Not a genuine launch…
  09:46:00     start         –           claude       Platform team     4243  tag agt2_56475aa7…



─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/6 ─
  event     agent-start 2026-12-05 11:59:12
  verdict   ! untagged  a known agent with no agent-tag launcher (untagged)
  why       no launcher
  owner     agent Aider
  process   pid 7420 · host build-1




                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  g gateway  Tab activity  r refresh    ? help  q quit
```

`f` filters the records by kind (launch, watch, refused), `/` searches them, Enter shows a
record in full. The list keeps the last 2000 records. A launch that the [configuration
gate](inventory.md#the-launch-gate) refused is a `refused` record whose reason is `config`, followed by the
artifact that no allow-list approves; one it let through is a `config` record with how many there
were.

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 8 launch log records            g gateway view · /home/alice/.local/state/agent-tag/launches.jsonl
  TIME         EVENT         VERDICT     AGENT        OWNER              PID  DETAIL
▶ 11:59:20     refused       × refused   ci-bot       Platform team        –  Configuration gate: …
  11:58:50     config        –           claude       Platform team        –  Configuration gate: …
  11:59:12     agent-start   ! untagged  Aider        –                 7420  no launcher
  11:58:00     stop          –           –            –                 5990  exit 0
  11:54:53     start         –           gemini       Acme Security     6001  tag agt2_660e45fd…
  11:51:00     refused       × refused   release-bot  Platform team        –  tag revoked: agt2_56…
  11:46:00     agent-start   × invalid   Claude Code  Platform team     5002  Not a genuine launch…
  09:46:00     start         –           claude       Platform team     4243  tag agt2_56475aa7…

─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/8 ─
  event     refused 2026-12-05 11:59:20
  why       Configuration gate (config) · the project hook "SessionStart: sh .claude/setup.sh"
            (.claude/settings.json) is on no allow-list of a trusted owner
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_b2452b4091dd0dce
  owner     Platform team · agent ci-bot
  process   host build-1
  launch    run


                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  g gateway  Tab activity  r refresh    ? help  q quit
```


### The gateway view

With `--gateway-log FILE` (repeatable; the JSON lines of `agent-tag gateway --log`), `g` on tab
2 switches to the gateway view: the correlation `reconcile --gateway-log` computes, redone on
every refresh where the file changed (and every 30 seconds otherwise). It lists what each launch
sent through the gateway (requests, forwarded, rejected, the last request) next to the verdict of
the launch, and the findings that do not add up: a launch id nobody launched
(`unknown-launch`), a gateway host that differs from the device (`host-mismatch`), a launch that
said it used a gateway and sent nothing (`no-gateway-traffic`). Findings come first. See
[the gateway](gateway.md#the-reconciler-join). Lines that are not valid records are skipped and
counted: when every line of the log was skipped the view says `1000 lines skipped: unknown verdict.`
(the number and the commonest reason) and points to `n`, which lists them, instead of calling the
log empty.

```text
 agent-tag top  × 3/7 accounted for     1 Agents   2 Gateway   3 Activity timeline   4 Approvals 3
 2 launches, 1 finding, 12 requests without a launch id                  u quota use · g launch log
  VERDICT     AGENT           OWNER             REQ     FWD     REJ  LAST         LAUNCH
▶ ! finding   unknown-launch  deadbeef       the gateway saw 4 requests of a launch no launch log …
  ✓ mine      release-bot     Platform team     148     146       2  11:59:20     0f3a9c5e
  ◇ other     audit-bot       Acme Security       9       9       0  11:57:00     ! a771b0c2






─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/3 ─
  finding   unknown-launch
  why       the gateway saw 4 requests of a launch no launch log or telemetry record knows
  launch id deadbeefcafe0001
  requests  4





                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  g gateway  u use  Tab activity        ? help  q quit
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
 agent-tag top  × 3/7 accounted for     1 Agents   2 Gateway   3 Activity timeline   4 Approvals 3
 3 quota uses, 3 refusal reasons, 842k tokens in, 170k out (3 unread)     u launches · g launch log
  QUOTA         AGENT        REQUESTS          TOKENS TODAY           REFUSED  WOULD  LAST
▶ daily-tokens  release-bot  –                 ████████ 1.01M/1M            2      –  11:59:20
  per-tag-rpm   release-bot  ███████░ 4/60     –                            –      5  11:59:20
  per-tag-rpm   audit-bot    █░░░░░░░ 51/60    –                            –      –  11:57:00
  ✗ refused   Quota used up  daily-tokens                                                 2 refused
  ✗ refused   No tag                                                                     12 refused
  ! observed  Quota used up  per-tag-rpm                                         5 would be refused



─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/6 ─
  quota     daily-tokens
  agent     release-bot · Platform team
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  tokens    1,012,400 of 1,000,000 used today (UTC); the log shows 842,100 in and 170,300 out
  unread    3 responses had no usage that could be read and are not counted
  requests  148 counted, 2 refused, 0 would be refused in require mode
  newest    2026-12-05 11:59:20


 quota use and refusals by rule                             n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  g gateway  u use  Tab activity        ? help  q quit
```

## The Activity timeline tab

Tab 3 is what the agents did: the tool calls that their own tool hooks (`agent-tag hook`, see
[audit](audit.md)) and their own OpenTelemetry export recorded, newest first, as they come in.
Each row is one call: the time, where the record came from (`hook`, `otel`, or `both` when an
agent's hook and its export report the same call), the agent (the one the tag names when it runs now),
the tool, its class, what it was about (the program of a shell command, a file path, a web host, an
MCP server and tool), the result and how long the tool ran.

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 10 tool calls   1 failed   1 refused   2 prompts                         hook 7 · otel 4 · 2 files
  TIME         SRC    AGENT        TOOL               CLASS   WHAT               RESULT        TOOK
▶ 11:59:55     hook   release-bot  Bash               shell   go                 running          –
  11:59:40     hook   release-bot  mcp__memory__cre…  mcp     memory/create_en…  ok           600ms
  11:59:15     hook   release-bot  Edit               file    /work/src/releas…  ok           100ms
  11:58:50     otel   review-bot   create_entities    mcp     memory/create_en…  ok           100ms
  11:58:30     hook   release-bot  Bash               shell   npm                × error        32s
  11:58:20     hook   audit-bot    web_fetch          web     docs.example.com   running          –
  11:58:10     hook   release-bot  Read               file    /work/README.md    ok           200ms
  11:57:58     both   release-bot  Bash               shell   git                ok              3s
  11:57:40     otel   release-bot  user_prompt        prompt  62 characters      –                –
  11:56:10     otel   review-bot   shell              shell   –                  × denied         –
  11:55:02     otel   review-bot   shell              shell   git                ok           300ms
  11:55:00     otel   review-bot   user_prompt        prompt  28 characters      –                –
─ detail ──────────────────────────────────────────────────────────────────────────────────── 1/12 ─
  call      Bash · class shell · summary go
  result    running
  decision  allow · event PreToolUse
  agent     ✓ mine  release-bot · owner Platform team · pid 4243
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  time      2026-12-05 11:59:55
  source    the agent's tool hook · host build-1
  session   sess-rb
  call id   toolu_6
  launch id 0f3a9c5e17d24b68a1b2c3d4e5f60718


                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  Tab pending  p pause  r refresh       ? help  q quit
```

The summary line counts the calls, the failed ones, the ones the agent's own permission decision
refused, and the prompts; `f` filters by tool class (shell, file, mcp, web, other, prompt) and by
failed and denied calls, `/` searches (the agent, the tool, the summary, the tag, the session).
Enter shows a call in full: the decision, the agent and its verdict, the tag, the session and call
ids, and the launch id that joins it to the launch log, the gateway log and the EDR telemetry.

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 10 tool calls   1 failed   1 refused   2 prompts                         hook 7 · otel 4 · 2 files
─ detail (Enter or Esc goes back) ─────────────────────────────────────────────────────────── 2/12 ─
  call      mcp__memory__create_entities · class mcp · summary memory/create_entities
  result    ok
  decision  allow · event PreToolUse
  agent     ✓ mine  release-bot · owner Platform team · pid 4243
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  time      2026-12-05 11:59:40, ran 600ms
  source    the agent's tool hook · host build-1
  session   sess-rb
  call id   toolu_5
  launch id 0f3a9c5e17d24b68a1b2c3d4e5f60718















                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ scroll  [ ] prev/next  Enter back  t theme  n notes                             ? help  q quit
```

### Tool scope: what the tag allows, and what the hook refused

When a tag signs a [tool scope](approvals.md#scope-and-deny-rules) the Agents tab shows it in the
detail of the agent, one line per matcher: what the owner allowed and denied. It is the owner's text,
read from the signed tag, shown after the signature verified.

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 ✓ 2 mine   ◇ 1 other   × 2 invalid   ! 2 untagged   ▚▚▚▚░░░▒▒████    sort verdict · search: "4243"
─ detail (Enter or Esc goes back) ──────────────────────────────────────────────────────────── 1/1 ─
  verdict   ✓ mine  a tag of your key holds (verified)
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  owner     Platform team · agent release-bot · for release automation
  scope     tools: deny WebFetch
            paths: deny ~/.ssh/*, */.env
            hosts: allow *.example.com
            outside_workspace: forbidden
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

On the Activity tab a call whose paths match a credential class of the [sensitive path list](../catalog/README.md#the-sensitive-path-catalog) (a shell command that names an SSH key, a file tool aimed at cloud credentials) has a `!` before its summary, the title counts them (`1 secret access`) and its detail has a `secret` line with the class ids; it says what the call names, not that the file was read ([audit](audit.md#secret-access)).

On the Activity tab a call that the hook refused for being outside the scope (or for a deny rule of the
hook policy) has the result `denied`, and a call that ran in report mode but would have been refused
has the result `would deny`; the summary line counts both. The detail of a call says which matcher
failed (`paths.deny`), whose scope it is (the tag, a receipt, or a rule of the hook policy) and the
value, redacted and cut.

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 3 tool calls   1 refused   1 would be refused                                     hook 3 · 2 files
  TIME         SRC    AGENT        TOOL      CLASS   WHAT          RESULT        TOOK
▶ 11:59:50     hook   release-bot  Bash      shell   cat           running          –
  11:59:40     hook   release-bot  WebFetch  web     evil.example  would deny   500ms
  11:59:30     hook   release-bot  Bash      shell   cat           × denied         –









─ detail ───────────────────────────────────────────────────────────────────────────────────── 1/3 ─
  call      Bash · class shell · summary cat
  result    running
  decision  allow · event PreToolUse
  scope     part of the command could not be read · shell.cannot-tell · by tag · parameter
            expansion
  agent     ✓ mine  release-bot · owner Platform team · pid 4243
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  time      2026-12-05 11:59:50
  source    the agent's tool hook · host build-1
  session   sess-rb
  call id   toolu_s3

                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  f filter  / search  Tab pending  p pause  r refresh       ? help  q quit
```

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 3 tool calls   1 refused   1 would be refused                                     hook 3 · 2 files
─ detail (Enter or Esc goes back) ──────────────────────────────────────────────────────────── 3/3 ─
  call      Bash · class shell · summary cat
  result    denied
  decision  denied:scope · event PreToolUse
  scope     refused by the tool scope · paths.deny · by tag · /home/builder/.ssh/id_ed25519 matches
            the deny entry "~/.ssh/*"
  agent     ✓ mine  release-bot · owner Platform team · pid 4243
  tag       agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
  time      2026-12-05 11:59:30
  source    the agent's tool hook · host build-1
  session   sess-rb
  call id   toolu_s1














                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ scroll  [ ] prev/next  Enter back  t theme  n notes                             ? help  q quit
```

What it reads, and what it does not:

- **The action log**, `actions.jsonl` next to the launch log (or `$AGENT_TAG_ACTION_LOG`, or each
  `--action-log FILE`), which `agent-tag hook` appends to. The tab follows the file: each refresh
  reads only what was appended, and starts again when the file is rotated.
- **OpenTelemetry files**, with `--otel-log FILE` (repeatable): the OTLP JSON logs file of an agent
  that exports its tool events (Claude Code, Codex), the file exporter's format, one export request
  per line. Nothing is written to the action log; `agent-tag audit import otel:FILE` does that.
  The same call in a hook record and an OpenTelemetry record, with the same session and call id
  (Claude Code gives its hooks and its export the same `tool_use_id`), is one row marked `both`.
- A call whose before-record has no after-record yet is `running` for two minutes, then
  `no result`: some agents run no after-hook for a call that was refused, cancelled or that failed.
- The records hold no arguments, and neither does the tab: a digest and the size of the arguments
  at most. The prompt text an agent exports is never read.
- The tab keeps the last 3000 calls. A record is a claim of the endpoint: the tab shows what an
  agent's hook or export said, not what it did around them ([limits](audit.md#limits)).

## Small terminals

The title bar, the table, the overlays and the footer are built from the narrowest terminal that works
(40 columns by 6 rows) up, and each gives way in a fixed order, so that what tells you whether a machine is
in order is the last thing to go.

| What | In order, the first to go first |
| --- | --- |
| Title bar | the device name (cut, then left out), the tab names (`Activity timeline` to `Activity`, `Launch log` to `Log`, the padding, then all but the active tab's name, then only digits; the Approvals count stays), the sentence of the posture (short form, then symbol and count) |
| Agents table | the tag (the detail pane has it), the purpose, the owner; the agent name keeps 14 columns and the owner 10 before another column goes, and shrinks to 8 only when nothing else is left |
| Summary line | the verdict words (symbols and counts stay) |
| Status line | `every 3s`, then the time of the scan; the count of notes stays |
| Footer | theme, pause, refresh, the other tab, sort, filter, search, Enter; never `?` and `q` |
| Help | the keys with the lowest rank (themes, the gateway keys, the speed of the refresh); the legend of the verdicts moves to the top; the box is as wide as its longest line |
| Notes | the notes that do not fit; the bottom edge says how many (`… 964 more`) |

At 80x24, the size of a terminal window, the name of every agent shows whole (up to 14 columns) and the
posture is on the first row:

```text
 agent-tag top  on build-1  │ × 3/7 accounted for          1 Agents   2  3  4:3
 ✓ 2 mine   ◇ 1 other   × 2 invalid   ! 2 untagged   ▚▚▚░░░▒███    sort verdict
  VERDICT▾    AGENT        OWNER          PURPOSE / REASON         PID   UPTIME
▶ × invalid   release-bot  Platform team  Not a genuine laun…     5002   14m00s
  × invalid   evil         Platform team  Wrong program           6002    3h00m
  ! untagged  Claude Code  –              –                       7001    1d02h
  ! untagged  Aider        –              –                       7420      48s
  ◇ other     audit-bot    Acme Security  dependency audit        6001    5m07s
  ✓ mine      release-bot  Platform team  release automation      4243    2h14m
  ✓ mine      review-bot   Platform team  pull request review     5120   31m00s


─ detail ───────────────────────────────────────────────────────────────── 1/7 ─
  verdict   × invalid  it claims a tag, and the claim does not hold
            (claim-invalid)
  why       Not a genuine launcher (launcher-not-genuine): the launcher
            /tmp/x/agent-tag (sha256
            ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000)
            is not a known agent-tag build
  atlas     AML.T0074 Masquerading
  mitigate  AML.M0013 Code Signing; AML.M0014 Verify AI Artifacts
            … 11 more lines: Enter shows all
                                        n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  s sort  f filter  / search  Tab log   ? help  q quit
```

At 60x20, the size of a split pane:

```text
 agent-tag top  × 3/7 accounted for    1 Agents   2  3  4:3
 ✓ 2 mine   ◇ 1 other   × 2 invalid   ! 2 untagged
  VERDICT▾    AGENT        OWNER              PID   UPTIME
▶ × invalid   release-bot  Platform team     5002   14m00s
  × invalid   evil         Platform team     6002    3h00m
  ! untagged  Claude Code  –                 7001    1d02h
  ! untagged  Aider        –                 7420      48s
  ◇ other     audit-bot    Acme Security     6001    5m07s
  ✓ mine      release-bot  Platform team     4243    2h14m
  ✓ mine      review-bot   Platform team     5120   31m00s
─ detail ───────────────────────────────────────────── 1/7 ─
  verdict   × invalid  it claims a tag, and the claim does
            not hold (claim-invalid)
  why       Not a genuine launcher (launcher-not-genuine):
            the launcher /tmp/x/agent-tag (sha256
            ffff0000ffff0000ffff0000ffff0000ffff0000ffff000
            0ffff0000ffff0000) is not a known agent-tag
            … 18 more lines: Enter shows all
                    n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  / search          ? help  q quit
```

At 40x10, the least that works:

```text
 agent-tag top  × 3/7        1  2 3 4:3
 ✓ 2   ◇ 1   × 2   ! 2     sort verdict
  VERDICT▾    AGENT         PID   UPTIME
▶ × invalid   release…     5002   14m00s
  × invalid   evil         6002    3h00m
  ! untagged  Claude …     7001    1d02h
  ! untagged  Aider        7420      48s
  ◇ other     audit-b…     6001    5m07s
           n: 1 note · scanned 12:00:00
 ↑↓ select              ? help  q quit
```

The help of a small screen leads with the legend of the verdicts, keeps `q quit`, and says how many keys
it left out:

```text
 agent-tag top  × 3/7 accounted for    1 Agents   2  3  4:3
 ┌─ agent-tag top: keys ──────────────────────────────────┐
 │ Verdicts                                               │
▶│ ✓ mine        a tag of your key holds                  │
 │ ○ verified    a tag of a key you trust holds           │
 │ ◇ other       a tag of another trusted owner holds     │
 │ × invalid     it claims a tag, and the claim does not… │
 │ ! untagged    a known agent with no agent-tag launcher │
 │ Move                                                   │
 │ ↑ ↓  j k      select a row; PgUp PgDn page             │
─│ Enter  d      full detail of the row                   │─
 │ Find                                                   │
 │ f             filter the rows                          │
 │ /             search; Esc clears it                    │
 │ Screen                                                 │
 │ q             quit                                     │
 ├────────────────────────────────────────────────────────┤
 │ any key closes, q quits                                │
 └─ … 7 more keys on a taller screen ─────────────────────┘
 ↑↓ select  Enter detail  / search          ? help  q quit
```

Below 40 columns or 6 rows the screen says so, and fits the message to the width:

```text
terminal too small:
24x6, 40x6 needed
```

In a theme that highlights the selected row with reverse video (`ansi`, `contrast`, `mono`) the row is one bar and
the verdict is the one colored cell on it; the other themes shade the row and keep every color.

## Keys

Press `?` in the interface for this list. On a terminal 120 columns wide or more it shows in two
columns; any key closes it.

| Key | What it does |
| --- | --- |
| `↑` `↓` `j` `k` | Select a row. `PgUp` `PgDn` page, `Home` and `End` (or `G`) jump. |
| `Tab` `Shift-Tab` `1` `2` `3` `4` | Switch between the Agents, the Launch log (the Gateway on the gateway view), the Activity timeline and the Approvals tab. A terminal narrower than about 110 columns writes "Activity" for the third, and "Log" for the second, to leave the title and the posture their room. |
| `Enter` `d` | Show the detail of the selected row full screen; `↑` `↓` scroll it, `[` `]` step to the previous and next row, `Esc` or `Enter` goes back. |
| `s` `S` | Sort the agents by the next column (verdict, agent, owner, pid, uptime), or reverse the order. |
| `f` | Filter by verdict (all, mine, other, invalid, untagged); on the Launch log tab by kind (all, launch, watch, refused); on the Activity tab by tool class (all, shell, file, mcp, web, other, prompt, failed, denied). |
| `/` | Search: rows narrow as you type, every word must match (agent, owner, purpose, tag id, pid, reason, verdict, account, image). `Enter` keeps the search, `Esc` clears it. Plain `Esc` also clears the filter. |
| `g` | On the Launch log tab with `--gateway-log`: switch between the launch log and the gateway view. |
| `u` | In the gateway view: switch between the launches and the quota use and refusals by rule. |
| `p` `r` | Pause the automatic refresh, or resume it; refresh now. |
| `+` `-` | Refresh faster or slower (1s, 2s, 3s, 5s, 10s, 30s, 1m). |
| `t` | Next color theme. |
| `n` | Show the notes of the last scan. |
| `Ctrl-L` | Redraw the screen. |
| `?` | Help. |
| `q` `Ctrl-C` | Quit. A `SIGTERM` or a closed terminal also quits and restores the terminal. |

```text
 agent-tag top  × 3/7 accounted for           1 Agents   2 Launch log   3 Activity   4 Approvals 3
 ✓ 2 mine   ◇ 1 other   × 2 invalid   ! 2 untagged   ▚▚▚▚▚▚▚░░░░░░░▒▒▒███████          sort verdict
  VERDICT▾   ┌─ agent-tag top: keys ──────────────────────────────────────────────────┐ID   UPTIME
▶ × invalid  │ Move                                                                   │02   14m00s
  × invalid  │ ↑ ↓  j k      select a row; PgUp PgDn page, Home End jump              │02    3h00m
  ! untagged │ Tab  1 2 3 4  Agents, Launch log, Activity timeline and Approvals tabs │01    1d02h
  ! untagged │ Enter  d      full detail of the selected row; [ ] step through rows   │20      48s
  ◇ other    │ Find                                                                   │01    5m07s
  ✓ mine     │ s  S          sort the agents by the next column; reverse it           │43    2h14m
  ✓ mine     │ f             filter by verdict, kind, tool class or state             │20   31m00s
             │ /             search; Esc clears the search and the filter             │
             │ g  u          Log tab: gateway view; u: quota use and refusals         │
             │ Screen                                                                 │
             │ p  r          pause the refresh; refresh now                           │
             │ +  -          refresh faster or slower                                 │
─ detail ────│ t             next color theme (NO_COLOR picks mono)                   │─────── 1/7 ─
  verdict   ×│ n             notes of the last scan; Ctrl-L redraws                   │
  why       N│ q             quit                                                     │g (sha256
            f│ Verdicts                                                               │known
            a│ ✓ mine        a tag of your key holds                                  │
  atlas     A│ ○ verified    a tag of a key you trust holds                           │
  mitigate  A│ ◇ other       a tag of another trusted owner holds                     │
  owasp     A│ × invalid     it claims a tag, and the claim does not hold             │ies;
            L│ ! untagged    a known agent with no agent-tag launcher                 │
  tag       a├────────────────────────────────────────────────────────────────────────┤
  owner     P│ any key closes, q quits · line 2 draws the fleet, worst first          │
  process   c└────────────────────────────────────────────────────────────────────────┘r (1001)
            … 3 more lines: Enter shows all
                                                            n: 1 note · scanned 12:00:00 · every 3s
 ↑↓ select  Enter detail  s sort  f filter  / search  Tab log  p pause  r refresh   ? help  q quit
```

## Colors

`top` draws the five verdicts as the dashboard and the report do: the same word, glyph and hue, from one
table (`internal/ui/tokens.go`, see [the dashboard](dashboard.md#the-verdict-language)). Every theme
gives each verdict its own fill in the fleet bar as well, so the bar reads with the colors stripped.

<!-- ui:begin colours -->
| Verdict | Glyph | Color | Mark in light and dark | In `top`: color, bar fill, ASCII | What it says |
| --- | --- | --- | --- | --- | --- |
| Claim invalid | `×` | red | `#d12f2f` `#ef6b6b` | red, `▚`, `x` `x` | Claims a tag it has no right to |
| Untagged | `!` | amber | `#b86e00` `#f0a92e` | yellow, `░`, `!` `.` | A known agent that runs with no tag |
| Other owner | `◇` | violet | `#6552d0` `#8f82f0` | magenta, `▒`, `~` `=` | A valid tag of another trusted owner |
| Verified | `○` | teal | `#14788c` `#3bb6c9` | cyan, `▓`, `o` `-` | A valid tag of a key you trust |
| Mine | `✓` | green | `#178a49` `#3fc47a` | green, `█`, `+` `#` | A valid tag of your own key |

| Gateway decision | Color | Mark in light and dark |
| --- | --- | --- |
| Let through | green | `#178a49` `#3fc47a` |
| Refused | red, always hatched | `#d12f2f` `#ef6b6b` |
| Error | amber | `#b86e00` `#f0a92e` |
| Would refuse | violet | `#6552d0` `#8f82f0` |
<!-- ui:end colours -->

The default theme, `ansi`, uses your terminal's own sixteen colors, so it follows your palette,
light or dark. `--theme` picks another one, and `t` cycles through them while the view runs:

| Theme | For |
| --- | --- |
| `ansi` | The default: the terminal's palette. Green mine, cyan verified, magenta other, bold red invalid, yellow untagged. |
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
host): `+ o ~ x !` for mine, verified, other, invalid and untagged, `-` and `|` for lines. `--charset unicode` or `ascii`
forces one.

## The plain table

Without a terminal, or with `--once`, `top` prints what the Agents tab shows, once, with no escape
sequences, and the notes on stderr:

```text
7 agents on build-1: 2 mine, 1 other, 2 invalid, 2 untagged
3 requests waiting for an approval: agent-tag approve --list
VERDICT     AGENT        OWNER          PURPOSE / REASON        TAG                 PID   UPTIME
× invalid   release-bot  Platform team  Not a genuine launcher  agt2_56475aa7…     5002   14m00s
× invalid   evil         Platform team  Wrong program           agt2_56475aa7…     6002    3h00m
! untagged  Claude Code  –              –                       –                  7001    1d02h
! untagged  Aider        –              –                       –                  7420      48s
◇ other     audit-bot    Acme Security  dependency audit        agt2_660e45fd…     6001    5m07s
✓ mine      release-bot  Platform team  release automation      agt2_56475aa7…     4243    2h14m
✓ mine      review-bot   Platform team  pull request review     agt2_56475aa7…     5120   31m00s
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
| `--action-log FILE` | An action log for tab 3 (repeatable; default: `actions.jsonl` next to the launch log, or `$AGENT_TAG_ACTION_LOG`). |
| `--otel-log FILE` | An OTLP JSON logs file of an agent's OpenTelemetry export for tab 3 (repeatable). |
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
