# Fleet report

`agent-tag report` turns verdicts into a report you can open, print and send: one HTML page that
needs nothing else to display, and a Markdown version for a ticket or a chat message. It answers
the questions a person asks after a scan or a reconcile run: how many agents are there, which ones
are not mine, where, whose, since when, and what do I do about it.

```sh
agent-tag report --out fleet/
# 28 agents on 1 host: 22 verified, 0 other owner, 6 claim invalid, 0 untagged
# wrote fleet/report.html
# wrote fleet/report.md
# wrote fleet/report.json
```

Open `fleet/report.html` in any browser, or print it. Without files, `report` scans this machine
first ([Scan and watch](scan.md)), so the line above is the whole workflow on one laptop.

## What it looks like

The screenshots show a report of a synthetic fleet (75 agents on 5 hosts), taken in Chrome.

![The top of the report on a desktop: summary tiles, the verdict bar and the first agents that need attention](img/report-desktop.png)

![The timeline of launches on a desktop, stacked by verdict](img/report-desktop-timeline.png)

![The report on a 390 pixel phone: tiles, verdict bar and the first agent that needs attention](img/report-phone.png)

## Inputs

The report builds on verdicts that are already decided; it reads no telemetry and checks no
signatures itself. Give it files, any mix of:

| Input | Where it comes from | What it adds |
| --- | --- | --- |
| A reconcile report | `agent-tag scan --json`, `agent-tag reconcile --format json`, or `reconcile.json` in a `reconcile --out` directory | The agents and their verdicts. |
| The same, with model API usage | `reconcile --gateway-log <log> ...` ([Gateway](gateway.md#the-reconciler-join)) | Requests and rejections per launch, so per owner and per host, and the gateway findings (`unknown-launch`, `host-mismatch`, `no-gateway-traffic`). |
| The same, with tool calls | `reconcile --action-log <log> ...` ([Action audit](audit.md#reconcile-and-report)) or `reconcile --input otel:<file> ...` ([OpenTelemetry](opentelemetry.md)) | The tool calls of each launch (calls, failures, tools called, MCP servers, and whether the hook or the agent's OpenTelemetry export reported them), and the findings (`unknown-launch`, `tag-mismatch`, `host-mismatch`, `unaudited-session`). |
| The same, with cloud agents | `reconcile --input github-audit:<export> --input git:<repository> ...` ([Cloud agents](cloud-agents.md)) | The **Cloud agents** section: the sessions of agents that run on a vendor's servers with their verdicts, the repositories, the commits, the findings (`cloud-agent-untagged`, `cloud-agent-workflow-write`) and the entries of What to do. A report of cloud agents only has no agent processes. |
| The same, with network telemetry | `reconcile --input sysmon-net:<file> --input zeek:<file> ...` ([AI egress attribution](reconcile.md#ai-egress-attribution)) | The **Unattributed AI egress** section: per AI host, the processes, devices and accounts that reached it with no valid verdict behind them, the verified agents that went outside the `hosts` scope of their tag, the relay candidates, the AI endpoints reached with what was attributed, and entries in What to do. Shared hosts make no finding. |
| A gateway log | `agent-tag gateway --log <file>` | Requests by gateway verdict and per owner, without agents. A log alone gives a traffic-only report. |
| A scan with its configuration | `agent-tag scan --inventory --json` | The **Agent configuration** section, and an action. |
| An inventory | `agent-tag inventory --json` | The same, without the process verdicts. |

```sh
agent-tag scan --json > laptop.json
agent-tag reconcile --input defender:processes.csv --input launchlog:launches.jsonl \
    --gateway-log gateway.jsonl --format json > fleet.json
agent-tag report laptop.json fleet.json gateway.jsonl --out report/
```

The kind of each file is detected from its content. Several reconcile reports are merged: the same
process (host, process id and start time) counts once, with its worst verdict. A host is told by its
device id when the reports carry one (`agent-tag snapshot`, and EDR exports with host ids), so a host
that two reports name differently counts once and shows its other names; a directory among the
files stands for the newest report of each host in it. For history and a view of many hosts see
[Fleet view](fleet.md). `-` reads one
file from stdin, so `agent-tag scan --json | agent-tag report -` works.

## What is in it

The HTML page and the Markdown report have the same sections, in this order:

1. **Summary.** How many agents need a look out of how many, on how many hosts, with the four
   verdict counts: claim invalid, untagged, other owner, verified.
2. **Needs attention.** The untagged and foreign agents first: invalid claims (with the reason and
   the reconciler's explanation, and whether the claim names one of your keys), then untagged
   agents, then agents under another owner's valid tag. Each shows its host, start time, process,
   account, launch mode and tag id, and the MITRE ATLAS and OWASP ids of its reason and findings
   (small labelled codes; the name is the tooltip).
3. **What to do.** A numbered list written from the verdicts, most urgent first, each with the
   agents it covers and, where one exists, the command to run: revoke a stolen tag, vouch for a
   launcher build, pull a registry, tag an untagged agent, switch the gateway to `require`.
   When nothing is wrong it says so.
   **Threat frameworks.** Every MITRE ATLAS technique and mitigation and OWASP Agentic, LLM and NHI id
   of the report, in a group per list, each with its name and how many agents (and gateway and
   tool-call findings) carry it. The JSON report has them as `frameworks` and on each agent and
   finding. An id says what a result is evidence of, not that agent-tag covers the item:
   [threat model](threat-model.md).
4. **By owner** and **By host.** One row per owner and per host, with a bar of the verdict mix, the
   four counts and, when the gateway data names them, requests and rejections. Rows with invalid
   claims come first.
5. **Timeline of launches.** Agents started per bucket (a minute up to a week, chosen so that
   there are at most 36 bars; 16 on a phone), stacked by verdict, and the latest launches as a
   table.
6. **Model API traffic**, when there is gateway data: requests, forwards, rejections, requests
   without a launch id, bytes, gateway verdicts per owner and the findings.
7. **Tool calls**, when the reconcile report has an `actions` member: the calls, launches and
   failures, the tools called most often, the MCP servers called, a table of launches with the most
   calls first (with the verdict of each) and the findings. The arguments are never shown.
8. **Cloud agents**, when the reconcile report has a `cloud` member (it comes after By host): the sessions, repositories and commits with their verdicts and evidence, and the findings. A session is a row with the agent, the verdict (the reason under it), the repositories, who asked it, the session id and, under the row, what was found and the framework ids. On a phone each session is a card.
   **Unattributed AI egress**, when the reconcile report has an `egress` member (it comes after Cloud agents): one block per AI host with the findings that name it (the finding, the device, who made the traffic, its verdict, the number of events, and under the row what was found and the framework ids), then a table of the AI endpoints reached. A shared host has a badge and no finding.
   **Secret access and agent configuration**, when the reconcile report has a `files` member (it comes after the AI egress): the findings `agent-config-written` and `secret-access` with the writer or reader, the reason and the framework ids, and entries in What to do.
9. **Verified agents**, **Inputs** and **Input problems.**

![The Secret access and agent configuration section on a desktop: the findings with the process, the reason and the framework ids](img/report-files-1280-light.png)

![The same section on a 390 pixel phone in dark mode: one card per finding](img/report-files-390-dark.png)


A long table is cut at 200 rows; the counts above it always include everything.

![The Threat frameworks section on a desktop: the ids of the report in a group per framework](img/frameworks/report-fw-1280-light.png)

![The Threat frameworks section on a 390 pixel phone in dark mode](img/frameworks/report-fw-390-dark.png)

![The Cloud agents section on a desktop: six sessions with their verdicts, evidence and framework ids](img/report-cloud-1280-light.png)

![The Cloud agents section on a 390 pixel phone in dark mode: one card per session](img/report-cloud-390-dark.png)

![The Unattributed AI egress section on a desktop: findings per AI host with the process, its verdict and the framework ids](img/report-egress-1280-light.png)

![The Unattributed AI egress section on a 390 pixel phone in dark mode: one card per finding](img/report-egress-390-dark.png)

![The Tool calls section on a desktop: totals, the tools called most often and one row per launch with its verdict](img/report-tool-calls-1280-light.png)

![The Tool calls section on a 390 pixel phone in dark mode: one card per launch](img/report-tool-calls-390-dark.png)

## Agent timelines

When the report has tool calls or gateway requests joined to launches (`reconcile --action-log`,
`--gateway-log`), the HTML report draws the **timeline of its top six agents** as static SVG (no
script, light and dark, printable): the agents that need a look first, then the newest. One lane for
the launch, one for the span of its tool calls and one for its gateway requests, on a shared time
axis, with the counts written into the bars and refusals and failures marked at the end of the bar.
A lane the input has nothing for says `not recorded` and names the flag. Every drawing is followed
by the same facts as a sentence, the Markdown report has them as a list and the JSON report as a
`timelines` member. The report only has the totals the reconciler joined, so a bar is a span with a
count; [the dashboard](dashboard.md#agent-timeline) shows each event of a launch.

![The agent timelines on a desktop in dark mode: lane names, axis times and bar labels in the dark scheme's own colors](img/report-v83-1280-dark-timelines.png)

Each timeline is drawn twice, and the style sheet shows one: a wide drawing (720 units across) for a
desktop and a narrow one (250 units across) for a phone, where each lane is its name, its bar and its
label under the bar. One drawing scaled down to a phone would shrink its 12 px text to 7 px; the narrow
one keeps it above 11 px from a 320 pixel window up. A bar's label goes inside the bar when it fits, to
its right, or to its left when it ends near the edge of the plot; when it fits in none of them the
label is the count alone (`123 calls`) and the whole text is its tooltip and the sentence under the
drawing. The text is the muted color of the page in the dark scheme too; a test (`contrast_test.go`)
computes the contrast of every text and bar color of the report in the light, dark and print schemes.

![The same timelines on a 390 pixel phone in dark mode](img/report-v83-390-dark-timelines.png)

## The HTML file

The page is one file, built to stay that way:

- Inline CSS and inline SVG charts. No script, no font, no image and no link to another site. A
  `Content-Security-Policy` in the page (`default-src 'none'`) makes the browser enforce that, so a
  process name taken from telemetry cannot make the report load anything.
- Every value that came from telemetry is escaped, and bidirectional text controls are removed.
- It follows the reader's light or dark setting, works from 320 pixels up (tables turn into rows on
  a phone, the timeline into fewer wider bars) and has a print stylesheet: white paper, colors
  kept, cards, findings and rows not split across pages, the navigation hidden, and the light colors
  on white paper whatever the screen of the person who prints prefers (checked with Chrome's
  `--print-to-pdf`: no finding, card or row is cut by a page break).
- It names an input by its file name (`reconcile.json`, not `/home/you/telemetry/reconcile.json`), also
  in the input problems, so that the file can be sent around; the JSON report keeps the names as you
  gave them.
- Charts have text twins: every bar has a hover title, the summary counts are numbers, and the
  latest launches are a table.
- Colors are never the only signal: each verdict has a name next to its color.

### Agent configuration

When an input carries an inventory, the report has an **Agent configuration** section after the model
API traffic: per input, how many MCP servers, skills, hooks and rules files the agents have, how many
are not on a trusted allow-list, whether an allow-list was applied (and how many were ignored because
their key is not trusted), and a table of the findings: planted project hooks first (high), then the
artifacts that no allow-list approves. The *what to do* list gains "N hooks defined in a project
directory, on no allow-list" (urgent, with the invalid-claim actions) and "N agent configuration
artifacts not on an allow-list". `report.json` has them as `configuration`. The report only shows what
the scan found; the allow-list decisions were made when the inventory ran.

## Flags

| Flag | Meaning |
| --- | --- |
| `--out <dir>` | Write `report.html`, `report.md` and `report.json` into the directory. |
| `--html <file>`, `--md <file>` | Write one of them to a file; `-` is stdout. |
| `--format md\|html\|json`, `--json` | What to print on stdout when no file is named (default `md`). `--json` is `--format json` and, as on every command, also turns errors into JSON on stderr. The JSON has the numbers, agents, owners, hosts, timeline, traffic and actions of the other two, for scripts and dashboards. |
| `--otlp <file>` | Write the agents' verdicts and the tool-call findings as OpenTelemetry log records (OTLP JSON, one export request on one line, `-` is stdout) with `gen_ai.agent.id`, `gen_ai.agent.name` and `agent_tag.*` attributes ([OpenTelemetry](opentelemetry.md#out-verdicts-as-opentelemetry-log-records)). The records are timed at the report's generation time. |
| `--ocsf <file>`, `--cef <file>`, `--leef <file>` | Write the verdicts and findings as OCSF 1.10 events (JSON lines), CEF or LEEF 2.0 lines, timed at the report's generation time (`-` is stdout). See [SIEM event formats](siem-formats.md). |
| `--title <text>` | The title (default `Fleet report`). |
| `--generated-at <RFC 3339>` | The time shown as the generation time, for reproducible output. |
| `--fail` | Exit 1 when any agent is untagged, foreign or invalid, for a CI or cron job that should alert. |
| `--compare <earlier>` | An earlier scan, reconcile or snapshot file, or a directory of snapshots: adds the *What changed* section (new untagged agents, new foreign tags, tags that started failing, hosts that went silent, and what was resolved) to the HTML, Markdown and JSON report. See [Fleet view](fleet.md#the-same-diff-in-a-report). |
| `--me`, `--launcher`, `--catalog`, `--home` | Only when no file is given and the report scans this machine: the same flags as [`scan`](scan.md). |
| `--inventory`, `--project`, `--agent`, `--allow-list`, `--all-users`, `--path` | Only when the report scans this machine: also read the agents' MCP servers, skills, hooks and rules files and show what no trusted allow-list approves, as `scan --inventory` does ([Inventory](inventory.md)). |

When a report goes to stdout (`--md -`), the summary and file names go to stderr, so a pipe carries
only the report.

## Colors and glyphs

The report draws a verdict as the dashboard and `agent-tag top` do: the same word, glyph and color,
from one table (`internal/ui/tokens.go`, see [the dashboard](dashboard.md#the-verdict-language)).
The glyph stands before the word on a badge, a tile label and a legend swatch, so a printout in
black and white reads too. The report groups agents by the four verdicts of the reconciler, so an agent
of your own key is a *Verified* agent that carries a green `✓ mine` chip; `top` and the dashboard
show it as its own class.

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

## Reading the verdicts

A report shows the verdicts; it does not add trust to them. *Verified* means what it means in
[Reconcile](reconcile.md#verdicts), including its limit: it cannot tell a process from other code
that runs as the same account on the same device. Gateway findings are only as good as the
gateway logs: a launch the gateway never saw shows as `no-gateway-traffic`, not as an error.
