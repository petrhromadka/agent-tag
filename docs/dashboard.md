# Dashboard

`agent-tag dashboard` serves a read-only web page for the machine it runs on: which agents run
now and whose they claim to be, which tags and revocations this machine knows, what the launch log
recorded, and, from files you name, a reconcile report and a gateway log. It needs no server
software, no account and no network: one process, one URL.

```sh
agent-tag dashboard
# agent-tag dashboard dev on build-1
#
#   Open         http://127.0.0.1:41379/?token=tcu6y9n8YBGl2zehY1Z0Qg
#   State        /home/you/.config/agent-tag
#
# Read-only: it never changes a tag, a key or a process. Press Ctrl+C to stop.
```

Open the URL in a browser. The token in it is random (128 bits) and new for every start; the first
visit stores it in a cookie and redirects to a URL without it, so it does not stay in the address
bar, the history or a screenshot. `--open` opens the browser for you.

## Pages

| Page | What it shows | Source |
| --- | --- | --- |
| Overview | Fleet health at a glance: the posture, a map of every running agent, five counts, what needs attention, launches over 24 hours, the last reconcile report, the gateway and the tags | The pages below |
| Agents | Every agent running now with its verdict, the reason, the tag, the account, and the processes it started. Search, filter by verdict, sort, details | A live scan, as [`agent-tag scan`](scan.md) |
| Agent | One running agent: the verdict and why, the tag and owner, the process and image, the process tree and its launch log records | The same scan and the launch log |
| Agent timeline | One launch as a vertical timeline: the launch and its refusal, `watch`'s verdicts, every tool call (grouped, collapsible), the MCP servers and skills it was configured with and what drifted, gateway requests per minute with refusals, the processes it started, enforcement. Filters, an activity chart, and for every source that has nothing, the command that records it | The launch log, the [action log](audit.md), the gateway log, the [inventory](inventory.md) baseline and the live scan |
| Tags | The tags in your store and in pulled registries with their status on this machine, and the revoked tag ids | As `list --tags` and `list --revoked` |
| Launch log | Every launch, refusal (one the [configuration gate](inventory.md#the-launch-gate) refused has the reason `config`) and attach the launchers recorded, and what `watch` saw | The launch log (`launches.jsonl`) |
| Reconcile | A report written by [`agent-tag reconcile`](reconcile.md), with the agents, findings, inputs and gateway usage | `--report <file>` |
| Gateway | A log written by [`agent-tag gateway --log`](gateway.md): requests by decision and verdict, per launch | `--gateway-log <file>` |
| Fleet | Totals over many hosts, the hosts to look at first, untagged agents that show up on many hosts, hosts that went quiet, verdicts per day, since yesterday, and the sessions and repositories of [cloud agents](cloud-agents.md) when a report has them | `--fleet <dir>`, see [Fleet view](fleet.md) |
| Hosts | One row per host (told by its device id, so a renamed host is one): last report, status, verdict mix, 14 days; a page per host | `--fleet <dir>` |
| Changes | What changed between two moments: new untagged agents, new foreign tags, tags that started failing, hosts that went silent | `--fleet <dir>` |
| Approvals | The tool calls and gateway routes a `require_approval` rule holds, with the command that approves each as text, and the approvals in force. Read-only: it approves nothing | The approvals directory, `--approvals <dir>`, see [Human approvals](approvals.md) |

![The overview in light and dark](img/dashboard/overview-desktop-light.png)

What each page adds beyond the table:

- **Overview** leads with one sentence ("28 agents have no tag", "All 12 agents accounted for") and the
  action that follows from it, over the **agent map**: one square per running agent in the colour
  and glyph of its verdict (on a big fleet the alerting verdicts keep a hatched or dotted pattern),
  each a link to the agent's page, with a legend that links into the filtered lists. A strip of five
  counts follows (tagged, untagged, foreign, invalid claims, revoked tags), then what needs attention
  in order of severity next to the launches of the last 24 hours as a bar chart with refusals in
  red, and three cards: the last reconcile report and the gateway log (or, when the dashboard was
  started without them, the commands that add them) and tag health with the tags that expire within
  14 days.
- **Agent** (`#/agent?k=<device>|<pid>|<start>`) is the page of one running agent: the verdict
  explained, the tag and owner, the process with its image and hash, the processes it started and
  the launch log records of its launch, with copy buttons. Open it from the agent map, the attention
  list, the search palette, a row's details or `o` on a row; Backspace goes back to the list. The
  identities the tag links (SPIFFE ID, Entra agent id) show with a state badge: *verified* (the
  launcher checked an identity token at launch, `run --identity-token`), *claimed* (the tag names it,
  nothing checked) or *mismatch* (a token named another identity). The badge is the launcher's own
  record, see [limits](limits.md#foreign-identity-tokens).

  ![An agent page with a verified SPIFFE ID and a claimed Entra agent id](img/identity/agent-page-1280-light.png)
- **Agent timeline** (`#/agent/<launch id>`) is the whole story of one launch, see
  [Agent timeline](#agent-timeline) below. Open it from an agent's page ("Activity timeline"), from
  a launch in the Launch log, or from a launch of the Gateway page.
- **Agents** searches name, pid, tag, owner, reason and account; filters by verdict; sorts; groups by
  verdict, owner or agent product; explains each reason code in plain words in the detail view, with
  the MITRE ATLAS and OWASP ids of the reason and findings and their names (from `/api/frameworks`;
  [threat model](threat-model.md)); shows
  the processes an agent started as a tree; marks agents that appeared, changed verdict or are gone since
  the last scan; and stays fast with thousands of rows. Filters live in the URL hash
  (`#/agents?cat=untagged&q=claude`), so a view can be bookmarked or linked from another page.
  Keys: `/` search, `j` `k` or the arrow keys between rows, Enter opens a row, `o` opens its page.

  ![The detail view of an agent whose claim does not hold, with its threat frameworks](img/frameworks/dash-1280-light.png)
- **Tags** shows each tag's status with an issue-to-expiry bar, joins revocations to their tags with the
  reason, filters by status, owner, key and source, and shows the command to renew or revoke as text
  (the dashboard itself never changes anything).
- **Launch log** joins each `start` and `stop` into one launch with its exit code and duration, marks
  refused launches with the reason, groups by day under an activity strip, and loads more history on
  request. `watch` events are behind a toggle.
- **Reconcile** leads with findings grouped by reason, each with what it means, flags agents that claim
  your own key, breaks the report down per device and shows the gateway usage it joined. When the report has
  network telemetry ([AI egress attribution](reconcile.md#ai-egress-attribution)), the findings include
  `egress-unattributed`, `egress-outside-scope` and `relay-candidate`, and an **Unattributed AI egress** card lists them per AI host.

  ![The Unattributed AI egress card of the Reconcile page on a desktop in dark mode](img/dashboard-egress-card-1280-dark.png)
- **Gateway** adds up the log (let through, refused, errors, bytes, tokens), shows requests over time
  with refusals hatched so they do not rely on colour, and filters requests by decision, verdict, reason
  and agent. "Refusals by rule" counts what the gateway refused by its `Agent-Tag-Deny-Reason` and the
  policy or quota rule that decided (and, in observe mode, what it would have refused); a press filters
  the requests. "Quota use" shows, for each quota rule and tag, the requests left in the bucket, the
  tokens of the UTC day against the budget, the tokens read from the responses and the requests refused.
  The request detail has the quota and token fields. See [Quotas](gateway.md#quotas).

**Search and keys.** Ctrl+K (Command+K on a Mac) or the search button in the navigation opens a
palette that finds pages, running agents (by name, pid, tag, owner, product or verdict) and tags,
and pauses or resumes live updates. `?` lists every shortcut, the global ones and those of the
current page: `1` to `9` go to a page in the order of the navigation, `p` pauses, `/` searches the
page (or opens the palette on a page without a search box). The navigation shows counts next to
the pages: agents to look at (amber, or red when a claim fails or a tag lapsed since the launch), the
tags (amber when one expires within 14 days), the report's findings and the gateway's refusals.

The live pages refresh every 5 seconds while the tab is visible; the live status at the foot of the
navigation (on top on a phone) says how fresh the data is, or that the dashboard is offline and
retrying, and pressing it pauses or resumes the updates. When the server stops answering, the page
keeps the last data it had, dims it, and every relative time says "as of" the time of that last
answer instead of passing for fresh ("scanned just now" becomes "scanned as of 10:34:12 AM"); it
draws itself again when the server is back. A time more than 5 minutes ahead of the clock reads
"clock ahead (7 h)" instead of "in 7h", and the Gateway and Overview pages count the requests of a
log that are dated ahead. A field that was never set (a fleet directory without reports has no
newest report) is shown as missing, never as a date. The Reconcile and Gateway pages read their file again when it changes, so you can re-run
`reconcile --out` or let the gateway keep logging and reload.

```sh
agent-tag reconcile --input defender:export.json --format json > reconcile.json
agent-tag dashboard --report reconcile.json --gateway-log gateway.jsonl
```

The verdicts are the ones of [scan](scan.md) and [reconcile](reconcile.md), with the machine's own
trust: your keys or the machine policy's, pulled registries, your revocation lists. `Mine` is a
valid tag of your own key; `Verified` a valid tag of another key you trust; `Other owner` a valid tag
of a trusted owner that is not you; `Claim invalid` a claim that does not hold (the reason says
which check failed); `Untagged` a known agent that runs with no tag. Like scan, run it as root or
administrator to see other accounts' agents.

## Agent timeline

`#/agent/<launch id>` joins what the logs on this machine say about one launch, ordered by time.
The launch id is the key every log shares (the launch log, the [action log](audit.md) of
`agent-tag hook`, the gateway log), so the page needs no input beyond the files the dashboard
already reads.

![An agent's activity timeline: the card, an activity chart, the sources, and the events](img/timeline/timeline-desktop-light.png)

**What is on it**

| Kind | Where it comes from | What a row says |
| --- | --- | --- |
| Launch | The launch log: `start`, `stop`, `refused`, `attach` | That it started and with what command, that it stopped and the exit code, or that it was refused and why |
| Verdicts | `agent-start`, `agent-change` and `agent-stop` records of [`watch`](scan.md) | The verdict when watch first saw it and each time it changed (a revocation turns *Mine* into *Claim invalid* on the timeline), with the reason |
| Tool calls | The action log. A `pre` and a `post` record of one call are one row | The tool, what it was aimed at (the program, the file, the host, `server/tool`), the decision, whether it failed, how long it took. Runs of four or more calls are one collapsible group, which says how many were refused or failed or named a credential path (`Secret access`, with the class ids in the details) |
| Configuration | The baseline of [`inventory baseline`](inventory.md), compared with the files on this machine now | What the agent was configured with (MCP servers, skills, hooks, rules files, with their hashes), and each artifact that is new, changed or removed since |
| Gateway | The gateway log (`--gateway-log`) | One row per minute: requests, forwarded, refused, errors, what would be refused in observe mode, and the reasons |
| Processes | The live scan, while the agent runs | The agent process and each process it started, with pid and depth |
| Enforcement | `enforced` records of [`watch --enforce`](scan.md#enforce-revocation-that-reaches-running-agents) | What the enforcer did about a tag that no longer holds, and the outcome |

![The activity timeline of a launch with three tool calls marked Secret access, on a desktop in dark mode](img/dashboard-secret-access-1280-dark.png)

![The same timeline on a 390 pixel phone in light mode](img/dashboard-secret-access-390-light.png)

The header is the **agent card**: owner, purpose, agent and product, tag (a link to the Tags page),
launch mode, account, host, command, gateway and exit code, from the launch log and the tag, and the
sub-agent and the delegation receipts of a launch that ran under [receipts](receipts.md). Above the
list, an **activity chart** puts tool calls and gateway requests per slot on one time axis, with
refusals and failures hatched and red, and the launch, the verdicts, enforcement and configuration
as marks; the band behind it shows which rows are in view, and a press on the chart jumps to that
time. It repeats what the list says; the list is the way in for the keyboard and screen readers.

**Sources that are not recorded.** A source with nothing for this launch is not left as empty
space. A strip under the chart lists all seven with a word for each ("140", "not recorded"), and
a press on one that is missing (it has an arrow) opens a box under the strip that says why and gives
the command that records it, ready to copy. The boxes are closed until asked for, so the events start
high on the page (with three or more sources missing, the first event is above the fold of a 1,280x900
window); the commands are:
`agent-tag integrate <agent> --tag <tag id> --managed --audit` for tool calls,
`agent-tag dashboard --gateway-log gateway.jsonl` for the gateway, `agent-tag inventory baseline`
for the configuration, `agent-tag watch` for verdicts and `agent-tag watch --enforce=report` for
enforcement. The tag id and the agent kind in the command are the launch's own.

![A launch with only the launch log: every other source says what is missing and how to record it](img/timeline/missing-desktop-light.png)

**Tool scope.** The agent's page and the Tags page show the [tool scope](approvals.md#scope-and-deny-rules) the tag
signs, one line per matcher with what it allows and denies. On the timeline a call that the hook refused for being
outside the scope is marked *Outside scope* (a deny rule: *Denied by rule*), and the details name the matcher, whose
scope it is and the value; in report mode a call that would be refused is marked *Would be refused* and counts for
*Needs a look*.

![The agent card with its tool scope, light](img/scope/scope-card-desktop-light.png)
![The refused calls on the timeline, with the matcher in the details, dark](img/scope/scope-list-desktop-dark.png)

**Filters.** The kind chips (with their counts) show only the kinds you press, *Needs a look* keeps
what was refused, failed, changed, new or enforced, and the search box takes words that every
matching event must contain (a tool, a target, a reason, an MCP server, a pid). Filters are in the
address (`#/agent/<id>?kinds=tool,gateway&q=npm&attn=1`), so a view can be linked. The
page links back to the Agents page and to the launch in the Launch log, and to the running agent's
own page when it runs.

**Keyboard.** The list is a tree: Tab moves to it, then Up and Down, Home and End, PageUp and
PageDown move between rows, Right opens a group and Left closes it (or goes to its group), Enter
opens or closes a group, and the details beside the list follow the row. `/` searches, Backspace
goes back to the Agents page. Screen readers get `tree`, `treeitem` with levels, positions and
`aria-expanded`, and every refusal and failure has a word as well as a colour.

**Ten thousand events.** The list is windowed: the rows in view and a few around them are in the
page, every row has the same height, so a launch with 10,000 calls costs what one with 30 does
(about 25 rows in the page, the model builds its rows in milliseconds). The server reads each log
once per change (by size and modification time) and filters by launch id before it parses, keeps at
most the newest 20,000 tool calls and 20,000 gateway minutes of a launch (the page says what was
cut) and answers a second request from its cache or with a 304.

**Hostile text.** The tool, the target, the command and the reasons come from logs that an agent's
own hooks write, so they are treated as text everywhere: the server drops control and
bidirectional characters and cuts each field, and the page only ever puts text into the page
(`textContent`), never markup.

The same timeline is in the [fleet report](report.md#agent-timelines) for its top agents, as
static SVG.

### Approvals on the timeline, and the Respond card

A tool call that a `require_approval` rule held is not "Denied" here: the action record's word for it is `deny`, but
the row says what became of the request in the approvals directory ([Human approvals](approvals.md)), read again on every
request:

| Row | Meaning |
| --- | --- |
| Waiting for a person | The hook refuses the call, again on every retry, until a person runs `agent-tag approve` |
| Approved until 14:02 | A valid approval is in force; the details say whether it is for one use and which approver key signed |
| Expired, Used | It was approved, and the approval ended or its one use is spent |
| Would wait for a person | The policy is in report mode: the call ran, and in enforce mode it would be held |
| Held | A rule held it and its request has left the directory (a request nobody answers leaves it after a day) |

"Denied by rule", "Outside scope", "Denied by PDP" remain for a deny rule, the tool scope and the AuthZEN policy decision
point. The details of a gated call have the request id, the rule and its message, the whole call as `agent-tag approve`
prints it (secret-looking values replaced) and, while it waits, the approve command as text, and a link to
`#/approvals?r=<request id>`, which opens the Approvals page with that row focused. Each row there shows the agent
name and owner of the tag, and links back to the timeline of its launch.

The page of an agent that is not yours and not verified has a **Respond** card with commands to copy: record that it
was found and stop it (`agent-tag respond --wazuh`, fed the same JSON line Wazuh's active response sends, built from the
scan so that it acts only on this very process, [Wazuh active response](connectors/wazuh.md#active-response)), and revoke
its tag. The dashboard runs none of them. The threat framework ids on the page link to MITRE ATLAS and to the OWASP lists.

## Enforcement state

An agent whose tag no longer holds while it runs (revoked or expired after the launch, or a binding that
does not match) carries an `enforce` member in `/api/scan` and a state badge in the Agents table, the
detail view and the Overview, whatever its verdict was at the launch: `Not enforced` (no watch has acted
on it), `Reported`, `Stopped`, `Killed`, `Not permitted` (another account's agent, no privileges) or
`Still running`, with the reason (`Revoked since the launch`). The Overview then leads with
"2 agents run on a tag that no longer holds", does not count them as accounted for, and rings their
squares on the agent map (`Tag lapsed` in the legend). The `enforced`
records of [`watch --enforce`](scan.md#enforce-revocation-that-reaches-running-agents) are rows of
the Launch log, with the outcome and what it means; the status chip *Enforced* filters them. The
dashboard only shows this: it never stops a process.

```json
{"pid": 4243, "verdict": "verified", "lapse": "revoked", "lapse_at": "2026-12-06T10:00:01Z",
 "enforce": {"reason": "revoked", "action": "report", "outcome": "reported", "time": "2026-12-06T10:00:05Z",
             "detail": "the tag was revoked at 2026-12-06T10:00:01Z, while the agent runs; report mode: the agent was not stopped"}}
```

`action` and `outcome` are absent until a watch has acted. Reasons are `revoked`, `expired`,
`not-yet-valid` and `binding-mismatch:<kind>`.

![The Agents page: a revoked agent that watch reported](img/enforce/agents-enforce-light.png)
![The Launch log with the enforced records](img/enforce/launches-enforce-light.png)
![On a phone, dark](img/enforce/agents-enforce-phone-dark.png)

## Flags

| Flag | Meaning |
| --- | --- |
| `--listen ADDR` | Address to listen on, default `127.0.0.1:0` (a free port). Only loopback addresses are accepted without `--allow-remote` |
| `--allow-remote` | Accept a `--listen` address that is not on the loopback interface. Needs `--token-file` |
| `--token-file FILE` | Use the token in this file instead of a random one: 22 or more characters of letters, digits and `- _ . ~`, and not readable by other accounts (mode `0600`). Gives a stable URL you can bookmark |
| `--report FILE` | A reconcile report (JSON) for the Reconcile page |
| `--gateway-log FILE` | A gateway log (JSON lines) for the Gateway page |
| `--fleet DIR` | A directory of reports that hosts drop (`agent-tag snapshot`, scan and reconcile JSON, gateway logs) for the Fleet, Hosts and Changes pages; read again when it changes |
| `--approvals DIR` | The approvals directory for the Approvals page (default `$AGENT_TAG_APPROVALS`, or `approvals/` next to the action log) |
| `--stale-after DUR` | With `--fleet`: a host that has not reported for this long is silent, and late after half of it (default 48h, at least 1h) |
| `--open` | Open the URL in the default browser (loopback only) |
| `--me`, `--launcher`, `--catalog`, `--home` | As for [`scan`](scan.md) |

## What protects it

The dashboard shows what runs on a machine, so it is built to be unreachable by anything but you:

- **Loopback only.** It listens on `127.0.0.1` or `[::1]` and refuses every other address,
  including `0.0.0.0`, `:port` and names that do not resolve to loopback, with exit status 2 before
  it opens a socket. It checks the address the socket really got. Listening elsewhere takes
  `--allow-remote` **and** `--token-file`; it then speaks plain HTTP and prints a warning: put TLS in
  front of it (a reverse proxy) or use an SSH tunnel (`ssh -L 8080:127.0.0.1:PORT host`).
- **A token for every request**, in the cookie the first visit sets (HttpOnly, SameSite=Strict) or in
  an `Authorization: Bearer` header, compared in constant time. The token in the URL only works on
  `/`. Pages, scripts, styles and the API all need it.
- **Rebinding and cross-site reads are refused.** On loopback the `Host` header must be the address
  the dashboard listens on, so a page on another site that points its name at 127.0.0.1 gets 403,
  and a request that the browser marks `Sec-Fetch-Site: cross-site` or `same-site` gets 403.
- **Nothing stored but a choice.** The page keeps one string in this browser's local storage: `comfortable` or
  `compact`, the row density of the log pages. No token, no id, no data; a test fails for any other use of web
  storage. The token lives only in the HttpOnly cookie.
- **Read-only.** Only `GET` and `HEAD`; every other method gets 405. The dashboard never writes, and
  the files it reads are the ones named on the command line, never a path from a request.
- **A strict Content-Security-Policy** on every response: `default-src 'none'`, scripts, styles,
  images and fetches from the page's own origin only, no inline script or style, no framing, no form
  posts, plus `nosniff`, `no-referrer`, `X-Frame-Options: DENY` and `Cross-Origin-Resource-Policy:
  same-origin`. The UI is HTML, CSS and plain JavaScript embedded in the binary: no CDN, no external
  fonts, no analytics. The scripts put text on the page with `textContent` only, so a process name or
  a command line cannot inject markup.

What it does not do: it is not a login system for a team (one shared token, no accounts, no TLS of its
own), and its data is the machine's own view. A process that runs as your account can read the same
files the dashboard reads; the token keeps other sites, other accounts and other machines out, not
code that already runs as you.

## API

The page reads JSON from these endpoints, which scripts can use too with the token as a bearer
header (`curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:PORT/api/scan`). They are for the
page: the shape can change between versions.

| Endpoint | Returns |
| --- | --- |
| `/api/meta` | Version, device name, state directory, the files given |
| `/api/scan` | A scan: counts, agents with the processes they started, launchers, problems, notes. Shared for 2 seconds between requests |
| `/api/tags`, `/api/revoked` | The same as `list --tags --json` and `list --revoked --json` |
| `/api/launches?limit=N` | The newest N launch log records, newest first (default 500, at most 5000) |
| `/api/report` | The `--report` file, with the agents grouped; 404 when none was given |
| `/api/gateway` | The `--gateway-log` file added up, with the newest 1000 requests; 404 when none was given. With `?summary=1` only the totals (decisions, verdicts, reasons, bytes, first and last time, the count of launches and of requests dated ahead of the clock), about 500 bytes: what the Overview and the count in the navigation read |
| `/api/approvals` | The requests that wait for a person first, then the approved ones, with the `approve` command of each; an empty list without any |
| `/api/timeline?launch=ID` | The activity timeline of one launch: the agent card, the sources with what each recorded, and the events in time order. ID is a launch id (32 lowercase hex digits); 404 when no log names it and no agent runs under it |
| `/api/fleet?days=N` | The fleet overview: totals, worst hosts, spreading agents, silent hosts, N days of trend (default 30, at most 365); 404 without `--fleet` |
| `/api/fleet/hosts` | One row per host |
| `/api/fleet/host?key=K` | One host: its agents and its reports; K is the `key` of a row; 404 for an unknown key |
| `/api/fleet/changes?from=A&to=B` | What changed between two moments, each a day (`2026-12-05`, the end of that day), an RFC 3339 time or `latest` |

## The verdict language

A verdict has one name, one glyph and one color on the dashboard, in the [report](report.md) and in
[`agent-tag top`](top.md): a person who has learned one has learned all three. The table is the
same in the three documents; it is generated from `internal/ui/tokens.go` (`go generate ./internal/ui`),
which also writes the custom properties of `app.css`, the stylesheet of the report and the themes of `top`. A test
fails when a verdict of the reconciler has no class, when a renderer's copy of the table is out of date, and
when a color pair loses its contrast (4.5:1 for text, 3:1 for a bar or a dot, light and dark).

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

![The dashboard, the report and top in the light theme: the same glyph and hue for each verdict](img/verdict-language/side-by-side-light.png)

![The same three in the dark theme](img/verdict-language/side-by-side-dark.png)

"Let through" is the same green on the Gateway, Fleet and Overview pages, refusals are red and always
hatched as well, and errors are amber. The approval states (waiting, approved, expired, used, denied, ended,
running) and the four severities (high, medium, low, info) have tokens of their own (`--state-*`, `--sev-*`) for the pages that
come next; the Approvals page and the timeline do not use them yet.

## Words and components

The dashboard, the [report](report.md) and [`agent-tag top`](top.md) say the same thing in the same plain words, and the list pages are built
from the same few parts. (v79; the review that asked for it found raw codes next to plain words, three kinds of filter bar and three kinds of link.)

### Reason codes are words

A reason code (`launcher-not-genuine`) is what the JSON, the logs and the documents say, so it stays findable there. On a screen it is words
("Not a genuine launcher"). The table below is the one source: it is `internal/ui/reasons.go`, written by `go generate ./internal/ui` into
`reasons.js` (the dashboard) and into this page, and read directly by the report and by `top`.

- **Dashboard.** A chip, a cell or a row says the words, and the code is its tooltip (a `title`). A detail panel says the words, the sentence
  and the code in a `<code>`. A code that is not in the table reads as plain words (`device-not-listed` is "Device not listed"), never as the code.
- **Report.** HTML: the words, with the code as the tooltip. Markdown has no tooltip, so the code follows the words in a code span. JSON keeps the codes alone.
- **`top`.** The lists say the words; the detail pane says the words and, in brackets, the code. The plain table (`top --once`) says the words in its REASON column and keeps the codes in the notes under it, which are for people who grep.

Tests fail when a reason or finding code of `internal/reconcile`, `internal/enforce` or the launch log has no row, when the report has a
code outside a `<code>` and a tooltip, and, in a real Chrome (`e2e/dashboard_words_test.go`), when any page of the dashboard shows one in its text,
its `aria-label`s or its `placeholder`s. Codes of one word (`expired`, `revoked`) are also ordinary words, so the check is on the codes with a hyphen or colon.

<!-- ui:begin reasons -->
| Reason code | Words | What it means |
| --- | --- | --- |
| `launcher-not-genuine` | Not a genuine launcher | The process that claims this tag does not run a known agent-tag build: its image hash is not a vouched build and it has no valid signature of an accepted publisher. Anyone can write "run --tag <id>" on a command line, so this is what a fake launcher looks like. Treat it as impersonation until you can explain it. |
| `unknown-tag` | Unknown tag | The tag id is in no registry or store that was read, or it is signed by a key you do not trust. Check that the registry you verify against is the right one, or whether the agent belongs to someone else. |
| `bad-signature` | Signature does not verify | A signed tag on the command line is malformed or its signature does not check out. The tag was altered or made up. |
| `expired` | Tag expired | The tag was no longer valid when the process started. Issue a new tag, or stop using the old one. |
| `not-yet-valid` | Tag not valid yet | The process started before the tag became valid. Check the clock of the device and the issue time of the tag. |
| `revoked` | Tag revoked | The tag was revoked before this process started, so the owner no longer stands behind it. A revocation after the start is only a note. |
| `binding-mismatch:host` | Wrong device | The device that ran this process is not among the hosts the tag is bound to. The tag may have been copied to another machine. |
| `binding-mismatch:user` | Wrong account | The account that ran this process is not among the users the tag is bound to. Someone else used the tag. |
| `binding-mismatch:exe` | Wrong program | The image that was launched does not match the program the tag is bound to. This is what a stolen tag looks like when it is put on another binary. |
| `binding-mismatch:mode` | Permission mode not allowed | The agent was started with a flag that skips or lowers its permission prompts (bypass or auto-approve), and the tag's modes binding does not allow it. Issue the tag with --mode, or stop using the flag. |
| `binding-mismatch:launch` | Launch mode not allowed | The tag allows only certain launch modes (run, wrap or attach), and this process was started another way. |
| `binding-mismatch:repo` | Wrong repository | The commit is in a repository that the tag is not bound to. |
| `binding-mismatch:requester` | Wrong requester | The person who asked the cloud agent to do the work is not among the requesters the tag is bound to. |
| `trailer-only` | Named in a trailer only | The commit names a tagged agent in a trailer, under an author that is not the agent. Anyone can write a trailer, so it proves nothing. |
| `malformed` | Proof unreadable | The proof fields are incomplete or cannot be read. |
| `digest-mismatch` | Body does not match its digest | The body does not match the digest the request signed. |
| `stale` | Signature too old | The signature is older than the gateway allows, or dated in the future. |
| `revocations-stale` | Revocation list too old | The owner revocation list is older than the gateway accepts. |
| `launch-cert-invalid` | Launch certificate invalid | The launch certificate does not verify, or is for another tag. |
| `launch-cert-expired` | Launch certificate expired | The launch certificate expired, often a long session whose renewal stopped. |
| `delegation-invalid` | Delegation invalid | The device delegation does not verify. |
| `delegation-expired` | Delegation expired | The device delegation expired. |
| `delegation-revoked` | Delegation revoked | The device delegation is revoked. |
| `undelegated-device` | Device not delegated | A device signed with no delegation that covers this tag and host. |
| `signature-invalid` | Request signature invalid | The request signature does not verify with the key of the launch. |
| `replay` | Request replayed | A captured request was sent again: its nonce was already used. A genuine launch signs each request only once. |
| `nonce-cache-full` | Replay cache full | The gateway cannot track nonces right now, so it refuses. |
| `verifier-unavailable` | No trust data | The gateway has no usable trust data, so it cannot decide. |
| `untagged` | No tag | No proof was presented, and the gateway or the machine policy requires one. |
| `policy-denied` | Denied by policy | A deny rule matched, or no allow rule did. |
| `quota-exceeded` | Quota used up | A request or token quota was used up (HTTP 429; Retry-After says when to try again). |
| `no-route` | No such route | The path is not one of the routes of the gateway. |
| `body-too-large` | Body too large | The request body is larger than --max-body. |
| `body-unreadable` | Body unreadable | The request body could not be read in full. |
| `bad-path` | Path not allowed | The path has a . or .. segment, or cannot be forwarded. |
| `upstream-error` | Provider unreachable | The gateway could not reach the model provider (HTTP 502). |
| `halted` | Halted | An emergency halt order covers it: the person who halted wants it stopped, whatever its tag says. |
| `ssf` | Shared Signals event | A Shared Signals event revoked the tag or the session (docs/shared-signals.md). |
| `config` | Configuration gate | The configuration gate refused the launch because the agent's configuration has findings. |
| `no-process` | No process seen | The inventory lists the agent, and the telemetry shows no process of it. |
| `agent-not-listed` | Not in the inventory | The device has inventory profiles, and none of them is this agent and account. |
| `device-not-in-inventory` | Device not in the inventory | The inventory has no profile of the device at all. |
| `tag-does-not-allow` | Tag does not allow it | The agent runs with auto-approve, and its valid tag does not allow that. |
| `no-verdict` | No verdict for the process | The process is known and no agent verdict covers it. |
| `process-not-in-telemetry` | Process not in the telemetry | There is no process event for the process that made the connection. |
| `device-has-no-accepted-agent` | No accepted agent on the device | The device has no agent whose claim holds, so the connection cannot be attributed. |
| `account-has-no-accepted-agent` | No accepted agent for the account | The account has no agent whose claim holds, so the connection cannot be attributed. |
| `client-not-in-telemetry` | Client not in the telemetry | The client that made the connection is not in the process telemetry. |
| `base-url-variable` | Base URL variable | A base-URL variable on its command line points the agent at an API host that is not in the endpoint catalog. |
| `model-api-path` | Model API path | A request to a model API path went to a host that is not in the endpoint catalog. |
| `lifecycle-ancestor` | Started by a package manager | The process descends from a package manager that runs the install scripts of packages (npm install, pnpm add, ...). |
| `agent` | An agent | The process is an agent: it reads a credential that is not its own, or writes the configuration of another agent. |
| `agent-descendant` | Started by an agent | The process is below an agent: a shell, a script or a tool the agent started. |
| `other-process` | Another process | The process is neither an agent nor started by one, or the telemetry does not show its ancestry. |

| Finding code | Words | What it means |
| --- | --- | --- |
| `unsafe-mode` | Unsafe launch mode | The agent was started with a flag that skips or lowers its permission prompts. |
| `lifecycle-ancestor` | Started by a package script | The process descends from a package manager that runs the install scripts of packages (npm install, pnpm add, ...). |
| `config-unapproved-at-launch` | Launched with unapproved configuration | The agent's configuration holds artifacts (hooks, MCP servers, skills, rules) that are on no allow-list of a trusted owner. |
| `config-findings` | Configuration findings | The launch went ahead, and artifacts of the agent's configuration are on no allow-list of a trusted owner. |
| `exposed-listener` | Listens beyond loopback | A process of the agent listens on an address other machines can reach. |
| `runner-untagged` | Model runner with no tag | A local model runner is serving requests and no tagged agent stands behind it. |
| `detached-agent` | Daemon with no launch | The agent runs detached from any launcher: it was not started through agent-tag. |
| `unknown-launch` | Launch nobody recorded | The gateway saw a launch id that no launch log or telemetry knows: a valid proof from a process this endpoint never recorded starting. |
| `tag-mismatch` | Tag of another agent | The tool call names a tag other than the one the launch runs under. |
| `host-mismatch` | Launched on another host | The host in the launch certificate differs from the device the telemetry saw the launch on. |
| `no-gateway-traffic` | No gateway traffic | The launcher said it pointed its agent at a gateway, and no gateway record names the launch. The agent may bypass the gateway. |
| `unaudited-session` | Session with no audit trail | A verified agent ran and no action log records what it did. |
| `secret-access` | Secret access | A credential file was opened by an agent, or by a process below one or below a package manager's install script. |
| `agent-config-written` | Agent configuration written | A hooks, MCP, skills or rules file was written by a process that is not the agent. |
| `cloud-agent-untagged` | Cloud agent with no tag | A commit or session of a cloud agent that no tag stands behind. |
| `cloud-agent-workflow-write` | Cloud agent changed a workflow | A cloud agent wrote a CI workflow file. |
| `inventoried-untagged` | In the inventory, untagged | The inventory lists the agent and no tagged process of it was seen. |
| `tagged-not-inventoried` | Tagged, not in the inventory | A tagged agent runs on a device whose inventory does not list it. |
| `auto-approve` | Runs with auto-approve | The inventory says the agent runs without asking its user, and its tag does not allow that. |
| `egress-unattributed` | AI traffic with no accepted agent | Something talked to an AI endpoint and no valid tag stands behind it: an untagged process, a claim that fails, or (for a log without processes) a device or account that runs no verified agent. |
| `egress-outside-scope` | AI host outside the tag's scope | A verified agent reached an AI host that the hosts scope signed into its tag does not allow. |
| `relay-candidate` | Possible relay to a model | An agent is pointed at an API host that is in no catalog: a relay between the agent and its model provider, or a provider the catalog lacks. |
<!-- ui:end reasons -->

### Names

The pages are called what the navigation calls them: **Launch log**, **Approvals**, **Reconcile**, and **Activity timeline** for the page of a
launch. `top` has the same names on its tabs (Agents, Launch log, Activity timeline, Approvals); a terminal too narrow for them writes "Activity"
and "Log". The verdict is **Claim invalid** on a badge, a chip, a tile and a column heading (it was "Invalid" on some of them). Older
addresses keep working: `#/log` and `#/launch-log` open the Launch log, `#/pending` the Approvals, `#/reconcile` the Reconcile report and
`#/activity/<launch id>` the Activity timeline.

### Components

- **Filter bar** (`AT.filterBar`; Agents, Tags, Launch log, Hosts and Gateway). Row 1: the search box first, then the selects of the dimensions
  with many values (owner, key, source, agent), each with its label above in sentence case. Row 2: one chip group, with its label, for each
  dimension of up to six values, with counts (verdict, outcome, decision, last report). Row 3: the count and "Clear filters" (shown while
  a filter is on) on the left; on the right what changes the view and not the rows (Group by, Sort by, the density). Under 720 px the search
  box and the count stay, and the selects, chips and view controls open behind one Filters button. The Launch log's five outcomes are chips and its
  rarer kinds of record (attached, enforced, Shared Signals) a select; Tags has more than six statuses, so Status is a select there.
- **Link.** A link in a sentence is underlined. A link to a list ("All agents →", the link of a card head, `a.go`) is not. The name of a
  row (a host, an agent) is a bold link in the text colour, with the row's chevron and the hover saying that it opens. Nothing in a table is underlined blue.
- **Stat tile.** The number, then the glyph and the label, then one line; a tile that counts nothing has a muted number. A tile that
  filters a list is a link or a pressed button, as the tiles of Tags and the Overview are.
- **Data table.** The wrapper that scrolls, a header that stays and the Comfortable and Compact density are the ones of [dense logs](#dense-logs).
- **Chart bins.** The bin of the Launch log's chart and of the Overview's is chosen from the span of the data (the smallest bin that draws at most
  96 bars, never fewer than 24 bars): two minutes of launches are bars of 5 seconds, a month is days, and the Overview chart's axis and its tallest bar
  say what it covers. The Overview's approvals card lists only the requests that wait (three at most, each with a copy button for its command) and says how
  many approvals are in force; the Approvals page has the rest. A verdict with no agent is not in the legend of the agent map.

Screenshots: [Agents](img/dashboard/v79/agents-1280-light.png), [Tags](img/dashboard/v79/tags-1280-light.png), [Launch log](img/dashboard/v79/launches-1280-light.png),
[Hosts](img/dashboard/v79/hosts-1280-light.png), [Gateway requests](img/dashboard/v79/gateway-bar-1280-light.png),
[Overview with two requests waiting](img/dashboard/v79/overview-1280-light.png), [Tags, dark](img/dashboard/v79/tags-1280-dark.png),
[Launch log, phone](img/dashboard/v79/launches-390-light.png).

## Look and accessibility

The dashboard follows the operating system's light or dark setting and works from a 320 pixel wide
phone to a wide desktop: the navigation is a rail on the left on a wide screen and a bar with
scrolling tabs under 960 pixels, tables become cards under 720 pixels, and the filters fold behind
one Filters button. Everything works from the keyboard (a skip link, visible focus rings, no
mouse-only controls); status is always a word and a shape as well as a colour; text and controls meet
WCAG AA contrast in both themes; reduced-motion, forced-colors and print are handled. The
embedded files are served compressed with ETags, so a refresh of unchanged data costs a few hundred bytes.

No page is wider than its window, down to 320 pixels: a command (in an empty state, an approval, a missing
source) wraps in its box, a long path or id breaks at the edge of its card, a badge in a heading may run to
two lines, and a wide table scrolls inside its card. A Chrome check loads every page at 1280, 390 and 320
pixels, with data and without ([Limits](limits.md#dashboard-layout)).

## Dense logs

The Gateway log, the Launch log and Hosts can hold thousands of rows, so they have a **Comfortable | Compact**
switch (in the toolbar of each; one setting for the three, kept in this browser). Compact makes a row one line of
about 30 pixels: on the Gateway page a 1,280x900 window shows the first 25 requests (comfortable shows 6 or 7),
and what a row drops (the age under a time, the tag id, the upstream, the duration) is in its hover text and its
detail. A phone has no compact mode: its rows are cards. The header of a table stays under the top of the window
while the rows scroll (from 1,100 pixels; see [Limits](limits.md#dense-logs-and-time-zones)), and so does the day
of the Launch log.

A column with nothing in it in any loaded row is left out, and the line above the table says which: a gateway log
without paths has no Request column, one without tags no Agent column, and the Hosts table has no Gateway column
when no host sent gateway traffic.

The Overview asks `/api/gateway?summary=1`, not the newest thousand requests, every few seconds; a page that shows
a file that changes now and then (Fleet, Hosts, Changes every 30 seconds, Tags and the reconcile report every 15)
asks less often than the process table and the logs (5), and a page asks for its own data only. The Gateway page
is not fetched ahead of a visit; only its totals are, for the count in the navigation.

**Time zones.** Every absolute time has its zone on hover: the local time with the zone's name, the zone, and the
same moment in UTC (`Dec 6, 2026, 10:00:00 AM CET · Europe/Prague · 2026-12-06 09:00:00 UTC`), and a line with a
clock in it ("written 10:33 PM", the Gateway and report headers) says in which zone its times are. The timeline names the
zone next to its sources. The Fleet and Changes pages work in UTC days and say so.

| Page | Desktop, light | Desktop, dark | Phone, light | Phone, dark |
| --- | --- | --- | --- | --- |
| Overview | [view](img/dashboard/overview-desktop-light.png) | [view](img/dashboard/overview-desktop-dark.png) | [view](img/dashboard/overview-phone-light.png) | [view](img/dashboard/overview-phone-dark.png) |
| Agents | [view](img/dashboard/agents-desktop-light.png) | [view](img/dashboard/agents-desktop-dark.png) | [view](img/dashboard/agents-phone-light.png) | [view](img/dashboard/agents-phone-dark.png) |
| Tags | [view](img/dashboard/tags-desktop-light.png) | [view](img/dashboard/tags-desktop-dark.png) | [view](img/dashboard/tags-phone-light.png) | [view](img/dashboard/tags-phone-dark.png) |
| Launch log | [view](img/dashboard/launches-desktop-light.png) | [view](img/dashboard/launches-desktop-dark.png) | [view](img/dashboard/launches-phone-light.png) | [view](img/dashboard/launches-phone-dark.png) |
| Reconcile | [view](img/dashboard/report-desktop-light.png) | [view](img/dashboard/report-desktop-dark.png) | [view](img/dashboard/report-phone-light.png) | [view](img/dashboard/report-phone-dark.png) |
| Gateway | [view](img/dashboard/gateway-desktop-light.png) | [view](img/dashboard/gateway-desktop-dark.png) | [view](img/dashboard/gateway-phone-light.png) | [view](img/dashboard/gateway-phone-dark.png) |
| Gateway, refusals by rule | [view](img/dashboard/gateway-refusals-desktop-light.png) | [view](img/dashboard/gateway-refusals-desktop-dark.png) | [view](img/dashboard/gateway-refusals-phone-light.png) | [view](img/dashboard/gateway-refusals-phone-dark.png) |
| Gateway, quota use | [view](img/dashboard/gateway-quotas-desktop-light.png) | [view](img/dashboard/gateway-quotas-desktop-dark.png) | [view](img/dashboard/gateway-quotas-phone-light.png) | [view](img/dashboard/gateway-quotas-phone-dark.png) |
| Fleet | [view](img/dashboard/fleet-desktop-light.png) | [view](img/dashboard/fleet-desktop-dark.png) | [view](img/dashboard/fleet-phone-light.png) | [view](img/dashboard/fleet-phone-dark.png) |
| Hosts | [view](img/dashboard/hosts-desktop-light.png) | [view](img/dashboard/hosts-desktop-dark.png) | [view](img/dashboard/hosts-phone-light.png) | [view](img/dashboard/hosts-phone-dark.png) |
| One host | [view](img/dashboard/host-desktop-light.png) | [view](img/dashboard/host-desktop-dark.png) | [view](img/dashboard/host-phone-light.png) | [view](img/dashboard/host-phone-dark.png) |
| Changes | [view](img/dashboard/changes-desktop-light.png) | [view](img/dashboard/changes-desktop-dark.png) | [view](img/dashboard/changes-phone-light.png) | [view](img/dashboard/changes-phone-dark.png) |
| Agent timeline | [view](img/timeline/timeline-desktop-light.png) | [view](img/timeline/timeline-desktop-dark.png) | [view](img/timeline/timeline-phone-light.png) | [view](img/timeline/timeline-phone-dark.png) |
| Agent timeline, sources not recorded | [view](img/timeline/missing-desktop-light.png) | [view](img/timeline/missing-desktop-dark.png) | [view](img/timeline/missing-phone-light.png) | [view](img/timeline/missing-phone-dark.png) |
| Agent page | [view](img/dashboard/agent-desktop-light.png) | [view](img/dashboard/agent-desktop-dark.png) | | |
| Search palette | | [view](img/dashboard/palette-desktop-dark.png) | | |
| Gateway log with times ahead of the clock | [view](img/dashboard/states-clock-ahead-desktop-light.png) | | | |
| Changes with restarted untagged agents | [view](img/dashboard/states-restarted-desktop-light.png) | | | |
| Overview after the server stopped | [view](img/dashboard/states-offline-desktop-light.png) | | | |
| Overview of an account with no agents | [view](img/dashboard/states-nothing-yet-desktop-light.png) | | | |
