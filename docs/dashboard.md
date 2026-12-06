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
| Tags | The tags in your store and in pulled registries with their status on this machine, and the revoked tag ids | As `list --tags` and `list --revoked` |
| Launch log | Every launch, refusal and attach the launchers recorded, and what `watch` saw | The launch log (`launches.jsonl`) |
| Reconcile | A report written by [`agent-tag reconcile`](reconcile.md), with the agents, findings, inputs and gateway usage | `--report <file>` |
| Gateway | A log written by [`agent-tag gateway --log`](gateway.md): requests by decision and verdict, per launch | `--gateway-log <file>` |
| Fleet | Totals over many hosts, the hosts to look at first, untagged agents that show up on many hosts, hosts that went quiet, verdicts per day, since yesterday | `--fleet <dir>`, see [Fleet view](fleet.md) |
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
  list, the search palette, a row's details or `o` on a row; Backspace goes back to the list.
- **Agents** searches name, pid, tag, owner, reason and account; filters by verdict; sorts; groups by
  verdict, owner or agent product; explains each reason code in plain words in the detail view; shows
  the processes an agent started as a tree; marks agents that appeared, changed verdict or are gone since
  the last scan; and stays fast with thousands of rows. Filters live in the URL hash
  (`#/agents?cat=untagged&q=claude`), so a view can be bookmarked or linked from another page.
  Keys: `/` search, `j` `k` or the arrow keys between rows, Enter opens a row, `o` opens its page.
- **Tags** shows each tag's status with an issue-to-expiry bar, joins revocations to their tags with the
  reason, filters by status, owner, key and source, and shows the command to renew or revoke as text
  (the dashboard itself never changes anything).
- **Launch log** joins each `start` and `stop` into one launch with its exit code and duration, marks
  refused launches with the reason, groups by day under an activity strip, and loads more history on
  request. `watch` events are behind a toggle.
- **Reconcile** leads with findings grouped by reason, each with what it means, flags agents that claim
  your own key, breaks the report down per device and shows the gateway usage it joined.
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
retrying, and pressing it pauses or resumes the updates. The Reconcile and Gateway pages read their file again when it changes, so you can re-run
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
| `/api/gateway` | The `--gateway-log` file added up, with the newest 1000 requests; 404 when none was given |
| `/api/approvals` | The requests that wait for a person first, then the approved ones, with the `approve` command of each; an empty list without any |
| `/api/fleet?days=N` | The fleet overview: totals, worst hosts, spreading agents, silent hosts, N days of trend (default 30, at most 365); 404 without `--fleet` |
| `/api/fleet/hosts` | One row per host |
| `/api/fleet/host?key=K` | One host: its agents and its reports; K is the `key` of a row; 404 for an unknown key |
| `/api/fleet/changes?from=A&to=B` | What changed between two moments, each a day (`2026-12-05`, the end of that day), an RFC 3339 time or `latest` |

## Look and accessibility

The dashboard follows the operating system's light or dark setting and works from a 320 pixel wide
phone to a wide desktop: the navigation is a rail on the left on a wide screen and a bar with
scrolling tabs under 960 pixels, tables become cards under 720 pixels, and the filters fold behind
one Filters button. Everything works from the keyboard (a skip link, visible focus rings, no
mouse-only controls); status is always a word and a shape as well as a colour; text and controls meet
WCAG AA contrast in both themes; reduced-motion, forced-colors and print are handled. The
embedded files are served compressed with ETags, so a refresh of unchanged data costs a few hundred bytes.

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
| Agent page | [view](img/dashboard/agent-desktop-light.png) | [view](img/dashboard/agent-desktop-dark.png) | | |
| Search palette | | [view](img/dashboard/palette-desktop-dark.png) | | |
