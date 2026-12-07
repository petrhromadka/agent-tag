# Roadmap

agent-tag's first version makes honestly launched agents visible with a claimed owner: the tag
id on the launcher's command line is recorded by every EDR. It does not yet let anyone tell
*my* agents from *foreign* ones in a way that survives a process that lies: a tag id is not
signed, EDR cannot check signatures, and only agents started through `agent-tag run` carry a
tag. This roadmap closes those gaps in order. Each step is one change that keeps CI green on
Linux, macOS and Windows.

## The design it works towards

- **The tag is a signed policy, not a badge the process shows.** Anything a process shows, it can
  copy. A tag says: *owner O claims agents that run binary B, as account U, on device D,
  launched this way, until T.*
- **Recognition is a join against facts the process cannot forge.** An EDR records the process
  image and its hash or signer, its parent, its account, its device and its creation time from
  the kernel. A verifier the owner controls joins those facts with the tag policy and checks the
  signatures, and pushes the verdicts back into the EDR as a lookup table.
- **Markers, logs and ids are join keys, never credentials.** The signed tag stays out of places
  other processes can read.
- **A network gateway is the second place verification can happen**, with per-request signatures
  that cannot be replayed, for agents that call model APIs through it.
- **The honest limit stays:** code running as your account on your device can run your allowed
  agent under your tag. The design reduces "foreign" to that case and makes everything else
  detectable.

## Steps

| Step | Theme | Closes |
| --- | --- | --- |
| v2 | Honest baseline (done) | Signed tag leaking through the marker and environment; `list` trusting forged markers; revocation rollback; overclaiming docs |
| v3 | Tag format 2: bound policy tags, machine policy, 128-bit key ids, JWS form (done) | Stolen tags usable with any binary, account or trust store; 48-bit key id collisions |
| v4 | Registry and revocation distribution (done) | Revocations that never reach other machines; trust spread by copying key files |
| v5 | Reconciler: verification where EDR cannot do it (done) | EDR showing unverified claims; forged launchers; replayed tags |
| v6 | Attach mode, IDE wrapper, OpenTelemetry (done) | Agents not started through `run` (IDE extensions, managed agents) |
| v7 | Local tracker plus osquery and Wazuh content (done) | People and machines without an EDR |
| v8 | Detection content v2 and real-telemetry CI (done) | Rules that trust key-id substrings; rules never run on real telemetry; unknown custom agents |
| v9 | Connectors: pull telemetry, push verdicts (done) | Verification that stays offline instead of reaching the EDR |
| v10 | Gateway with per-launch request signatures (RFC 9421) (done) | Replayable header; no enforcement point; agents the endpoint never sees |
| v11 | README as a landing page and the docs index (done) | An 874-line README that mixed pitch, reference and limits; no map of the documentation |
| v12 | Docs reorganisation and a link check in CI (done) | Reference material buried in one file; broken and stale links nobody noticed |
| v13 | CLI output: tables, colour on a terminal, `--json` everywhere, errors with fixes, exit codes (done) | Output that only the author could read; scripts that parse text; errors that name no next step |
| v14 | `agent-tag doctor` (done) | A setup that fails silently: loose key permissions, stale revocations, missing hooks, a wrong clock |
| v15 | Terminal UI: `agent-tag top` (done) | Verdicts only as one-shot text; no live view of the agents on a machine |
| v16 | `top` log and gateway tab, color themes (done) | Launch log and gateway verdicts out of sight of the live view; no colors that follow NO_COLOR |
| v17 | Web dashboard: `agent-tag dashboard`, read-only, loopback only, token guarded (done) | Verdicts that exist only as terminal text and files; no view of tags, revocations, the launch log, a reconcile report and a gateway log in one place |
| v18 | Dashboard views for reconcile reports and gateway logs, themes, phone layout, accessibility (done) | A dashboard that works on one desktop in one theme; reports and logs you can only read as JSON |
| v19 | Onboarding wizard: `agent-tag init` (done) | A first run of five commands the reader has to find, order and copy; no safe default for key permissions, trust and a first tag |
| v20 | Shell completion, consistent help, man pages (done) | `-h` text that differs per command and has no example; no completion; no man pages |
| v21 | Reproducible release builds (done) | Binaries nobody else can rebuild or compare; a compiler that differs per machine |
| v22 | Verified installers, packaging templates, gateway image (done) | Installing means building from source; downloads that nothing checks |
| v25 | Standards interop: Agent Passport export and verify, SPIFFE and Entra Agent ID links, OpenTelemetry `gen_ai.agent.id` (done) | A tag that the identity systems around it cannot read, and that says nothing in their vocabulary |
| v26 | Key directory: Web Bot Auth style directory of the keys that certify launches (done) | Gateways and verifiers that know a URL but have no registry client |
| v27 | Gateway operations: probes, Prometheus metrics, SIGHUP reload, graceful shutdown (done) | A gateway that cannot be load-balanced, scraped, reloaded or stopped without dropping requests |
| v28 | Gateway policy by owner, purpose and route; log rotation by size; operations guide (done) | A valid proof that is all-or-nothing; a log that fills the disk; no dashboard to start from |
| v23 | Agent catalog: 20 agents with install paths and sources, `agent-tag catalog` (done) | A catalog of 7 agents; process names and hosts nobody could trace to a source |
| v24 | Attach coverage for every agent with a hook, rules generated from the catalog (done) | Attach for 6 agents; detection lists that drifted from the catalog; no honest per-agent statement of what can be bypassed |
| v29 | Fleet report: `agent-tag report` (done) | Verdicts nobody could open, print or hand to a colleague: JSON and a terminal listing only |
| v30 | End-to-end hardening: one scenario across the whole CLI on three OSes (done) | A full life cycle (issue, publish, pull, run, scan, reconcile, report) that no single test exercised; flaky tests |
| v31 | Wazuh content: rules with MITRE ATT&CK ids on a real manager, verdict records, shared agent configuration, active response (done) | Wazuh rules that had only run in `logtest` on samples; no way to ship the logs; no response to an untagged agent |
| v32 | Wazuh operations: CI against a manager container, dashboard, `doctor` and `init` awareness, a 15-minute guide (done) | A rules job that checked 6 sample lines; no dashboard; a setup guide that stopped at the rules |
| v33 | Community and project health files (done) | A public repository with no contribution guide, security policy, code of conduct, issue forms, pull request template, owners file or changelog |
| v48 | Gateway quotas, structured refusals and verified identity upstream (done) | A gateway that could allow or refuse but not limit: no rate or token budget per tag, owner or purpose; refusals with a message and no reason a script could read; no way to give LiteLLM or a vendor the verified tag for spend reports |
| v35 | Release automation: a tag-triggered workflow with reproducible builds, SBOM, Sigstore signatures, build provenance, the gateway image on ghcr.io, release notes from the changelog, a dry run, and the version scheme (done) | Releases made by hand with nothing to check them against; roadmap steps that map to no version; `agent-tag version` that cannot say which step a binary is |
| v34 | Code quality and supply-chain CI: golangci-lint, govulncheck, CodeQL, fuzzing, coverage, pinned actions, Dependabot, Scorecard (done) | 520 lint findings nobody had looked at; a standard-library vulnerability in the pinned compiler; parsers never fed hostile input; workflow actions that tags could change; no coverage figure |
| v36 | Examples, demo lab and README visuals (done) | A README that told and never showed; no scenario a reader could run in a minute; no way to see the gateway work without a deployment; recordings and screenshots that would drift from the program |
| v51 | A2A Agent Card and Signature Agent Card: `card sign` and `card verify`, `export sig-agent-card`, `publish --sig-agent-card` (done) | An agent that A2A and MCP clients meet through a card nobody signed with a key they can trust; a Web Bot Auth card that had to be written by hand |
| v52 | Agent BOM and provenance statement: `agent-tag bom` and `bom verify`, a CycloneDX 1.6 BOM of the harness, the model, MCP servers, skills, hooks and rules files in an in-toto Statement and a DSSE envelope signed by the owner key; the passport lists its digest; the fleet report lists the agents whose BOM drifted (done) | An agent whose parts nobody could list, hash and sign as one document that other tools read; a passport `agent_build` with no digest of the parts; no report of an agent that changed after its owner vouched for it |
| v41 | Unsafe launch modes: permission bypass as a tag binding, a finding and generated open rules (done) | A tag that said who owns an agent and nothing about how much the agent may do on its own: `--dangerously-skip-permissions` and `--yolo` ran as freely as an interactive start, the s1ngularity attack on the Nx build system drove the AI CLIs of every developer machine with those flags, and no open rule knew the flags |
| v56 | Pre-launch configuration gate: `run`, `wrap` and `attach` check hooks, MCP servers, skills and rules files against the signed allow-list before the agent starts, `--config-gate report\|refuse`, a tag claim `config: approved` and the machine policy's `config_gate` (done) | An inventory that found a planted `SessionStart` hook only after the agent had run it: the Tensorlake npm worm (2026-10-08) wrote `.claude/settings.json`, and nothing between the file and the launch asked whether anyone had approved it |
| v40 | Revocation that reaches running agents: `watch --enforce`, `agent-tag enforce`, alerts, enforcement state in `top` and the dashboard (done) | A revoked or expired tag that changes nothing for an agent that already runs |
| v38 | Action audit: `agent-tag hook` records the tool calls of an agent's own hooks in an action log joined to the tag and launch (done) | A tag that says whose agent it is and nothing about what it did: no record of the commands, files and MCP servers of a launch, the data that CrowdStrike Agent Graph and SentinelOne sell |
| v46 | Defender `AgentsInfo` as a reconcile input: inventoried-untagged, tagged-not-inventoried and auto-approve findings (done) | Defender's inventory of local agents and the agent-tag verdicts were two lists that never met: no id joins an `AgentsInfo` profile to a process, so an agent Defender knows but nobody tagged, a tagged agent Defender does not know, and an agent running with auto-approve under a tag that does not allow it, were all invisible |
| v44 | Token Status List revocation (RFC-to-be 10100): a signed `statuslist+jwt` per owner key next to the revocation list, a `status` claim on tags and passports, read by verify, run, reconcile and the gateway (done) | Revocation that only agent-tag can read; a passport whose `status` was never written and whose `export verify` check was always skipped |
| v43 | Delegation receipts for sub-agents: `receipt issue`, `verify --chain`, `run --receipt`, route enforcement at the gateway, a chain column in reconcile, `export passport --receipt` and `export verify --receipts` (done) | A sub-agent that ran under its parent's whole tag, with nothing that said what part of it the parent meant to hand down, no check that a hand-down only narrows, and no way to revoke one hop |
| v47 | Fleet view with history: `agent-tag snapshot`, `dashboard --fleet <dir>` (Fleet, Hosts, Changes), stable device ids, `report --compare` (done) | A report with no history; reports of hosts that name themselves differently counted twice; no view of many hosts, of change over time or of hosts that went silent |
| v49 | Human approval attestations: a separate approver key, `require_approval` rules for the hook and the gateway, `agent-tag approve`, a Pending tab in `top` and an Approvals page in the dashboard (done) | An agent hook that could only watch: no way to make a risky tool call or route wait for a person, and to prove afterwards who said yes to exactly that call |
| v37 | UI redesign: dashboard shell, overview with an agent map, agent page, command palette; `top` posture bar and fleet gauge (done) | A dashboard that read as a set of pages, not a security product: no single view of fleet health, no page per agent, no search across pages; a `top` header that counted but did not judge |
| v57 | Tool scope bound to the tag, and deny rules: a signed `scope` claim (allow and deny lists for tools, classes, commands, paths, outside_workspace, MCP servers and tools, hosts, args), enforced by `agent-tag hook` per agent dialect (exit 2, `denied:scope`, report mode with `would-deny`), `deny` rules in the hook policy that a machine policy keeps, the paths a shell command touches, delegation receipts that only narrow the scope (`scope-widened`), the gateway's route check, and the scope on the agent card, `top` and the timeline (done) | A tag that said who an agent was and how it was started and nothing about what it may do; a `require_approval` rule that only asked, and a `cat ~/.ssh/key` that no path rule saw; a sub-agent whose receipt could not be held to less than its parent's tool access |
| v63 | AI egress attribution: `catalog/endpoints.json` (about 200 model API and AI service hosts with provider, category, confidence, source, `shared` and documented address ranges) generates the LLM-egress rules; `reconcile --input sysmon-net:`, `defender-net:`, `elastic-net:`, `zeek:`, `proxy:` and `network:` join network telemetry with the process tree by device, process id and start time (or a device, account or client where the log has no process) and report `egress-unattributed`, `egress-outside-scope` (against the tag's `hosts` scope) and `relay-candidate`; a shared host never makes a finding; an "Unattributed AI egress" section in the report and the findings on the dashboard's Reconcile page (done) | Traffic to model APIs that no verdict stood behind, a verified agent that went where its tag says it may not, and agents pointed at relays: the LLM-egress rules had about 50 hosts, no join with the verdicts and no way to say "this is not one of my agents" |
| v64 | Secret access and agent-config writes by agent descendants: one classifier of sensitive paths (`catalog/sensitive-paths.json`: SSH keys, cloud credentials, registry and git tokens, kube and Vault configs, browser credential stores, AI tool logins, and the agents' own hooks, MCP, skills and rules files from the catalog), the finding `secret-access` on the action record, `sensitive: true` in hook policy matchers, `reconcile --input sysmon-file:`, `defender-file:`, `osquery-file:`, `eslogger:` and `files:` that join file events with the process tree and report `agent-config-written` (with `lifecycle-ancestor` for a writer below `npm install`, the Tensorlake shape) and `secret-access`, generated Sigma, KQL, Elastic EQL, osquery and Sysmon filters for "agent configuration written by a process that is not the agent", a Sysmon CI scenario, and timeline, `top` and report marks (done) | A worm that plants `.claude/settings.json` from an install script, and an agent or script that reads SSH keys and cloud credentials, were invisible: the verdicts judged how an agent started, nothing judged which files its descendants touched |
| v65 | Managed settings: `agent-tag managed generate` writes the administrator-owned file of Claude Code (`managed-settings.json`) and Codex (`requirements.toml`, and the macOS `.mobileconfig`) with the attach and tool hooks, the bypass mode forbidden and user and project hooks ignored; `managed verify` reports `managed-missing`, `managed-weaker` and `managed-drift` against a signed digest kept in the owner's allow-list; a "Managed settings" section in `doctor` and `scan --inventory`, and a once-only `watch` alert for a running agent with neither a hook nor a managed file (done) | A hook in a user's own settings that the user could delete, and no way to tell which machines had the vendor's file that makes it permanent, which had a weaker one, and which one somebody had changed |
| v62 | Long-lived agent servers: a catalog class `runner` (Ollama, LM Studio and `lms`, llama-server, vLLM, Jan, GPT4All) and `daemons` (`codex app-server`, the Cline hub, `vibe-app-server`); `scan` and `watch` read the listening sockets of agent processes (Linux `/proc/net/tcp{,6}`, Windows `GetExtendedTcpTable`, macOS `lsof`); the findings `exposed-listener`, `runner-untagged` and `detached-agent`; a tag binding `listen: loopback\|any`; a daemon that left its launcher is attributed to its launch by the marker in its environment; model directories in the inventory; Sigma, KQL and osquery rules generated from the catalog; a LISTENS column in `top` and the listens on the dashboard agent page (done) | A local model runner is one environment variable from answering the network with an API that needs no credentials, and an agent daemon that forked away from its launcher looked like a stranger: `scan` read names and parents and saw neither |
| v53 | OpenTelemetry in and out: `reconcile --input otel:`, `audit import otel:`, the `unaudited-session` finding, `reconcile --format otlp` and `report --otlp`, and the Activity tab of `top` (done) | An audit trail that only existed where an agent's hooks ran, while Claude Code and Codex already export every tool decision and result as OpenTelemetry; verdicts that only agent-tag's own files could carry into an OTLP backend; a `top` that showed who the agents are and not what they did |
| v54 | SIEM event formats: `--format ocsf\|cef\|leef` on `reconcile`, `scan`, `audit export` (new), `report` and `evidence export`; OCSF 1.10 events checked against a vendored copy of the schema, CEF and LEEF 2.0 with the same fields and correct escaping (done) | Verdicts that left agent-tag only as lookup tables: nothing a SIEM could ingest as events, no ATLAS or OWASP ids on an event, no agent identity in the schema SIEMs are converging on |
| v55 | Event push targets: `agent-tag forward --to <target>` sends the launch, action and gateway logs to Splunk HEC, the Sentinel Logs Ingestion API, syslog (UDP, TCP, TLS) or OTLP/HTTP, from a cursor that survives a kill, checking the hash chain on the way; `sentinel dcr` and `rules --format splunk` write the table and the add-on; `doctor` shows each sink (done) | Events that could be exported by hand and not sent: a SIEM that wanted the action log had to be fed by a cron job and a `cp`, nothing resumed after a restart without duplicates, and a log that someone had edited was forwarded as if it were intact |

| v45 | Threat framework mapping on every verdict, finding, rule and report: `rules/frameworks.json`, MITRE ATLAS v2026.11 and OWASP Agentic, LLM and NHI ids in `reconcile`, `report`, the dashboard, `top` and the generated rules, a coverage table in [the threat model](threat-model.md) (done) | Verdicts, findings and rules that auditors and SOC tickets could not tie to a framework: no ATLAS technique, no OWASP risk on a revoked tag, a permission bypass or an untagged agent, rules with no tags a SIEM could group by, and no honest statement of what agent-tag does not cover |
| v76 | Dashboard layout containment: no page wider than its window at 1280, 390 and 320 pixels, one command block that wraps, heading badges that wrap, a timeline list that shows its last row or says there is more, and a Chrome check of every page (done) | A first-run Overview 1,682 pixels wide in a 1,280 window, approval commands that stretched a phone to 534 pixels, a Changes heading that did the same, a Hosts table that stuck out of its card, long paths that widened every page that showed one, and no test that would have noticed |
| v50 | Agent activity timeline: `#/agent/<launch id>` in the dashboard joins the launch, `watch` verdicts, tool calls, configuration and drift, gateway minutes, processes and enforcement, with filters, an activity chart and the command for every source that is not recorded; the report draws its top agents' timelines as static SVG (done) | A tag that says whose agent it is, a log that says what it did, and no view that joined them: the launch, the tool calls and the gateway requests of one session were three files, and a source that was not recorded looked like nothing happened |
| v80 | Approvals and response, joined: a tool call held by a `require_approval` rule shows "Waiting for a person", "Approved until ...", "Expired" or "Used" on the activity timeline with the request id, rule, message and the whole redacted call, never "Denied" (only deny rules deny); the Approvals page names the tag's owner and agent and links to the launch's timeline, and the timeline links back to the row; the agent page gets a "Respond" card with copyable `respond` and `revoke` commands; framework ids link out (done) | Finding 5 and 26 of the UI review: the same request was "Denied" on one page and "Waiting" on the other, and an invalid claim had no next step |
| v77 | Honest data states: no zero time (an empty fleet has no newest report), restarted untagged agents counted as "restarted" and not as new plus resolved, "clock ahead (7 h)" for gateway times in the future, "as of HH:MM:SS" and dimmed data when the dashboard stops answering, "Nothing to look at yet" on an account with no agents, and the count and reason of the gateway lines `top` skipped (done) | A dashboard that showed Go's zero time as "739955d ago", the same restarted agents as new and resolved at once, requests "in 7h" with no warning, "scanned just now" after the server was gone, a green check for an account that had checked nothing, and an empty gateway view for a log whose 1,000 lines were skipped |
| v81 | Dense logs and a timeline that starts high: a Comfortable and Compact switch for the Gateway log, the Launch log and Hosts (a row of about 30 pixels, so 25 gateway requests fit a 1,280x900 window instead of 6), the day of the Launch log and the header of each table staying while the rows scroll, columns with nothing in them left out (and said so), `/api/gateway?summary=1` (about 500 bytes) for the Overview and the count in the navigation instead of the newest thousand requests, a page that polls for its own data at the pace its data changes, the sources of the timeline that are not recorded folded into the strip (one press shows how to record each), and the time zone on hover of every absolute time (done) | A Gateway page of 7,673 pixels with 64-pixel rows and a header that left the window, an Overview that downloaded 180 KB of requests it never showed every five seconds, three teaching cards that pushed the first event of a timeline below the fold, and times with no zone next to pages that count days in UTC |
| v82 | `top` on small terminals: the posture of the machine is on the first row at any width (the sentence, then `× 3/7 accounted for`, then `× 3/7`, with the device name cut or left out first and the tabs shortened to their digits), the agents table keeps the whole name of an agent (14 columns) and drops the tag, the purpose and the owner before it cuts a name, the footer drops its hints by rank and keeps `?` and `q` last, the help is as wide as its longest line, leads with the legend of the verdicts on a short screen and always lists `q quit`, the notes box counts the notes it cannot show (`… 964 more`), a selected row keeps the color of its verdict in the reverse-video themes, the "terminal too small" message fits any width, and gateway finding rows line up under their headers (done) | The title bar lost the posture at 80, 60 and 40 columns while 27 columns of it were free, two agents looked the same (`release-…`) while the tag column was kept, 36 of 1,000 notes with no count, a help that lost `q` at 60x20 and the legend at 80x24, a selected invalid row drawn as red blocks on a grey bar, and a too-small message that was itself cut |
| v83 | Report polish (dark, phone, privacy, print): the agent timelines are drawn twice, a wide drawing and a narrow one for phones, so their 12 px text stays above 11 px from a 320 pixel window up (it was 7 px), a bar label that does not fit inside a bar goes beside it or shortens to the count, a contrast test (`internal/report/contrast_test.go`) computes every text and bar color of the report in the light, dark and print schemes (and the white label on the untagged and let-through fills, 3.99:1 and 4.40:1, became black), the Inputs table, the Compared line and the input problems of the HTML and Markdown name a file by its base name and never by its absolute path (the JSON keeps the names), "1 launch", "1 request", "1 tool call" and "1 agent" are singular (a golden test covers it), the Markdown has one blank line before every heading and a full stop after each What to do title, a report with refused gateway requests has an entry for them instead of "Nothing stands out", and the print stylesheet keeps every finding, list item and chart whole (checked with Chrome `--print-to-pdf`) (done) | Findings 6, 21 and 28 of the UI review: black axis text on the dark card, a "3 requests, 3 refuse" label cut off, a phone drawing at 7 px, `/home/you/telemetry/reconcile.json` in a file made to be sent around, "1 launches", a title that ran into its text, a missing blank line before a heading, "Nothing stands out" next to 17 refused requests, and a print layout nobody had looked at |
| QW4 QW5 QW6 QW9 | Quick wins on shipped detection and card features: RFC 8785 number formatting for Agent Cards (v51), the OWASP id lists pinned in `rules/testdata` and the ids in the osquery pack (v45), Wazuh rules and an osquery query for `enforced` records (v40), quoted `--flag "value"` spellings in the generated rules (v41) (done) | A card with a non-integer number that could not be signed; OWASP ids that were typed and never checked; stop and failure records with one Wazuh rule between them and no ids in the osquery pack; a bypass flag in quotes that no rule saw |
| QW1-QW3 | Quick wins on shipped features: `doctor` checks the hash chains of the launch, action and (`--gateway-log`) gateway logs (first broken link, age of the last checkpoint, records no checkpoint covers); gzip input in `dashboard --fleet` directories, `reconcile --input` and `audit import`, and gzip or deflate response bodies when the gateway counts tokens; a circuit breaker for `watch --enforce=stop` and `enforce --stop` (`--max-stops`, a refusal to stop anything when most verified agents turn expired in one pass, `enforce-suspended` records) (done) | `doctor` that called a log with an edited record "writable"; compressed snapshots and OTLP files that were skipped or refused; a gateway that counted a gzip response as unknown; an enforcer that a clock 10 years ahead would turn into a mass stop |
| v79 | Plain-word vocabulary and component rules: `internal/ui/reasons.go` is the one table of reason and finding codes and their words, generated into the dashboard's `reasons.js` and a table in `docs/dashboard.md`, and read by the report and `top`, so a code is a tooltip, a `<code>` or a bracket in a detail line and never the text of a page; "Claim invalid" on every chip, tile and heading; `top` tabs named Agents, Launch log, Activity timeline and Approvals like the navigation (with short forms in a narrow terminal), and the old `#/log`, `#/pending`, `#/reconcile` and `#/activity/<id>` addresses still open; one filter bar (`AT.filterBar`) on Agents, Tags, Launch log, Hosts and Gateway; the link, stat tile and chart rules; the Launch log and Overview charts pick their bin from the span of the data and label the tallest bar; the Overview's approvals card lists only what waits (done) | Findings 12, 13, 22, 23 and 24 of the UI review: `launcher-not-genuine` beside "Not a genuine launcher", three kinds of filter bar, "Invalid" and "Claim invalid" for one verdict, one 15-minute block for two minutes of launches, and an Overview approvals card that said what the Approvals page said |
| v39 | MCP, skill, hook and rules-file inventory with artifact hashes, a signed allow-list published through the registry, and drift: `agent-tag inventory`, `allow`, `scan --inventory` (done) | Agent inventory that stopped at the process: no view of the MCP servers, skills, hooks and rules files an agent loads, no hash of the artifact itself, no way to say which are approved, and no finding for a hook a repository plants |
| v42 | Tamper-evident logs and an evidence bundle: `seq` and `prev` on the launch, action and gateway logs, signed checkpoints, `agent-tag audit verify`, `evidence export` and `evidence verify` (done) | Logs that anyone with the account could edit, delete, reorder or cut off without a trace; no way to hand an auditor the logs, the reconcile output and the tags as one file that checks offline |
| v69 | Flaky Windows tests fixed at the cause: an approval lasts at least its `--ttl` (its end was truncated to the second), the attach test tells a reused process id's records apart by session, a CLI clock for tests, and a weekly and on-demand `-count` flake hunt on Windows that keeps failures (done) | Three tests that failed `main` on the Windows runner: `TestApprovalHook/after_its_time`, `TestApprovalEndsAfterItsTime`, `TestAttachContract/amp`; a shipped rounding bug (`--ttl 1s` could end in milliseconds); no job that looked for the next flake before CI did |
| v70 | Code scanning findings closed and Best Practices evidence prepared: the five CodeQL alerts of the first scan fixed in the code (`JWKThumbprint` builds its JSON with the encoder, the gateway refuses a credential as a session field and escapes the session id it logs, the Defender reader range-checks a process id), `scripts/validate-integrations.sh` installs its one Python tool from a requirements file pinned by version and hash, the CodeQL job fails on an open high or critical alert (`scripts/codeql-gate.sh`), `docs/openssf-best-practices.md` answers each of the 67 passing criteria with a link (a test keeps it complete), `SECURITY-INSIGHTS.yml` (schema 2.2.0, checked with `cue vet`), and a "Security fixes" section in the release-notes stub and the release guide (done) | 12 open code-scanning alerts that gated nothing, one of them critical; a Scorecard `PinnedDependencies` finding; no answer sheet for the OpenSSF Best Practices badge and no way for release notes to name a fixed vulnerability |
| v58 | Offline verification of foreign agent identity tokens: `internal/jose` (JWS, JWKS and SPIFFE bundles, no new dependency), `agent-tag token verify`, `--identity-token` on `run`, `wrap` and `attach`, the `identity: required` binding, `link: verified` in `scan`, `reconcile`, the passport, the dashboard and `top`, and `gateway --require-identity-token` (done) | A tag that names a SPIFFE ID or an Entra agent id and nothing that checks the agent really holds it: a link was a claim, and nothing separated a verified identity from a typed one |
| v61 | Cloud and background coding agents: the tag claims `identities`, `repos` and `requesters`; `reconcile --input github-audit:<export>` (GitHub enterprise and organisation audit logs, JSON or NDJSON) and `--input git:<repository>` (commits and their trailers) give each agent session and commit a verdict (`verified`, `other-owner`, `claim-invalid`, `untagged`); a catalog `identity` member and class `cloud` with the documented actors, authors and trailers and their sources; the findings `cloud-agent-untagged` and `cloud-agent-workflow-write`; a "Cloud agents" section in the report and the fleet view (done) | Agents that run on a vendor's servers (Copilot's coding agent, Cursor's Cloud Agents, Devin, Jules, Codex cloud) that no endpoint control could see and nothing judged: their pull requests were as anonymous as the pull request of anybody with a token |
| v60 | AuthZEN 1.0: the hook (PreToolUse), the gateway (per request) and `run` (per launch) ask an AuthZEN policy decision point (`authzen: {url, timeout, on_error, cache_ttl}` in the hook and gateway policy) with the verified agent as subject, the tool or route as action and resource, and the verdict, the scope result, the launch id and the framework ids as context; the PDP's `context.reason` is in the refusal and in the chained log (`denied:authzen`, `authzen-denied`); `agent-tag pdp serve` answers `/access/v1/evaluation`, `/evaluations` and `/.well-known/authzen-configuration` from the tag's signature, expiry, revocation and scope, the hook deny rules, a halt and a gateway policy file (done) | Policies that could only be written in agent-tag's own files: a team that decides with Cedar, CEL or OPA could not govern a tag's tool calls, and LiteLLM, Envoy or an MCP gateway could not ask what agent-tag knew about one |
| v59 | Shared Signals: `internal/ssf` (SET, subjects, signing with EdDSA or RS256, transmitter, receiver), `agent-tag ssf serve\|receive\|emit\|flush\|status\|clear\|verify\|jwks`, the `ssf-push` connector target, `revoke` and `watch --enforce` sending CAEP `credential-change` / `session-revoked` and RISC `credential-compromise` to push, poll and file receivers, a received revocation honoured by `watch --enforce` and the gateway (`ssf-revoked`), an optional WISE profile, and `publish` writing the transmitter metadata (done) | A revocation was a fact agent-tag knew and nothing else did, and an identity provider that disabled an agent could not stop its processes on a machine |
| v66 | Docs truth pass after v0.35.0: SECURITY.md, GOVERNANCE.md, CONTRIBUTING.md, `limits.md` and the getting-started page say that `v0.35.0` exists and which versions get fixes; the README, SECURITY.md and the specification say what limit 7 says about revocation (`watch --enforce=stop` ends a running agent, opt-in); the README capability table has a **Since** column (`v0.35.0` or `main`) and the `go install ...@main` alternative; the quick start shows the output of `issue` under `issue`; the two broken tables of the CLI reference render; `mkdir -p` before the completion scripts, bash for `gen-man.sh`, `--out` for the release build in `install.md` (done) | A new user installed `v0.35.0` and met `unknown command` on 13 commands the README presented as available, a security reviewer found a policy that said no release existed, and the README said a revoked agent keeps running although v40 stops it |
| v67 | Executable docs: an end-to-end test (`e2e/docs_test.go`) runs the commands of the README ("Try it in 60 seconds", "Quick start"), `getting-started.md` and `onboarding.md` in a sandbox account against the built binary, with `sh -c "echo hello"` for the agent, and compares the output the pages show with the real output (ids, times, paths and process ids are placeholders); a marker comment in front of every `sh` and `text` block says run, output or skip with a reason; `TestCLIReferenceMatchesHelp` checks `docs/reference/cli.md` against `agent-tag man` in both directions (a documented command or flag that does not exist, a command or flag that is neither on the page nor on the list of flags left out on purpose); both run in the `test` job on Linux, macOS and Windows in a few seconds; the page now documents `--home` and the bindings, `--pub`, `--revocations` and `--host` flags of `issue`, `verify` and `run` (done) | The commands of the README were checked once by hand (the audit of round 2) and nothing kept them true: a renamed flag or a changed output line would have reached a new user first |
| v71 | Fuzz the parsers of untrusted input: 67 native fuzz targets in 26 packages (every reconcile telemetry reader, the launch, action, gateway and chain log readers, receipts, the DSSE and in-toto BOM verifier, status lists, approval records, the agent-config parsers of `inventory`, and `reconcile` itself); `scripts/fuzz.sh` takes `--shard K/N` and `--check-docs`, the `fuzz` workflow runs eight slices so the weekly 5-minute run covers every target inside the job limit (done) | SECURITY.md puts a crafted telemetry export, launch log, gateway log or catalog file that crashes the process in scope and only 11 targets, none of them a reader of those files, existed |
| v72 | Five-minute quickstart and three new examples: `docs/quickstart.md` (install, `init`, `run`, `top --once`, `scan`, `report`, `revoke`, with the output of every command, run by v67's test) and `examples/05-revoke-a-running-agent.sh` (`watch --enforce` in report mode, then `--enforce=stop` ends a revoked agent and its child, an untagged agent is left alone), `06-human-approval.sh` (a `git push` held by a `require_approval` rule, `approve`, one use, `audit verify`, a signed evidence bundle that fails when a byte changes) and `07-config-drift.sh` (`inventory baseline` and `diff`, a signed BOM that stops verifying, `scan --inventory`, `report`), run with the other four by `TestExamples` in under 90 s each; the examples now run with `HOME` and the working directory in their scratch directory (done) | the README still sent a new reader to four scenarios that show nothing of v38, v39, v40, v42, v49 or v52, and had no page that walks the first five minutes |
| v68 | CI speed and hygiene: `ci.yml` has a concurrency group (a new push cancels the run of a pull request, never one of `main`), `timeout-minutes` on every job of every workflow, a `merge_group` trigger (also in `lint.yml`), a `changes` job (`scripts/ci-changes.sh`) that lets a documentation-only change skip the matrix, the containers, the Windows jobs and the release build while every check keeps its name (matrix jobs run and skip their steps), and a `docs-tests` job that still runs the tests that read Markdown; the six `build` jobs are replaced by one `release-candidate` job whose artifact `reproducible` (`check-reproducible.sh --use-a`), `install.ps1` (`test-install.ps1 -ReleaseDir`) and the gateway image consume instead of building their own; a Linux `race` job (`go test -race` over the unit packages); the two-minute wait of the installer test for Windows is gone (done) | A push to a pull request left 24 jobs of the replaced run running, a hung test would have burned six hours, a typo in the README ran the Windows, macOS and container jobs, three jobs compiled the release again, and no test ran under the race detector although the gateway, sidecar and dashboard are concurrent |
| v73 | EDR detection lab (Elastic) in Docker Compose: `docker compose -f deploy/demo/compose.edr.yaml up --build --abort-on-container-exit` starts Elasticsearch 9.5.7 and a `lab` container that creates an owner key and a tag, provisions least-privilege identities, runs a tagged agent, an impostor that copies the tag id behind a launcher that is not agent-tag and an untagged agent while a sensor ships their ECS process events, runs `reconcile --from es --push es-lookup`, and prints one `verified`, one `claim-invalid` and one `untagged` with the hits of the shipped `agent-tag-llm-egress-verdicts` rule; CI job `edr-lab` runs it with `scripts/validate-edr-lab.sh`. Found on the way: `reconcile --from --push` printed a `fix: run 'agent-tag doctor'` line after every progress line (done) | The reconcile story (an EDR records a claim, only the owner can check it) had to be read, not seen; the Elastic connector was tested against fixtures and a bare container, never with a live tagged agent, an impostor and a rule that uses the verdicts |
| v74 | Documentation site, built in CI and not published: `scripts/build-docs.sh` turns `docs/` (and the README files it links to) into a static site with the navigation of `docs/README.md`, search that works from a folder, light and dark colours, the CLI reference and the 85 manual pages, with Zensical as the generator (pinned by version and hash); `scripts/docsite` stages the pages and checks the HTML (links, anchors, search index, nothing from the network); the `docs` workflow uploads the folder as an artifact; no page under `docs/` changes (done) | A reader on GitHub gets files, no search, no sidebar and no manual pages; the comparable projects publish a site (trivy, falco, sigstore, grype) |
| v78 | One verdict language: `internal/ui/tokens.go` is the one table of the five verdict classes (invalid ×, untagged !, other ◇, verified ○, mine ✓), the gateway decisions (`traffic.through`, `refused`, `error`, `would-refuse`), the approval states and the severities, with light and dark colours and, for the verdicts, the terminal colours and bar fills; `go generate ./internal/ui` writes it into a region of the dashboard's `app.css`, the report's `tokens_gen.go`, the terminal UI's `tokens_gen.go` and one table in each of `docs/dashboard.md`, `docs/top.md` and `docs/report.md`; `top` gets a fifth class (verified, `○`) and the same glyphs and hues, and draws the fleet bar with a fill per class in every theme; the report puts the glyph before every verdict badge, tile and swatch, in print too; "Let through" is the same green on Gateway, Fleet (it was grey) and Overview; tests fail when a verdict of `internal/reconcile` has no class on a surface, a generated file is stale or a colour pair loses its contrast (done) | The same verdict had three palettes and two glyph sets (`○` meant verified in the browser and untagged in the terminal, other owner was violet, blue or cyan), `top` had four classes, and the fleet bar was colour only in four of five themes |

### v2: Honest baseline

- The marker no longer contains the signed tag. It is mode `0600` and carries launch metadata: a
  random `launch_id`, the launcher's process creation time, the launched executable's path and
  SHA-256, and the account.
- The signed tag reaches the agent's environment only with `--export-token` (implied by
  `--header-env`, which now warns that the header is a replayable credential).
- A launch log (`launches.jsonl`) records `start`, `stop` and `refused` launches with process ids
  and creation times that join with EDR process events.
- `agent-tag list` shows a marker as `running` only when its process is alive, started when the
  marker says, and runs this agent-tag binary; otherwise `unverified` or `stale`, with the reason.
- Each machine remembers the newest revocation list per key and refuses older ones.
- README and spec state what each EDR actually records and what agent-tag does not prove.

### v3: Tag format 2

- A token format based on compact JWS (EdDSA, `typ` `agent-tag+jwt`) with a 128-bit key
  fingerprint as `kid` and in the tag id (`agt2_<fingerprint>_<random>`), so any JWS library can
  verify it and key ids cannot be ground to collide. Version 1 tags keep verifying unless the
  machine policy sets `min_version: 2`. Revocation lists are JWS too (`agent-tag-rl+jwt`) and
  carry their signing time; `revoke --refresh` re-signs an unchanged list.
- Optional bindings, enforced by the launcher before it starts the agent (exit 125, `refused` in
  the launch log) and later by the reconciler: allowed accounts (`uid:`, `sid:`, `user:`,
  `upn:`), executables (SHA-256, Authenticode publisher or macOS signer, Apple team id), hosts and
  launch modes, plus links to other identity systems (Microsoft Entra Agent ID, SPIFFE ID, OIDC
  subject). Scripts are checked by their interpreter, as the OS runs them, and recorded.
- A machine policy in an administrator-owned directory: a trust bundle that replaces per-user
  trust and `--pub`, fail-closed revocation freshness (`require_revocations.max_age`), a minimum
  format version and extra accepted launcher hashes. The directory is fixed per OS (no
  environment override) and refused when non-administrators can write it.
- Moved to v6, where they are used: default tags. The trust bundle is the list of allowed owners.

### v4: Registry

- A static, signed registry (served over HTTPS, from a directory, a file share or git) of an
  owner key, its issued tags, its revocation list and the launcher hashes the owner vouches for.
  A signed `index.jws` lists every file with its SHA-256 and carries a sequence number, an expiry
  and a `next_update`. No server software is needed.
- `agent-tag publish` writes it. `agent-tag pull` fetches, verifies and caches it, and rejects
  tampered, older, expired and mismatching data. `verify` and `run` resolve a tag by id from the
  cache, so the signed tag need not be on the machine, and revocation lists in the registry reach
  every machine that pulls.
- An org trust bundle, signed by an org key (`agent-tag bundle`, `agent-tag trust --org`), lists
  the owner keys to trust and the registries to pull, so machines trust one key instead of every
  owner's.
- Machine policy gains `registries` (what `pull` without arguments fetches), `org/*.pub` and a
  machine cache written by `pull --machine`. Deviation from the first plan: freshness reuses
  `require_revocations.max_age` (a fresh unexpired index carrying the same list makes it current)
  instead of a second `max_age` for registries.
- Still true: revocation applies at launch, on machines that pulled, and published tags are
  public material that bindings must limit. The user cache can be rolled back by the user within
  the validity of its documents.

### v5: Reconciler

- `agent-tag reconcile` reads process telemetry exported from Defender, Sysmon, osquery, Elastic
  and Falcon, plus the launch log, through a normalized process event with a documented JSON
  schema. It builds process trees, and decides per agent process: `verified` (mine),
  `other-owner`, `claim-invalid` with the reason (launcher not genuine, unknown tag, bad
  signature, expired, not yet valid, revoked, binding mismatch on host, user, executable or
  launch mode) or `untagged`. Descendants such as MCP servers inherit their agent's verdict.
- A launcher is genuine only when the telemetry recorded its image hash in the owner's
  `launcher_hashes`, the machine policy or `--launcher`, or a valid signature of an accepted
  publisher. The launch log is self-reported, so it is a join key and never evidence. Validity
  and revocation are judged as of the process start.
- The agent catalog v2 (`catalog/agents.json`, replacing `rules/agents.json`) adds original file
  names, shims, interpreter markers, vendor signers and LLM API domains. The detection rules
  are checked against it.
- Outputs: JSON (schema version 1), a CSV lookup table for EDRs and a Markdown summary, byte for
  byte deterministic. Export queries for Defender and Falcon ship in `rules/`.
- Golden tests per input format over one shared scenario, an end-to-end test of a real launch,
  and a CI benchmark of a million events.
- Deviations from the first plan: `other-owner` is a verdict of its own, and `not-yet-valid` is a
  reason of its own. The adapters are tested with synthetic exports written from vendor
  documentation; none has seen live tenant data. v8 runs the rules on real engines (a Kusto
  emulator, Sysmon on Windows) but still on synthetic or CI data: there is no live tenant.

### v6: Attach mode

- `agent-tag attach`, run from the agents' own hooks, binds running agents that were not started
  through `run` to a tag. It reads the hook input of Claude Code, Codex, Gemini CLI, Copilot CLI,
  Cursor and OpenCode, finds the agent as the nearest catalog process above it, takes the tag
  from `--tag` or the machine policy's new `default_tags`, verifies it with the launch binding
  `attach:<kind>`, and writes a marker keyed by the agent's process and an `attach` launch log
  record with the agent's session id. It is silent on stdout, fail-open unless `--fail-closed` or
  the policy's `attach_fail_closed`, and checked against a time budget in CI (100 ms at first, one
  second since v30).
- `agent-tag wrap` for IDE wrapper settings such as Claude Code's `claudeProcessWrapper`: `run`
  with the binary and arguments passed through unchanged, launch mode `wrap`.
- `agent-tag integrate <agent>` writes per-user or managed configuration for the six agents and
  states which can enforce it. `run` and `wrap` merge `agent_tag.id`, `agent_tag.kid`,
  `agent_tag.launch_id` and `gen_ai.agent.name` into `OTEL_RESOURCE_ATTRIBUTES`.
- The reconciler takes an attach process as a launcher of the agent above it: validity as of the
  attach, bindings against the recorded agent, the first valid attach of several wins, and a
  `run`/`wrap` launch keeps its own verdict. Rows carry the launch mode.
- Contract tests feed every agent's documented hook input to `attach`; the generated Claude Code
  settings validate against the published schema and Codex `requirements.toml` is parsed. The
  manual checklist for real Claude Code and Codex is in [attach.md](attach.md).
- Deviations from the first plan:
  - GitHub Copilot CLI is listed as enforceable: its policy hooks (`policy.d/`) cannot be
    disabled by users per its documentation. Gemini CLI, Cursor and OpenCode stay claims.
  - Fail-closed cannot block a session in any agent (session-start hooks never block). For Claude
    Code and Codex it adds the same attach on `UserPromptSubmit`, which blocks prompts; for the
    others `integrate --fail-closed` refuses.
  - A hook cannot change the running agent's environment, so for attached agents the
    OpenTelemetry attributes come from configuration (`integrate` sets Claude Code's managed
    `env` and prints OpenCode's service environment) and carry no launch id.
  - The Windows wrapper for the Claude Code VS Code extension is not generated (a `.cmd` may not
    start from the extension's setting); the managed hook covers the extension there.
  - Nothing here has run against a live agent. Hook inputs, settings paths and enforcement are
    from vendor documentation read on 2026-12-04.

### v7: Local tracker

- `agent-tag scan` verifies the running agents from the operating system's own process table,
  without an EDR: `/proc` on Linux, `sysctl` and `codesign` on macOS, Toolhelp32,
  `QueryFullProcessImageName`, `GetProcessTimes` and WinVerifyTrust on Windows. It hashes the
  images of the agents and launchers, runs the snapshot through the v5 reconciler with this
  machine's trust (keys or machine policy, pulled registries, revocation lists, its own build as
  a genuine launcher), and prints mine, other owner, claim invalid and untagged agents with the
  processes they started, or reconcile's JSON with `--json`. `--events` writes the snapshot as
  normalized events for `reconcile --input events:`.
- `agent-tag watch` scans every interval and appends `agent-start`, `agent-change` and
  `agent-stop` records with the verdicts to the launch log, one writer per log, without repeats
  across restarts.
- `agent-tag list --revoked [--cdb]` lists the revoked tag ids this machine knows, as a Wazuh CDB
  list with `--cdb`.
- Content: the osquery pack `rules/osquery/agent-tag.conf` (catalog agents with parent,
  grandparent, hash and claimed tag; launchers; `process_envs` for `AGENT_TAG_ID` on Linux and
  macOS; the marker directories), and the Wazuh rules `rules/wazuh/agent-tag_rules.xml` for the
  launch log, with a rule for tag ids in the CDB list of revoked tags.
- CI on Linux, macOS and Windows runs four stub agents at once (genuine `run`, the lab's fake
  launcher, a stolen tag launching the wrong binary, an untagged `claude`) and checks the four
  verdicts of `scan --json`; on Linux and macOS it installs osquery 5.24.1 and runs every pack
  query with `osqueryi --json`; on Linux it runs `wazuh-logtest` in a `wazuh-manager` 4.14.11
  container on sample launch log lines and a real refused launch of a revoked tag.
- Deviations from the first plan:
  - No Wazuh decoder of its own: Wazuh's built-in JSON decoder decodes the launch log lines, and a
    custom decoder could not take precedence over it. The rules match on its fields
    (`decoded_as json`).
  - The stolen-tag case runs through an older genuine build that did not enforce bindings (a stub
    vouched for with `--launcher`), because today's launcher refuses the wrong binary before it
    starts it.
  - Scan cannot verify attached agents: the attach process is gone by the time of any snapshot,
    and the launch log that names it is self-reported. They are `claim-invalid`
    (`launcher-not-genuine`) with a detail that says so; reconcile with an EDR verifies them.
  - The osquery Windows marker query has not run in CI (osquery is installed on Linux and macOS
    only). The environment query is asserted on Linux only, as the acceptance criterion asks;
    whether osquery reads another process's environment on macOS without root is not
    established. Nothing ran on a live osquery fleet or Wazuh deployment.

### v8: Detection content v2

- Defender rules that read reconcile's lookup table, each in an `externaldata` variant and a
  Microsoft Sentinel watchlist variant that differ only in their source block: agents whose claim
  failed (`claim-invalid`), agents that are not verified (`agent-not-verified`, including
  processes the last reconcile did not see), verified owners (`inventory-owners`), and Defender's
  own local AI agent inventory (`AgentsInfo`) annotated with verified owners by device, account and
  agent (`agentsinfo-owners`).
- Near-real-time (Continuous) Defender rules on one table: a launcher (a process named agent-tag,
  or any process with a `run`, `wrap` or `attach --tag` command line) whose SHA-1 and SHA-256 are
  not in your list of builds, and an agent-tag initiating process without a valid signature, for
  organizations that sign their own builds.
- Revoked-id content from one command, `agent-tag list --revoked --format csv|falcon|elastic|cdb`:
  a scheduled Defender rule over `externaldata`, a Falcon Custom IOA rule (API JSON and terraform),
  an Elastic indicator match rule on `process.args`, the Wazuh CDB rule of v7, and a Sigma rule.
- An LLM-egress heuristic for custom and unknown agents: processes that are neither browsers nor
  editors and talk to a model API host, from Defender `DeviceNetworkEvents` (without an accepted
  verdict), Sysmon Event 22 (Sigma), Falcon `DnsRequest` joined to `ProcessRollup2`, and Elastic
  Defend DNS events (with an optional `LOOKUP JOIN` on the verdicts). The agent catalog gained the
  providers' model API hosts, browsers and editors for it.
- Sigma is the canonical form where it can express a rule: the untagged-agent rule per operating
  system with its `product` fixed, a launcher-hash rule on Sysmon's `Hashes`, the revoked-id and
  egress rules, and a minimal Sysmon configuration for all of them.
- CI:
  - every KQL file runs in the Azure Data Explorer (Kusto) emulator on synthetic Defender tables
    built from the reconcile scenario (every attack case, with the lookup table reconcile writes
    for them) and must return exactly its expected rows; `externaldata` reads the fixture CSVs
    over https, and the watchlist variants read Sentinel's `_GetWatchlist` function body;
  - on a Windows runner with Sysmon 15 and the shipped configuration, the v7 scenarios, a refused
    launch of a revoked tag and a program resolving a model API host run for real, and Chainsaw
    hunts through the exported log with the Sigma rules: the launcher-hash rule fires for the fake
    launcher, the untagged rule for the untagged agent, the revoked-id rule for the refused launch
    and the egress rule for the program, and the genuine `run` and `wrap` launches fire nothing but
    the inventory rule;
  - `sigma check` and conversions of every Sigma rule to Kusto, Splunk and ES|QL with pinned
    pySigma backends.
- Settled by the emulator: the v1 rules' `has " run "` needs a space on both sides of `run`, so it
  matches any space-delimited `run` (`agent-tag verify run --json`) and misses one at the end of
  the line; it is not the bare term `has "run"`. The rules now find launches with the claim-shape
  regular expression reconcile uses, which also finds `wrap`: the v1 rules reported an agent that
  `agent-tag wrap` started as untagged.
- Found on the way: the npm package markers (`@anthropic-ai/claude-code`) have slashes and Windows
  command lines backslashes, so the KQL rules never recognized an agent run by `node` on Windows
  through its package path. The KQL rules compare a copy with the backslashes turned into slashes,
  and the Windows Sigma rule lists both forms.
- Deviations from the first plan:
  - `other-owner` counts as verified in `agent-not-verified` by default (a key the organization
    trusts on purpose); one list in the rule changes that.
  - `agentsinfo-owners` is a hunting query, not a detection: `AgentsInfo` has no `ReportId`. It
    matches devices by their first host label and accounts without domain, because the inventory
    and the process events spell them differently, and it reads the name column as `Name` or
    `AgentName`, because Microsoft's two pages disagree.
  - The foreign-tag, inventory, marker and revoked-id Sigma rules stay OS-generic: their logic is
    the same everywhere, and your key ids and revoked ids then live in one file.
  - The Kusto emulator talks only TLS to `externaldata` URLs; CI gives it a throwaway CA.
  - `pySigma-backend-kusto` still needs pySigma 1, so the Kusto conversion runs in its own pinned
    environment; Defender has no DNS table, so the egress rule converts to Sentinel's ASIM DNS.
  - Falcon's "Block Execution" disposition id is not published; the IOA rule ships with Detect.
    Its pattern length limit is not published either; `--max-pattern` splits long lists.
  - Chainsaw, not Hayabusa: it reads plain Sigma with every modifier the rules use.
- Not validated: no rule has run against a live Defender, Sentinel, Falcon or Elastic tenant
  (captain decision: no live tenant). The Linux and macOS Sigma rules are only converted; the
  Falcon and Elastic content is only checked to parse; the marker rule runs in the Sysmon test but
  is not asserted. The project's builds are not code-signed, so the signature rule is for
  organizations that sign their own.

### v9: Connectors

- `agent-tag reconcile --from <source> --push <target>`, once or `--interval`, with sources and
  targets named in a connector configuration file ([docs/connectors.md](connectors.md)).
- Pull adapters over HTTP with time windows, paging, checkpoints and 429 back-off (`Retry-After`,
  CrowdStrike's `X-RateLimit-RetryAfter`): Defender through Microsoft Graph `runHuntingQuery` with
  client credentials, Elastic through ES|QL, the Wazuh indexer (Sysmon event 1 and launch log
  records, point in time and `search_after`), Falcon Next-Gen SIEM and LogScale query jobs, and
  osquery results log files. Each source pulls only what is new since its checkpoint into a spool of
  normalized events; the verdicts cover the whole lookback (24 hours, the window of the Defender
  verdict rules). The pulled records go through the same adapters as `--input`.
- Push targets that replace their content with the verdicts of the run: a Sentinel watchlist, a CSV
  at an HTTPS URL for `externaldata` (Azure Blob SAS), an Elastic lookup index (`_bulk`, then the
  rows of other runs removed), a Wazuh CDB list by launch id with rules 100830-100833 that read it,
  a Falcon Next-Gen SIEM or LogScale lookup file (or a CSV for a manual upload), and the optional
  deployment of the Defender verdict rules as custom detections through Graph.
- Secrets only from the environment or files (`env:NAME`, `file:PATH` with `$VAR` expansion for
  systemd credentials); literal secrets are refused; every resolved secret and every access token
  is redacted from all output, and URLs lose their query in messages. Connectors talk HTTPS only
  (plain http to loopback only) and have no option to skip certificate verification.
- Recipes: a scheduled GitHub Actions workflow, an Azure Function (PowerShell timer trigger, Flex
  Consumption) and a systemd service with a timer, plus an example configuration of every
  connector type.
- CI: contract tests per connector against `httptest` servers that replay the documented response
  shapes (paging or slicing, 429 with `Retry-After`, expired tokens, partial failures), the scenario
  fixtures pulled through each source with the expected verdicts, a redaction test of the real
  binary against servers that echo credentials in their errors, and a job that pulls the Elastic
  Defend fixture from a single-node Elasticsearch 9.5.7 container through ES|QL, reconciles, pushes
  the lookup index and checks that a `LOOKUP JOIN` returns exactly the unverified agents of the
  scenario. The Wazuh job gained the verdict-list rules.
- Deviations from the first plan:
  - A run in which any source failed pushes nothing: the targets keep the last complete run. A
    lookup without the failed source's processes would be wrong, not just stale.
  - `--since` and `--until` pull one fixed window without checkpoints, for first runs, backfills and
    investigations.
  - Defender custom detections are in Graph v1.0 now (not beta), with a client-chosen id; only
    `claim-invalid`, `agent-not-verified` and `llm-egress` are detections (the inventory queries
    are hunting queries).
  - The Sentinel watchlist is replaced by delete and create, because the documentation does not
    say that a create over an existing watchlist replaces its items: the verdict rules see no
    watchlist for the moment between the two. Local uploads are limited to 3.8 MB; larger lookups
    go through `https-csv` and `externaldata`.
  - ES|QL has no paging and returns at most 10,000 rows: the Elastic source queries time slices and
    splits a slice whose page is full. The default query returns whole documents (`METADATA
    _source`), because a `KEEP` of a field no queried index maps is an error.
  - The Wazuh CDB list is keyed by launch id, the only field a Wazuh rule can look up that names a
    launch: untagged agents, which have no launch id, cannot be in it. Wazuh's default Sysmon event 1
    rule has level 0, so the source reads the archives index, or a local rule must lift event 1.
  - The Falcon lookup file is `agent-tag-lookup.csv`, the name the shipped Falcon query already reads.
  - The rules package's tests became an external test package: the connectors embed the shipped
    export queries and rules, and the tests run the CLI.
- Not validated: no connector has run against a live Defender, Sentinel, Falcon, Elastic or Wazuh
  tenant (captain decision: no live tenant); the Defender and Falcon runbooks describe the first
  live run. The recipes have not been deployed. The Elastic integration ran against 9.5.7 only.

### v10: Gateway

- The delegation chain: `agent-tag device init` creates a device key, the owner signs a device
  delegation with `agent-tag delegate --device <device.pub> --host <name> [--tag <id>] [--ttl 30d]`,
  `agent-tag device install` stores it under `delegations/`. The launcher generates a per-launch
  key and a launch certificate (1 hour by default, at most 24) signed by the device key, or by
  the owner key in personal mode, which is the report's "owner key as the device key". The
  private launch key lives only in the sidecar's memory. `agent-tag revoke agd_...` revokes a
  delegation through the new `delegations` member of revocation lists (version 2; older verifiers
  ignore it).
- The sidecar: `run --proxy <gateway URL>` and `wrap --proxy` (with `--proxy-ca`,
  `--proxy-cert-ttl`, `--proxy-listen`, `--proxy-max-body`) start a loopback proxy behind a random
  path secret, set `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GOOGLE_GEMINI_BASE_URL` and
  `AGENT_TAG_PROXY`, and replace `{agent-tag-proxy}` in the agent's arguments for Codex, which
  ignores `OPENAI_BASE_URL`. Each request is signed with RFC 9421 over `@method`, `@target-uri`
  and `content-digest` with `created` and `nonce`; the chain travels in `Agent-Tag-Token`,
  `Agent-Tag-Delegation` and `Agent-Tag-Launch`. Responses, event streams included, pass through
  unbuffered. The sidecar never forwards an unsigned request. The start record of the launch log
  gains a `gateway` member.
- `agent-tag gateway`: a reverse proxy with the verification library as the public Go package
  `gateway`. It verifies the chain against the trust of its store (registries and revocation lists
  included, reloaded every minute), enforces freshness and nonce uniqueness, runs in `observe` or
  `require` mode, strips the proof before the vendor sees it and writes one JSON line per request
  with tag, owner, launch id, host, device and session id. With `--authz` it is an authorization
  endpoint instead; [docs/integrations/](integrations/) has an Envoy `ext_authz` configuration and
  a LiteLLM custom auth hook ([gateway.md](gateway.md)).
- The reconciler joins gateway logs on the launch id (`reconcile --gateway-log`): per-launch LLM
  usage, and the findings `unknown-launch`, `host-mismatch` and `no-gateway-traffic`.
- Spec section 14 ("Launch proof") with a worked test vector that a Go test checks, and section
  13.6 (gateway logs). CI also checks the signatures of the real sidecar with an independent
  Python RFC 9421 library (`scripts/validate-httpsig.sh`).
- Deviations from the first plan:
  - The `X-Agent-Tag` header is not accepted by the gateway as a proof: a request that carries it
    and no signature is `claim-invalid` (`malformed`).
  - Verification runs before route matching and after reading the body, so a request with no
    route is logged with its verdict. An untagged request is decided before the trust is loaded.
    A malformed `Signature-Input` without any agent-tag field counts as untagged, because other
    systems' signatures are not claims.
  - The gateway drops `Forwarded` and `X-Forwarded-*` toward the upstream and adds none.
  - A launch certificate that does not parse reports `launch-cert-invalid`, before a host binding
    failure of the tag. A certificate without delegation whose signer is not the tag's key is
    `undelegated-device`.
  - `mine` is logged only for `verified` and `other-owner`. Errors that are not verdicts have the
    codes `agent_tag_no_route`, `agent_tag_body_too_large`, `agent_tag_upstream_error` and
    `agent_tag_bad_path`; an untagged refusal has `agent_tag_untagged`. Paths with `.` or `..`
    segments get 400.
  - The first trust load must succeed for the gateway to start; later failures give
    `verifier-unavailable` for requests that carry a proof.
  - `--proxy` replaces the base URL variables only when it is given, and format 1 tags are
    refused with exit 125 and a `refused` launch log record, as when no signer is available.
  - The reconciler's `hosts` is an array (the distinct hosts the gateway recorded for a launch),
    and its fixture is a dedicated `gateway.launches.jsonl`.
  - The gateway log file is not reopened on SIGHUP (rotate with copy-truncate or restart).
  - The LiteLLM hook raises `ProxyException` with the endpoint's status (401, 403 or 503).
- Not validated, and not done: the gateway and the sidecar ran only against local fake upstreams,
  not live vendor APIs. The Envoy configuration has not been run through `envoy --mode validate`
  (no container runtime where it was written). The nonce cache is per instance and in memory.
  The Agent Passport mapping in spec 14.9 comes from the draft, not from an implementation.
- Still open: release signing and code-signed binaries (the report's parallel track 4.4; no
  releases are published), and the report's "Beyond v10" items: a privileged attestation daemon
  with TPM or Secure Enclave keys, a SPIRE workload-attestor bridge, and artifact tagging for
  cloud agents. No hosted gateway exists.

### v11: README and docs index

- `README.md` is a landing page of about 180 lines: a one-sentence pitch, the problem, a Mermaid
  diagram from tag issue through launch to the verdicts of reconcile, the gateway and scan, a quick
  start that is the same on Linux, macOS and Windows (the output shown comes from a real run), a
  capability table with one row per feature linking to its page, a short list of the honest limits,
  and CI, license, Go version and platform badges.
- [docs/README.md](README.md) is the documentation index, grouped by what the reader wants to do
  (start, tag agents, verify and detect, network side, reference, project), with one line per
  page.
- Nothing was dropped: every table and section that left the README is on a page under `docs/`
  (see v12). The README now has at most one line per version in its capability table; details
  live in the docs.

### v12: Docs reorganisation and link check

- The long README sections became pages: [Getting started](getting-started.md),
  [CLI reference](reference/cli.md), [Bindings](reference/bindings.md),
  [Machine policy](reference/policy.md), [Registry](registry.md), [What EDR sees](edr-traces.md),
  [Limits and test status](limits.md), [Defender and Entra Agent ID](comparison.md) and
  [Development](development.md). The rules table, the list of what CI proves and the agent list
  moved into [Detection content](detection.md) ("Rules at a glance"); the note on key ids and owner
  names into [Reconcile](reconcile.md). Sections that the feature pages already covered
  (connectors, scan, attach, gateway) stayed where they were.
- `scripts/linkcheck` is a Go program (standard library only, no network) that checks every
  relative link and `#anchor` of every Markdown file, with GitHub's anchor rules and case
  sensitivity. It runs in `scripts/check.sh` and in the `docs` job of CI. External `http(s)` links
  are not checked, so CI does not depend on other sites.
- Found by the check: `docs/connectors/wazuh.md` linked to `scan.md` instead of `../scan.md`.
- Deviations from the first plan: the README quick start installs with `go install` because no
  releases are published; a tag id still has to be copied from the output of `issue`, because a
  command that works unchanged in bash, PowerShell and cmd would need three variants.

### v13: CLI output

- Human output is built from one small layer (`internal/cli/ui.go`): aligned tables with a bold
  header row, `key: value` blocks with aligned values, and status words coloured green, yellow or
  red. Colour is used only when the stream is a terminal, `TERM` is not `dumb` and `NO_COLOR` is
  empty; never with `--json`. Each stream decides on its own (`list | less` stays plain, errors on
  a terminal are coloured). `AGENT_TAG_COLOR=always|never` is an extra override that `NO_COLOR`
  beats. Data stays on stdout and unstyled (a token is never painted), progress and errors go to
  stderr.
- `--json` is one flag with one meaning on every command that prints data (`version`, `keygen`,
  `issue`, `verify`, `revoke`, `trust`, `list`, `scan`, `watch`, `reconcile`, `publish`, `bundle`,
  `pull`, `device`, `delegate`, `integrate`, `doctor`). `run`, `wrap`, `attach` and `gateway` print
  no data of their own. With `--json` errors are `{"error", "fix"}` on stderr.
- Every error is the problem on one line and `fix: ...` on the next, from a table of rules
  (`internal/cli/errors.go`) that matches the error and names the command or setting to change;
  flag errors point to `agent-tag <command> -h`. A test runs failing commands of every kind and
  fails when an error has no fix line.
- The exit codes (0 ok, 1 failed, 2 usage, 125 launch refused, 126, 127) are documented in one
  place, [Output and exit codes](reference/output.md#exit-codes), printed by
  `agent-tag help exit-codes`, and a test keeps that page equal to the table in the code.
- Golden-file tests (`internal/cli/testdata/golden`, rewritten with `go test ./internal/cli -update`)
  pin the human output of keygen, verify, list, revoke, doctor and the error cases.
- Deviations: the colour check uses the terminal ioctl (Linux, macOS, BSD) and the console mode
  (Windows, where virtual terminal processing is switched on) instead of a library, so the module
  gains no dependency. `-h` still prints to stderr, as before. The golden tests that print file
  paths and permissions run on Linux only; the formatting tests run everywhere.

### v14: Doctor

- `agent-tag doctor` prints a pass, warn or FAIL checklist in six sections, each warning and
  failure with a fix: keys and their permissions (a private key readable by group or others
  fails), the machine policy and the trusted keys and bundles, the age of every pulled registry and
  revocation list against `require_revocations.max_age`, attach hooks for each supported agent
  found on the machine (on `PATH` or by its directory in the home directory), whether the launch
  log and marker directory are writable and free of stale markers, and the clock. Details:
  [doctor](doctor.md).
- It changes nothing but a temporary file that proves a directory writable. `--json` prints the
  same checks; the exit status is 1 when a check fails (`--strict`: also on a warning).
- The clock check is local: an unset clock (before 2025) or one behind something the machine
  recorded (a list or registry signed in the future, the launch log's last write) fails. It makes
  no network request, so a clock that is wrong but consistent passes.
- The hook check recognises a hook by the text `agent-tag` and `attach` in the settings file the
  integration generator names for that agent; it does not parse the vendor's format and has not
  seen a live installation of any of them.

### v15: Terminal UI

- `agent-tag top`: a live full-screen view of the agents on this machine, from the same scan and
  reconciler as `scan` and `watch`, so the verdicts are the same. One row per agent with its verdict (mine, other trusted owner, claim that does not hold,
  untagged), agent, owner, purpose, tag id, process id and uptime, worst verdicts first, refreshed
  every 3 seconds by default (1s to 1m, `+` and `-`), in the background so a slow scan never
  freezes the keys.
- Sort (`s`, `S`), filter by verdict (`f`), search as you type (`/`), a detail pane for the selected
  agent (verdict and why, the whole tag id, owner, launch mode and launcher, account, image and
  hash, reconciler notes, the process tree), full-screen detail (Enter), pause and refresh now
  (`p`, `r`), notes of the scan (`n`), a help overlay and a help bar of the keys that work now.
- It adapts to the terminal: the columns drop out in order on a narrow one, the detail pane shrinks
  or goes away on a short one, a terminal under 40 by 6 gets a message, the window size is followed
  within 250 ms. Redraws write only the changed rows. Text from processes and logs is cleaned of
  control characters and bidirectional overrides before it is drawn; command lines are never
  drawn.
- Without a terminal on stdin and stdout, or with `--once`, it prints one plain table (the same
  columns, no escape sequences, the reasons of invalid claims below it) and exits 0.
- The terminal layer is `golang.org/x/term` (the Go project; the one new dependency of this
  step) and `golang.org/x/sys`, which was already one: raw mode, the alternate screen, key parsing
  (CSI and SS3 arrows, paging keys, split UTF-8), and on Windows virtual terminal processing and
  the UTF-8 code page. The terminal is restored on quit, `SIGTERM`, `SIGHUP`, a closed terminal
  and a panic of the view.
- Tests: the model and the view run against a fake terminal (`internal/tui/tuitest`) with golden
  screens at several sizes (`internal/tui/testdata`, also the screenshots of
  [docs/top.md](top.md)), the run loop with scripted scans, failures and panics, and an e2e test of
  the real binary on a Linux pseudo-terminal.
- Not validated: no job drives a real terminal on macOS or Windows (the unit tests and the build
  run there); the Windows console setup has not been seen on a console.

### v16: top: log and gateway tab, themes

- A second tab in `top` for the launch log: the recent records newest first (`start`, `stop`,
  `refused` with the reason, `attach`, and the `agent-*` records of `watch` with their verdicts),
  read incrementally as the file grows, filtered by kind (`f`), searched (`/`), shown in full
  (Enter). `--launch-log` names another file.
- With `--gateway-log` (repeatable) `g` on that tab shows the gateway view: the correlation of
  `reconcile --gateway-log` (per launch the requests, forwarded, rejected, last request and the
  verdict of the launch, and the findings `unknown-launch`, `host-mismatch` and
  `no-gateway-traffic` first), reread when the file changes and every 30 seconds.
- Color themes: `ansi` (the terminal's palette, the default), `dark`, `light`, `contrast` and
  `mono`; `--theme`, `$AGENT_TAG_THEME` and `t` in the interface. `NO_COLOR` (non-empty) and
  `TERM=dumb` select `mono`, which keeps bold and reverse video and nothing else; naming a theme
  is an explicit request and wins over `NO_COLOR`, as no-color.org allows. Every verdict has a
  symbol and a word, so no meaning depends on color. `--charset` and the locale choose Unicode or
  ASCII symbols and lines.

### v17: Web dashboard

- `agent-tag dashboard` serves a read-only web page of the machine on `127.0.0.1` (port 0 by default): the
  agents running now with their verdicts (the scan of `scan`, shared for two seconds between requests),
  the tags and revocations (`list --tags`, `list --revoked`), the launch log, an overview, and the pages
  of v18. HTML, CSS and plain JavaScript are embedded in the binary with `go:embed`: one file per page,
  no framework, no build step, no CDN, no external font.
- The guard: it refuses a `--listen` address that is not on the loopback interface (exit 2, before a
  socket opens) unless `--allow-remote` is given together with `--token-file`, checks the address the
  socket really got, and accepts only requests whose `Host` is its own address (DNS rebinding) and
  that carry the token: a random 128-bit token in the printed URL, which the first visit turns into an
  HttpOnly SameSite=Strict cookie before redirecting to a URL without it; `Authorization: Bearer` also
  works. GET and HEAD only. Every response, errors included, has a Content-Security-Policy of
  `default-src 'none'` plus this origin for scripts, styles, images and fetches, `nosniff`,
  `no-referrer`, `frame-ancestors 'none'` and `same-origin` resource and opener policies. The scripts
  write text with `textContent` only; a test fails on `innerHTML`, inline script or style, `eval` and
  any external URL in the embedded files.
- Pages: overview (one status sentence and the next action, verdict counts that link into the agents
  page, what needs attention, tag health, recent launches), agents (search, verdict filters, sorting,
  grouping, a plain-language reason for every reconcile reason code, the process tree, markers for
  agents that appeared, changed or went away since the last scan, windowed rows, keyboard shortcuts,
  filters in the URL hash), tags and revocations (status with an expiry bar, revocations joined to
  their tags, the command to renew or revoke shown as text) and the launch log (a start and a stop
  joined into one launch with its exit code and duration, refusals with the reason, an activity strip,
  load more).
- Cheap to run: responses carry strong ETags and `Cache-Control: private, no-cache`, so a refresh of
  unchanged data is a 304 of a few hundred bytes (an unauthenticated request never gets one); text is
  gzipped; one scan runs at a time and a slow one is answered from the last result within 30 seconds
  while it finishes; a failing scan serves the last good one for two minutes, marked stale; polling
  stops in a hidden tab and backs off on errors.
- Tests: the guard matrix (every route against every wrong or missing credential, methods, Host
  forms, fetch metadata, odd paths, listen addresses and token files), payloads with hostile text,
  the static files, and an end-to-end test of the real binary (`e2e/dashboard_test.go`).

### v18: Reconcile and gateway views, themes, phone, accessibility

- `--report <file>` shows a reconcile report (the JSON of `reconcile --format json`, `--out` or
  `scan --json`) and `--gateway-log <file>` a gateway log. The files are named only on the command
  line, are read again when they change, and an unreadable or foreign-schema file shows the error and
  the command that makes a good one. The Reconcile page leads with findings grouped by reason (agents
  that claim your own key first), a per-device breakdown, the gateway usage and the gateway findings;
  the Gateway page adds up the log (let through, refused, errors, bytes), draws requests over time with
  refusals hatched, and filters requests by decision, verdict, reason and agent.
- Light and dark follow the operating system. The layout works from 320 pixels: tables become cards
  under 720 pixels and the filters fold behind one button. Every foreground and background pair of the
  tokens reaches 4.5:1 (3:1 for borders and rings) in both themes, checked by a script that computes the
  contrast of the rendered pages; status is a word and a shape, never only a colour.
  Keyboard: a skip link, visible focus rings, focus moves to the page heading on navigation, shortcuts
  that stay quiet while typing. Reduced motion, forced colours and print are handled.
- Review: every page was checked in a real browser at 1280 and 390 pixels in both themes; the
  screenshots are in [docs/img/dashboard](img/dashboard/) and listed in [Dashboard](dashboard.md).
- Not done: the dashboard has one shared token and no accounts, it does not terminate TLS, and it never
  writes (no revoking or issuing from the page). Forced-colours mode was reviewed in the CSS, not run in
  a browser, and the end-to-end test has not run on macOS and Windows runners before CI.

### v19: Onboarding wizard

- `agent-tag init` sets up one account on one machine in five steps (owner, owner key, trust, first
  tag, agent hooks), each with a one-line explanation, and ends with the exact next commands. In a
  terminal it asks; with `--yes` it takes flags and defaults and does not read standard input;
  without a terminal and without `--yes` it exits 2 instead of guessing. `--interactive` reads the
  answers from standard input, `--json` prints what it did.
- The state directory and `keys/` are created `0700` before the first key is written, the private
  key is `0600`, and init prints the mode (on Windows it says the files inherit the profile
  folder's permissions). The owner key is the only key in the store, the one named by `--key`, or a
  new one, and is trusted. `--trust` and `--org-trust` add other owners' keys, and a machine policy
  in force is reported.
- The first tag is bound to this account and this host (`--any-user`, `--any-host` drop that),
  verified before init reports it, and found again by the next run: init is idempotent, prints
  `Already set up, nothing changed.` and rewrites only hook files whose content changed.
- Agent detection looks for an executable on `PATH` or a configuration directory in the home
  directory for the six agents of `integrate`. For the ones chosen (`--attach auto|<list>`, or a
  yes or no each when asked) the generated hook files go into `integrations/<agent>/` of the state
  directory. init never edits an agent's own settings; it prints where each file belongs.
- Terminal detection is a real tty check (`x/sys`: termios on Unix, the console mode on Windows),
  not "is a character device", which `/dev/null` also is.
- Tests: unit tests for key creation and permissions, idempotence, trust, bindings, hooks and the
  interactive path; an end-to-end test of the real binary (`init`, `init` again, `verify`, `list`,
  `run`); the same steps as a shell script in the CI test job on all three operating systems.
- Deviations from the first plan: "trust setup" is the owner's own key plus `--trust` and
  `--org-trust`; pulling a registry stays a separate command, because it needs a source init cannot
  guess. Hook configuration is written next to the state, not merged into the agent's settings,
  because no vendor documents a safe merge and a wrong one would break the agent's configuration.

### v20: Shell completion, consistent help, man pages

- `agent-tag completion bash|zsh|fish|powershell` prints a script that completes commands,
  subcommands, every flag with its help text, fixed values, tag ids and key ids (from the store,
  through the hidden `agent-tag __complete`) and files. The bash script needs no
  `bash-completion` and runs on bash 3.2.
- One table (`internal/cli/help.go`) holds the summary, example and optional description of every
  command. `agent-tag help [command]` and `<command> -h` print a usage line, the description, the
  flags in an aligned table with double dashes and an example. The completions and the man pages
  are generated from that table and from the commands' own flag sets, read by running each command
  with `-h`, so no list of flags is kept twice.
- `agent-tag man --out <dir>` writes `agent-tag.1` and one page per command; `scripts/gen-man.sh`
  writes them to `docs/man/` and `--check` verifies them.
- Guards: the command list and the table must agree; every example must run a command with flags
  that command has; `docs/man` must equal the generated pages (`TestManPagesAreUpToDate`); the man
  pages must render with groff without a warning (Linux); the bash completion is exercised with
  real completion calls; CI loads the zsh, fish and PowerShell scripts into those shells and asks
  them to complete.
- Deviations from the first plan: help for explicit `-h` goes to standard error, like every error
  (the flag package's convention), except `agent-tag help <command>`, which prints to standard
  output. The zsh completion is checked by loading it (`compinit`), not by driving a completion,
  which needs a pseudo terminal.

### v21: Reproducible release builds

- `scripts/build-release.sh` builds the static binaries for Linux, macOS and Windows on amd64 and
  arm64 (`CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `-buildid=`, `GOAMD64=v1`,
  `GOARM64=v8.0`) and writes `SHA256SUMS` (the format `sha256sum -c` reads) and `BUILD-INFO` (the
  version, commit, `SOURCE_DATE_EPOCH`, Go version and flags, so a rebuild can start from it).
  The version, the commit and the build date (from `SOURCE_DATE_EPOCH`, by default the commit
  time) are stamped into the binary; `agent-tag version` prints them with the Go version and
  platform. Development builds still print `agent-tag dev`.
- `go.mod` pins the toolchain (`toolchain go1.27.4`). The script refuses any other Go, and CI's
  `setup-go` reads the same line, so a release and its rebuild use one compiler.
- `scripts/check-reproducible.sh` builds every target twice, the second time from a copy of the
  tree in another directory with an empty build cache, another time zone, locale and umask, and
  requires every byte to match. A control build with another `SOURCE_DATE_EPOCH` must differ, so
  that the comparison cannot pass vacuously. The `reproducible` CI job runs it and keeps the
  result as a CI artifact (not a release).
- Deviations from the first plan:
  - The release assets are bare binaries (`agent-tag-<os>-<arch>[.exe]`), not archives: nothing
    to make deterministic, and the installers, Homebrew and Scoop all take a file as it is.
  - `-buildvcs=false`: Go's own VCS stamping would put the dirty state and commit time of the
    checkout into the binary and make a build from a source tarball differ from one in a clone.
    The commit is stamped explicitly instead.
- Not validated: reproducibility was checked between two builds on Linux x86-64 (and in CI), not
  across operating systems or Go versions; a different toolchain gives different bytes by design.

### v22: Verified installers, packaging templates, gateway image

- `install.sh` (Linux and macOS) and `install.ps1` (Windows PowerShell 5.1 and PowerShell 7)
  download one release asset and the release's `SHA256SUMS`, and install the binary only when its
  SHA-256 equals the manifest entry. A mismatch, an asset missing from the manifest, a malformed
  or ambiguous entry and a missing manifest end with exit status 1 and nothing written; an
  existing install stays as it was. Plain `http://` is refused except to loopback; `--base-url`
  (`-BaseUrl`) takes a mirror or a directory. The binary is renamed into place, so a running
  agent-tag is replaced atomically.
- `packaging/homebrew/agent-tag.rb.in` and `packaging/scoop/agent-tag.json.in` are templates;
  `scripts/render-packaging.sh` fills them from a release's `SHA256SUMS` and checks that no
  placeholder is left and that the output parses (jq, ruby). `packaging/docker/Dockerfile` builds
  the gateway as a distroless static image that runs as a non-root user, from the same script, so
  its binary equals the release binary for the same inputs.
- CI: `install.sh` on Linux and macOS and `install.ps1` in both PowerShell editions run against a
  release built from the tree (good installs from a directory and over loopback HTTP, and each
  refusal); the `gateway-image` job builds the image, compares its binary with the release
  binary and sends an unsigned request to the running container.
- `docs/install.md` describes the installers, what the check proves, how to rebuild and compare a
  release, and the steps for a maintainer to cut one. Nothing is published by any script or job.
- Deviations from the first plan: the formula and the manifest are rendered by a script rather
  than edited by hand, because each release has six hashes to fill in.
- Not done: no release, tag, package or image has been published; no tap, bucket or registry
  repository exists. The formula and the manifest were not run through `brew audit` and
  `scoop checkver`, and the image build ran only in CI. `install.ps1` was exercised on PowerShell 7
  for Linux (with a stand-in for the Windows environment) and in CI on Windows, not on a Windows
  machine by hand. The checksum is fetched from the same place as the binary: it catches
  corruption and a mismatched mirror, not a compromised release (release signing is still open).

### v25: Passport export and identity links

- `agent-tag export passport <tag>` renders a tag and, with `--launch`, one launch from the launch
  log as the claim set of an Agent Passport (draft-le-agent-passport-03, read 2026-12-05):
  `iss`, `sub` and `cnf` for a holder key, `agent_controller`, `agent_build` with the model, the
  digest of the tag's policy (JCS, RFC 8785) as `config`, tools, and the launched executable's
  hash as `code`, aliases for the tag id, the SPIFFE ID and the Entra Agent ID, and agent-tag's
  own `agent_tag` claim. `--sign` signs it with the owner key as an `agent-passport+jwt`.
  `export verify` checks one offline: the draft's validation steps that need no network, the
  signature against this machine's trust, and the join to the tag (valid, not revoked, same key,
  does not outlive it, links match), as a table of `ok`, `fail` and `skip` checks.
- `issue --spiffe-id` and `--entra-agent-id` write the two links and refuse a value of the wrong
  shape. `verify` (also in JSON), `scan` and the Markdown report of `reconcile` show them for
  verified agents, and mark a malformed value.
- `run`, `wrap` and `integrate` add `gen_ai.agent.id` (the tag id) next to `gen_ai.agent.name` to
  the OpenTelemetry resource attributes, following the registry of the OpenTelemetry GenAI
  conventions, which moved to its own repository.
- Spec section 15 (links, claim mapping, the checks of `export verify`) with a worked example that
  a Go test checks against the text; [Standards interop](standards.md) for users.
- Deviations from the first plan:
  - The model of an agent is not known to agent-tag, so `--model` is required; the controller and
    the issuer are required for the same reason. A passport had no `status` claim: there was no
    Token Status List here (v44 added one).
  - The holder key is the owner key unless `--holder` names one. The per-launch key of the
    sidecar lives in memory only and is never exported.
  - The draft's issuer metadata and controller document are not fetched (offline only);
    `--controller-doc` takes the saved document, and without it the check is `skip`.
  - The alias syntax (`agent-tag:<id>`, `entra-agent-id:<guid>`) is agent-tag's: the draft says
    only that aliases are informational. The canonicalizer refuses non-integer numbers instead of
    implementing ECMAScript number formatting (the Agent Card has its own, QW4).
  - `gen_ai.agent.description` and `gen_ai.agent.version` are not set: the purpose of a tag is not
    something to put in a variable every child process reads.
- Not validated: no Agent Passport relying party exists to present a passport to, SPIRE and Entra
  were not asked about the ids, and the digest and thumbprint arithmetic of the vector was
  recomputed with OpenSSL and Python only.

### v26: Key directory

- `agent-tag publish` also writes `.well-known/http-message-signatures-directory`: a JWK Set of
  the owner key and of the device keys of the delegations the owner signed that are valid and not
  revoked, with the RFC 7638 thumbprint as `kid` (what Web Bot Auth requires of a directory at the
  well-known URI), `nbf` and `exp` for device keys, and the agent-tag fingerprint and role as
  extra members. Publishing again drops the key of a revoked or expired delegation. `delegate`
  keeps a copy of what it signs in the owner's store (`issued/`) for that.
- `publish --authority <host>` signs the directory for that host the way Web Bot Auth appendix B
  recommends (`"@authority";req` and `"content-digest"`, `created`, `expires`, `keyid`, `tag`
  `http-message-signatures-directory`) with the owner key, and writes the four header lines a
  server sends with it. The proof lives as long as the index.
- Spec sections 15.5 and 15.6 with a worked example (directory, signature base, headers) checked by
  a Go test against the text; a verifier in `internal/registry` (`ParseDirectory`,
  `VerifyDirectoryProof`) that the e2e test runs against a real publication with a delegated
  device.
- Deviations from the first plan:
  - The directory is not listed in the signed index: index paths cannot start with a dot, and the
    index is what `pull` verifies. Trust in the directory is trust in TLS, as in Web Bot Auth.
  - The possession proof covers the owner key only; a device's private key is not the publisher's
    to sign with. The draft says one signature per key SHOULD be provided.
  - The directory lists the keys that certify launch keys, not the per-launch keys: those are
    ephemeral and arrive in the launch certificate. A Web Bot Auth verifier therefore cannot
    verify the sidecar's request signatures from the directory alone, and the launch proof is not
    a Web Bot Auth signature (spec 14.9).
  - `gateway` does not read the directory yet; it uses the store's trust and registries.
- Not validated: no Web Bot Auth verifier has read the directory, and the directory signature was
  not checked with an independent RFC 9421 library (the response form with `;req` needs a request
  context the Python library of section 14.8 does not take).

### v27: Gateway operations

- `/healthz` (liveness) and `/readyz` (readiness: not ready while the trust cannot be loaded, and
  while draining for shutdown) on the gateway's listener or on `--ops-listen`. `/metrics` in the
  Prometheus text format, written with the standard library only: requests by verdict, owner, route
  and decision; a duration histogram by route; failed proofs by reason; policy denials; bytes,
  in-flight requests, reloads, trust and policy state, log writes and rotations.
- Reload on SIGHUP, on a flag file (`--reload-file`, for Windows, which has no SIGHUP) and on
  `POST /reload` of a loopback ops listener. A reload rebuilds the trust, reads the policy file and
  reopens the log; the timer still rebuilds only the trust. `--check` loads everything and exits.
- Graceful shutdown: `/readyz` turns 503 first, `--drain-delay` lets a load balancer notice,
  `--shutdown-timeout` bounds the wait for requests in flight (streams included), a second signal
  ends the process.
- Decisions and deviations:
  - The `owner` label is set only for a valid proof and bounded to 256 values: the claims of a
    failed proof are chosen by the client and must not create series.
  - `/metrics` is not served on a non-loopback gateway listener (it names the owners) unless
    `--ops-listen` gives it a listener of its own; with `--authz` nothing is served on the
    gateway's listener, where every path is a check request.
  - A failed trust reload makes the gateway not ready (it refuses proofs anyway). A failed policy
    reload does not: the previous policy stays, so a typo cannot open the gateway or take a fleet
    out of rotation.
  - The timer reload does not read the policy: a policy changes only when the operator says so.
  - The probes and the reload endpoint have no authentication; they are meant for a loopback or
    network-restricted listener, and `POST /reload` refuses non-loopback clients.
- Not validated: the systemd unit (`deploy/systemd/agent-tag-gateway.service`) passes
  `systemd-analyze verify` but was not run as a service; the Kubernetes probes in the docs and the
  Prometheus queries were not run against a live Prometheus, only the exposition format was checked
  for syntax by a test.

### v28: Gateway policy and log rotation

- `--policy FILE`: a JSON policy for `require` mode. Deny rules (first match denies) and allow
  rules (one must match, if there are any) over the owner, owner key, agent, kind and purpose of
  the verified tag and the start of the request path, so a rule can name a route or one model of
  it. A refusal is 403 `agent_tag_policy_denied`, not forwarded; the log has `policy`,
  `policy_rule` and `policy_reason`. Observe mode logs the outcome and forwards, which is how to
  try a policy before enforcing it.
- `--log-max-size` and `--log-keep`: the gateway rotates its log file itself (`FILE`, `FILE.1`, ...)
  without splitting or dropping a record; SIGHUP reopens the file for an external rotator, which
  closes the v10 limitation that the file was never reopened.
- `docs/gateway.md` has the Operations and Policy sections: metrics table, reload, shutdown, a
  logrotate and a Kubernetes example, and an example dashboard (PromQL, `jq` and KQL queries).
- Decisions and deviations: policy files are JSON, not YAML (the module has no YAML dependency);
  there is no `models` matcher on the request body (a path prefix covers the vendors that put the
  model in the path; reading bodies for authorization is a larger step); a policy matches
  names, so two trusted owners with the same display name need `owner_keys`.
- Not done: a policy over request content or rate, per-owner quotas, and sharing the nonce cache
  between instances.

### v23: Agent catalog

- `catalog/agents.json` is format 2: Aider, Goose, Crush, Amp, Cline, Continue, Roo Code, Kiro CLI,
  Qwen Code, Windsurf (Devin), Droid, Mistral Vibe and Kimi Code join the seven agents of v8
  (Claude Code, Codex, Gemini CLI, Copilot CLI, Antigravity, OpenCode, Cursor CLI). New optional
  members: `class` (`cli`, `desktop`, `editor`, `extension`), `executables` (install path per OS,
  how it got there, and the source) and `defender_name`. Every entry cites a project's own
  documentation, manifest or source for its process names, install paths and model hosts, read on
  2026-12-04 and 2026-12-05.
- `agent-tag catalog [list|search|show] [--attach] [--class] [--json]` lists and searches the
  catalog. See [catalog.md](catalog.md).
- Not validated, and not done: nothing was checked against a live install of any agent; renamed
  binaries evade the lists. Aider, Qwen Code and the Continue CLI are scripts and are recognized
  by command line. Roo Code is an extension with no process of its own.

### v24: Attach coverage

- `agent-tag integrate` generates the hook or plugin for 11 more agents (Goose, Crush, Kiro, Qwen
  Code, Cline, Amp, Droid, Kimi Code, Mistral Vibe, Antigravity, Windsurf), 17 in all. The one table of
  what each agent supports, `internal/integrate/support.go`, says per agent whether an
  administrator can enforce the hook, how a user gets around it, and whether `--fail-closed` blocks
  anything; `agent-tag catalog show` and [attach.md](attach.md) print it, and a test fails for a
  catalog agent that has no entry. `--managed` is refused, with the reason, where the agent has no
  administrator-owned location. Aider, Continue and Roo Code have no hook and are said not to be
  attachable.
- OpenCode's managed plan is now marked enforced, because the vendor documents managed settings as
  the highest-precedence level (it was "not documented").
- The detection rules are generated from the catalog: `go run ./cmd/rulegen` rewrites the lists
  of the KQL, Sigma, Sysmon, CrowdStrike, osquery and Elastic content between `GENERATED` markers, and
  `go test ./rules` fails on drift. The Windows Sysmon job starts an untagged fake of every catalog
  agent and requires the Sigma rule to fire for each.
- Not validated, and not done: every hook format comes from vendor documentation, none was run
  against a live agent, and the Kusto emulator and Sysmon CI jobs did not run for this change
  locally. Hook formats change often. Amp's plugin API and the Cursor, Kiro IDE and OpenCode 2.x
  surfaces stay unverified.

### v29: Fleet report

- `agent-tag report` ([Fleet report](report.md)) builds one report from `scan --json`,
  `reconcile --format json` (with or without `--gateway-log`) and raw gateway logs, and writes it as
  one self-contained HTML page and a Markdown file (`--out <dir>`, `--html`, `--md`, or Markdown on
  stdout), and as JSON with `--json` (`report.json` in `--out`). Without files it scans this machine first, so `agent-tag report --out fleet/` is the whole
  workflow on a laptop.
- Sections, in both formats: the verdict totals; the untagged and foreign agents first, each with
  its reason, host, process, account and tag id; a "what to do" list written from the verdicts
  (revoke a stolen tag, vouch for a launcher build, pull a registry, tag an untagged agent, switch
  the gateway to `require`), most urgent first; a table per owner and per host with a verdict mix
  bar and, with gateway data, requests and rejections; a timeline of launches as stacked bars plus
  the latest launches; the model API traffic and findings; the verified agents; the inputs and
  their problems.
- The HTML is inline CSS and inline SVG: no script, font, image or link to another site, and a
  `Content-Security-Policy` of `default-src 'none'` that makes the browser enforce it. It follows
  light and dark, turns its tables into rows and its timeline into fewer wider bars on a phone, and
  has a print stylesheet. Everything that came from telemetry is escaped (an e2e test feeds it
  markup), and bidirectional text controls are removed.
- Checked in Chrome (desktop width, a 390 pixel phone, dark scheme, and Chrome's print to PDF);
  the screenshots are attached to the pull request.
- `--fail` makes `report` exit 1 when any agent is untagged, foreign or invalid, for a job that
  should alert; `--generated-at` pins the time for reproducible output.
- Not done: Firefox and Safari were not tried. Merging reports of several hosts is by process
  identity only (device, process id, start time), so two scans of the same host a minute apart
  count a long-running agent once, but reports from hosts that name themselves differently count
  twice. The report has no history: comparing two reports is a diff of two files (v47 adds the fleet view with history, host identity by device id, and `report --compare`).

### v30: End-to-end hardening

- `e2e/fleet_test.go` runs one scenario through the real binary: the owner issues a bound tag and
  publishes a registry served over HTTP; an analyst on another home trusts the key, pulls and
  verifies by id; three agents run (a genuine launch, a fake launcher that claims the same tag, an
  agent nobody launched); the analyst scans, reconciles the scan's process snapshot with the
  owner's launch log, and builds the report from the scan, the reconcile report and a gateway log.
  It checks the verdict of each agent in the reconcile report, the sections and the self-contained
  property of the page, `report -` from stdin, `--fail`, `--md -`, and `report` without files.
  CI runs it as its own step on Linux, macOS and Windows and attaches the report it built.
- `e2e/surface_test.go` walks every command that `agent-tag help` lists: it prints its usage for
  `-h`, exits 2 for an unknown flag, and has a row in `docs/reference/cli.md`, so a command cannot
  be added without its documentation.
- Flaky tests: three tests assumed that a few seconds of wall clock were enough between two
  commands (a revocation list fresh for 3 s in `TestMachinePolicy`, an index fresh for 6 s in
  `TestMachinePolicyRegistries`, an index valid for 2 s in `TestRegistryRejects`). A loaded runner
  can break that. They stay, because freshness is only testable in real time, but each now
  refreshes or republishes and retries up to four times when the failure is exactly the one that
  says the data had grown stale, and fails at once on anything else.
- The earlier red CI runs in the history were real defects (Windows line endings in a spec check, a
  file mode on Windows, emulator start-up while the Kusto rules were written), not flaky tests, and
  were fixed in their own pull requests.
- The flake found by running the e2e package repeatedly was `TestAttachContract`: it failed a
  wall-clock assertion (attach within 100 ms, the best of three hooks) at 112 ms on a loaded
  machine. The limit is now one second, which still catches a hook that has become slow, and the
  measured time is logged; the 100 ms stays the documented target.
- `go build` of the binary under test ran about 35 times per run, and one build stalled for more
  than four minutes on a busy machine. The default binary is now built once per test process; the
  few tests that need build flags (the machine policy directory) still build their own.

### v33: Community and project health files

- [CONTRIBUTING.md](../CONTRIBUTING.md): setup (the pinned Go toolchain, optional tools), the design
  constraints (no new module dependency), `scripts/check.sh`, the test layout, the generated files
  and how to regenerate them, commit and pull request conventions, recipes for a catalog agent, a
  detection rule and a command, and how versions and this roadmap work.
- [SECURITY.md](../SECURITY.md): supported versions (the latest commit on `main`, as there is no
  release), private reporting through GitHub security advisories, what is in and out of scope
  (the documented [limits](limits.md) are out), and response intentions without a service level.
  [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) is Contributor Covenant 2.1 unchanged except for the
  enforcement contact; [SUPPORT.md](../SUPPORT.md) and [GOVERNANCE.md](../GOVERNANCE.md) say where
  to ask and who decides.
- `.github/`: issue forms for a bug, a feature (and questions), a detection rule and a new agent for
  the catalog, with `blank_issues_enabled: false` and links to the documentation, the support page
  and the private security form; a pull request template with a checklist that includes "what was
  not verified"; `CODEOWNERS`. `.editorconfig` states the whitespace rules the repository already
  follows (tabs in Go, two spaces elsewhere, LF).
- [CHANGELOG.md](../CHANGELOG.md) in Keep a Changelog format with one hand-written section per
  step, v1 to v30, from the history and this roadmap, each linked to its pull request.
- Deviations and decisions:
  - No contact address anywhere: reports go through GitHub. GitHub's **private vulnerability
    reporting** was **not enabled** on the repository when this was written, and a pull request
    cannot enable it (it is a repository setting). SECURITY.md and the Code of Conduct therefore say
    what to do when the form is not offered (a public issue with no details that asks for a private
    channel). Enabling it removes the fallback.
  - The changelog's versions are roadmap steps, not releases: no tag exists to compare, so the
    links point at the pull requests. When the first release is cut, its section replaces
    `Unreleased` and the links become tag comparisons.
  - There is one maintainer, so CODEOWNERS, the review rule and the "becoming a maintainer" path in
    GOVERNANCE.md are written for that, not for a committee.
- Not done: CI workflows and release automation (other steps own them), labels, branch protection,
  GitHub discussions and any repository setting. The issue forms assign the existing `bug` and `enhancement`
  labels; a form cannot create a label. The forms and the template
  were checked as YAML and Markdown and by the link check, not rendered by GitHub before merge.

### v35: Release automation

- [`.github/workflows/release.yml`](../.github/workflows/release.yml) runs when a maintainer pushes
  a `vX.Y.Z` tag, and, from the Actions tab, as a dry run that publishes nothing. `plan` refuses a
  tag that is not on `main`, has no successful CI run, already has a release or has no notes;
  `build` builds the six binaries twice (`scripts/check-reproducible.sh --version`, build A is the
  release) and writes `SHA256SUMS`, an SPDX SBOM (Syft, pinned) and the Homebrew and Scoop files;
  `image` builds the gateway image for `linux/amd64` and `linux/arm64`, checks that the binary in
  each is the release binary, and for a release pushes it to `ghcr.io/petrhromadka/agent-tag-gateway`
  as `X.Y.Z` and `latest`, signs it with cosign and attests its provenance; `release` signs
  `SHA256SUMS`, the SBOM and the installers with cosign (keyless), attests the six binaries (SLSA
  build provenance) and the SBOM with `actions/attest`, creates a **draft** release, downloads it,
  runs `scripts/verify-release.sh` and `install.sh` on the download and only then publishes it.
  The version reaches the binary through the existing `-ldflags -X main.version`.
- **Version scheme** (decided here, [Releasing](releasing.md#version-scheme)): before 1.0 the minor
  version is the highest roadmap step a release includes, so `v0.35.0` is `main` after step v35 and
  a patch is a fix of that step. Steps v1 to v34 are not tagged afterwards (no one built or signed
  those commits); the first release lists them all in its notes. 1.0.0 waits for a compatibility
  promise and a live-tenant validation, not for a step number. `agent-tag version` prints
  `roadmap step vN` for such a release and `version --json` has `roadmap_step`; a development or
  1.x build has neither.
- `scripts/release-notes.sh` writes the release notes from `CHANGELOG.md`: a section of the version
  itself, or for `v0.M.0` the roadmap-step sections since the previous release tag, newest first, with
  relative links made absolute and a verification block with the exact `cosign` and `gh` commands. A
  release without its section stops in `plan`. `scripts/verify-release.sh` checks a downloaded release:
  hashes, every `.sigstore.json` signature against the identity of the workflow at that tag, build
  provenance, the binary's reported version. `scripts/test-release.sh` and the CI job
  `release-scripts` (with actionlint over both workflows and shellcheck) keep these from rotting.
- [Releasing](releasing.md) has the exact maintainer steps, what to do when a step fails, the one-time
  repository settings, the verification commands and the dry run. [Install](install.md), the
  contribution guide and the governance page point to it.
- The dry run was run on the branch before the pull request (a temporary `push` trigger, removed
  afterwards, because a workflow is not dispatchable before it is on the default branch): runs
  [47605695244](https://github.com/petrhromadka/agent-tag/actions/runs/47605695244) and
  [47606239638](https://github.com/petrhromadka/agent-tag/actions/runs/47606239638) built all six
  binaries twice with the same bytes, the SBOM and the image for both architectures, signed the
  files with a throwaway key and verified them with `scripts/verify-release.sh`, and installed the
  binary with `install.sh` from the files.
- Deviations and decisions:
  - The dry run signs with a throwaway key and no transparency log entry: keyless signing writes to
    the public Rekor log, which is publishing. The release workflow differs only in that step and
    in the attestations and the push.
  - The SBOM is Syft's, of the six binaries as built (modules, standard library, hash of each
    binary), not a hand-written generator: standard tooling, pinned, and nothing to maintain. It
    attaches to the binaries as an attestation through their checksums.
  - A draft first, then publication after verification, so that a failure leaves nothing visible.
  - Actions are pinned by commit, `permissions` start empty and are granted per job, and inputs
    reach shell steps only through environment variables.
  - The image digest is not promised to be reproducible (timestamps are clamped to
    `SOURCE_DATE_EPOCH`, but this was not compared across builds); the binary in it is.
- Not done and not validated: the **keyless signatures, the artifact attestations, the push to
  ghcr.io and the draft download and publication have never run**, because each needs a real tag or
  writes to a public record; the first release is their test, and `docs/releasing.md` says what to
  do if one fails. `verify-release.sh` was exercised with a key and tampered files, not against a
  real attestation. The Windows and macOS binaries are built and hashed, not run by the workflow.
  No tag ruleset, package visibility or other repository setting was changed (they are listed in
  Releasing). No tag, release, package or image was published.

### v34: Code quality and supply-chain CI

Details and how to run each check: [Code quality and supply-chain checks](quality.md).

- golangci-lint v2 with `.golangci.yml` (the `standard` set plus gosec, errorlint, noctx, bodyclose,
  bidichk and others), run for Linux, Windows and macOS by `scripts/lint.sh`. The first run
  reported 523 findings; every one is fixed in the code, with a handful of reasoned `//nolint`
  lines (public files written with mode 0644, SHA-1 printed because EDRs print it, `unsafe` calls
  into Windows APIs) and two reasoned rule exclusions for tests. The fixes include a typo in a
  Defender error message, dead code (`serDictionary`, `Runner.now`), `%v` where `%w` belonged in
  over forty error paths, an `exec` without a context, shadowed `min` and `max`, and a cookie
  that now carries `Secure` when the request came over TLS.
- govulncheck found GO-2026-6859 (net/http, fixed in go1.27.4) in the pinned toolchain. The
  toolchain line of `go.mod`, the Go image of the gateway Dockerfile (tag and digest) and the
  install documentation moved to go1.27.4. The `govulncheck` workflow also runs weekly.
- CodeQL for Go (`security-extended`), the OpenSSF Scorecard workflow with published results,
  and `dependabot.yml` for Go modules, GitHub Actions and the gateway image (the Go image stays
  with the toolchain line).
- Every action in every workflow is pinned to a commit SHA with its version in a comment, every
  workflow sets `permissions:`, and checkout does not persist the token; `scripts/lint.sh
  workflows` keeps it so.
- Native fuzz targets for the tag parser and verifier, the other signed documents, and the RFC 9421
  `Signature-Input`, `Signature` and `Content-Digest` parsers and signer (v71 extends them to every
  parser of untrusted input). They run as seeds in
  `go test`, for 15 seconds each in the `fuzz` workflow on every pull request and for 5 minutes
  each weekly (`scripts/fuzz.sh`).
- Coverage without a service: `scripts/coverage.sh` merges the unit profile (`-coverpkg=./...`) with
  the counters of the instrumented binary that the end-to-end tests drive, and the Linux `test` job
  prints a table per package into its summary and attaches the profile and an HTML report. The
  whole suite reads 79 percent.
- README badges: CI, Go reference, Go Report Card, OpenSSF Scorecard, license.

### v36: Examples, demo lab and README visuals

- [`examples/`](../examples/README.md) has four scenarios in POSIX shell that run from a checkout with
  Go and nothing else, in a scratch directory that is removed afterwards and with the state of
  `agent-tag` (home, markers, launch log) kept out of yours: tag a Claude Code and a Codex session
  (`run`, what a launch leaves for an EDR, the hook, revocation); verify a bound tag and scan the
  machine; reconcile sample EDR telemetry (a genuine launch, a fake launcher, a revoked tag, an
  agent without a launcher); and the gateway in `require` mode in front of a fake model API.
  `examples/fake-model-api` and `examples/sample-agent` are the two small Go programs they use,
  and `go test ./e2e -run TestExamples` runs all four on Linux and macOS so that they cannot rot.
- The [demo lab](demo-lab.md), `deploy/demo/compose.yaml`: the gateway, the fake model API and a sample
  agent started with one `docker compose up --build`, an agent under its tag that reaches the model
  and one without that is refused, with only `127.0.0.1:8443` published. The `demo-lab` job of CI
  runs `scripts/validate-demo.sh`, which checks the claims and removes everything it created.
- Recordings and screenshots ([Recordings](recordings.md)): three VHS tapes (`init`, `top`,
  `report`) with their GIFs under 1 MB each, and the dashboard overview in light and dark. The shell
  of a recording runs in a bubblewrap sandbox (`scripts/demo-sandbox.sh`) with its own process
  table, host name and account, so that nothing of the machine it was made on is shown, and
  `scripts/render-demo.sh` redoes them and refuses a file of 1 MB or more.
- The README opens with the `top` recording and a 60-second quick start.
- Not done: the lab was written where no container runtime was usable, so CI is where it runs
  (two failures of its first runs, a health check on the wrong listener and a too loose check of
  the fake model's log, were fixed there). The recordings are
  rendered on Linux only (`top` reads the Linux process table in the sandbox), and the older
  dashboard screenshots in `docs/img/dashboard/` were taken on a busy build machine and still show
  its agents; the new overview pair in `docs/assets/` is the clean one.

### v41: Unsafe launch modes

- The [catalog](../catalog/README.md#unsafe-modes) lists, per agent, the flags that skip or lower
  its permission prompts (`unsafe_modes`: flag, optional short form, optional value, mode, the
  vendor document it comes from) and the environment variables and settings keys that do the same
  (`unsafe_settings`). Modes are `interactive`, `auto-approve` (the agent asks less: accept edits,
  a classifier, a list of tools) and `bypass` (it does not ask, or it leaves its sandbox). The
  vendor facts were read on 2026-12-06.
- A tag gets an optional binding `modes` ([bindings](reference/bindings.md), spec section 6.7):
  `agent-tag issue --mode auto-approve|bypass` (repeatable). A tag allows its loosest listed mode
  and everything below it; without the binding only `interactive`.
- `run` and `attach` refuse (exit 125, a `refused` record) when the command line or the environment
  asks for a looser mode than the tag allows. `reconcile`, `scan` and `watch` report the finding
  `unsafe-mode` on an agent row: allowed by its tag, or not. A tag that forbids the mode makes the
  verdict `claim-invalid` with the reason `binding-mismatch:mode`. The `auto-approve` finding of the
  Defender inventory (v46) now asks the same question.
- The finding `lifecycle-ancestor` marks an untagged agent that a package manager's lifecycle
  script started (npm, pnpm, yarn or node running an install, a `postinstall`, and so on): the
  s1ngularity shape. It reads the recorded parents, and is reported next to the `untagged` verdict.
- `go run ./cmd/rulegen` writes open rules from the catalog's flag lists: three Sigma rules
  (Windows, Linux, macOS), a KQL rule and its two verdict variants (which drop exactly the verified
  launches the reconciler found), two Elastic rules (EQL, and ES|QL with the verdicts lookup) and an
  osquery query. `go test ./rules` fails when a rule file differs from what the catalog generates,
  and when a flag of the catalog is missing from a rule.
- Tests: golden reconcile rows for an allowing tag, a forbidding tag and an untagged agent, the
  s1ngularity replay, `run` refusing every forbidden mode before the start, `scan` end to end, the
  KQL rules in the Kusto emulator (CI), the Sigma rule on real Sysmon events (CI): it fires for a
  stub started with the flag and stays silent for the verified launch.
- Not validated: no flag was run against the live agent (the catalog states what the vendor
  documents), and nothing ran against a live EDR tenant.

### v56: Pre-launch configuration gate

- **The gate.** Before `run` and `wrap` start an agent, and when `attach` runs from a session-start
  hook, agent-tag reads the inventory (v39) of the agent's kind for the user's files and the project
  directory (not managed files, other agents or other projects) and compares it with the signed
  allow-lists of the trusted owners. `--config-gate report` (the default) writes a `config-findings`
  launch-log record under the launch id of the start or attach record and goes on; `refuse` exits 125
  (`attach`: 2) before anything is started or written, with a `fix:` that names the artifact and the
  `agent-tag allow` command, and a `refused` record with the reason `config`.
  [The launch gate](inventory.md#the-launch-gate).
- **Three ways to make it refuse, the strictest wins:** the flag, the machine policy key
  `config_gate` (a command line cannot lower it) and a tag claim, `agent-tag issue --config approved`
  (spec section 6.9; the only value; a verifier rejects any other).
- **A new finding**, `config-unapproved-at-launch` (kind, scope, source, hash), once per artifact,
  carried by the launch record into `reconcile` (an agent row finding with a `config` object, the
  `config_unapproved` count, framework ids `AML.T0081`, `AML.M0014`, `AML.M0038`, `ASI04`,
  `LLM03:2025`), `scan` and the report. The activity timeline shows the `config-findings` record and a
  launch the gate refused; `top` and the launch log of the dashboard show a refused launch with the
  reason `config`.
- **Cost.** About 8 ms of CPU for a project with 200 rules files (`BenchmarkConfigGate`); wall time on
  the shared build host, at a load average near 90, was 40-60 ms.
- **ATLAS ids.** The research report named T0080.001 (Thread, under Context Poisoning); the pinned
  ATLAS v2026.11 file has **AML.T0081 Modify AI Agent Configuration** for a planted hook, and that is
  the id used.
- **Tests:** `go test ./e2e -run ConfigGate` (refuse before the child starts, report with the record,
  an allow-list of a trusted key clears it and one of an untrusted key does not, a tag with
  `config: approved` refuses under `--config-gate report`, the machine policy forces refuse, attach
  from a fake hook input with `cwd`, an agent the catalog cannot check); unit tests for the gate's
  findings, the tag claim, the hook input, the reconcile finding, the timeline events and `top`.
- Not done: see [Launch gate in limits](limits.md#agent-configuration). Claude Code's `SessionStart`
  hook cannot stop a session (exit 2 shows stderr and the session goes on), so `attach` can only
  leave it untagged; the gate trusts the same files `inventory` reads (no plugins, no parent
  directories, no MDM-delivered settings); it cannot see a file changed after the check; the check is
  not repeated while an agent runs (v39 drift is the later view); the cost of hashing a very large
  MCP server binary is paid on every launch (a cache by size and mtime is a follow-up); nothing ran
  against a live agent.

### v40: Revocation that reaches running agents

- `agent-tag watch --enforce[=report|stop]` and `agent-tag enforce [--stop]` check every running
  agent each interval (or once) against the registries, revocation lists and expiry the machine has
  at that moment. An agent whose tag was revoked, expired, is not yet valid or fails a binding gets
  an `enforced` record in the launch log (`reason`, `action`, `outcome`, `pids`), the alerts, and
  with `stop` its process tree gets SIGTERM and, after `--grace`, SIGKILL (Windows:
  `TerminateProcess` on each process of the tree). The default is report only; `stop` needs
  `--enforce=stop` or `enforce: stop` in the machine policy, which a command line cannot lower.
  Untagged agents are never touched unless the policy says `untagged: stop`.
- `internal/enforce` decides (`Decide`), finds the tree (`Tree`) and ends it (`Stopper`, over a `System`
  interface so the other-account case is testable); `internal/proc` has `Terminate`, `Kill` and
  `Running` per OS: the process id and start time are checked again at the signal, on Linux through a
  pidfd, and a zombie counts as gone. `reconcile` rows gained `lapse` and `lapse_at` for a tag that held
  at the launch and no longer does. `--alert-exec <program>` gets the record as JSON on stdin,
  `--notify` uses `notify-send`, `osascript` or a PowerShell toast.
- `top` shows the state on the agent (the PURPOSE / REASON column, a `⚠ N lapsed` count, the detail
  pane) and the records in the Log tab; the dashboard has an `enforce` member per agent, a state badge
  in the Agents table and detail view, a banner on the Overview and the records in the Launch log.
  Details and limits: [Scan and watch](scan.md#enforce-revocation-that-reaches-running-agents),
  [Limits](limits.md) (limit 7 rewritten).
- Validated: `e2e/enforce_test.go` on the three CI systems (an agent with a child, revoke, pull;
  report leaves both running and records once, stop ends both within interval plus grace, an agent
  that ignores SIGTERM is killed after the grace period, the machine policy), unit tests for the
  other-account case and which verdicts are enforced, golden TUI screens and a dashboard payload test,
  and a manual run on Linux with the dashboard in a real browser (light and dark, 1280 and 390 px).
- Deviations and decisions:
  - Enforcement acts on revoked, expired, not-yet-valid and binding failures only. `unknown-tag`,
    `launcher-not-genuine` and `bad-signature` are reported, never enforced: they say this machine
    cannot tell, or that someone copied a tag id, not that an owner withdrew an agent. The task text
    said "failing a binding"; this narrows "failing a claim" to what an owner controls.
  - `watch` does not pull registries itself. Schedule `agent-tag pull`; the next scan uses it.
  - `agent-tag enforce` has `--stop` where `watch` has `--enforce=stop`, because `--enforce` on a
    command that enforces says nothing; the policy's `enforce: stop` applies to both.
  - No circuit breaker (a limit of agents stopped per pass): a clock far in the future makes every
    tag look expired. The limit says so; `report` first is the answer.
- Not done and not validated: macOS and Windows were not run locally (CI runs the end-to-end test
  there); the PowerShell toast and `osascript` notifications were not shown on a screen; an agent of
  another account was not stopped by a real root watch (the denial is a unit test with a fake
  process table, and Linux's own EPERM); no Wazuh or osquery rule was added for `enforced` records.

### v38: Action audit

- **`agent-tag hook <event>`** is run by an agent's own PreToolUse and PostToolUse hooks (or the
  vendor's equivalents). It reads the hook input on standard input and appends one record per hook run
  to `actions.jsonl` next to the launch log: time, phase (`pre` or `post`), tag id, launch id, session id,
  the agent's tool call id, agent kind, tool name and class, the MCP server and tool, a SHA-256
  digest of the canonical arguments, a short redacted summary (the command's first word, the file
  path, the web host, `server/tool`), the decision (always `allow`: it only observes) and, after the
  call, the status and exit status. **Arguments appear in clear only with `--record-args`.** It is
  fail-open and silent: it always exits 0, writes nothing to standard output, and takes about
  10 ms (CI holds it to the attach budget with a typical and a 1 MB input). Which launch a call
  belongs to comes from the agent's environment (`run`, `wrap`), else from the attach marker of its
  session or of an agent above the hook. Everything that enters a record is bounded and cleaned
  (control, bidirectional and format characters, invalid UTF-8, 8 MiB of input at most).
- **`integrate --audit [--record-args]`** adds the tool hooks to the configuration `attach` already
  writes, for the 17 catalog agents whose documented hook API has them (Claude Code, Codex, Gemini
  CLI, Copilot CLI, Cursor, OpenCode, Goose, Crush, Kiro, Qwen Code, Cline, Amp, Droid, Kimi Code,
  Mistral Vibe, Antigravity, Windsurf/Devin), each with its vendor documentation in
  `internal/integrate/support.go` (events, source, what the hook does not see). Aider, Continue and
  Roo Code have none and are recorded as unsupported there, and `--audit` refuses them. The three
  agents' ways differ: JSON hook files, TOML files, a hook file per event (Cline) and in-process
  plugins that spawn the command (OpenCode, Amp).
- **`reconcile --action-log <file>`** joins the log to the launches by launch id: per launch the
  calls (pre, post, failed), the tools called, the tool classes, the MCP servers, the first and last
  call and the verdict of the launch, and findings for records of an unknown launch, of another tag
  and of another host. **`report`** carries it as a *Tool calls* section in HTML, Markdown and JSON
  and in the *What to do* list.
- [Action audit](audit.md) defines the record and the digest (with test vectors), the hook, the agents and
  the limits; `docs/schema/action-record.schema.json` is the schema, and `reconcile.schema.json` has the
  `actions` member. Tests compare both with the code.
- Tests: contract tests feed the documented before-tool and after-tool input of each of the 17 agents,
  quoted from the vendor documentation, to the real command (one record each, arguments only with
  `--record-args`, silent, exit 0); hostile input (control characters, bidirectional text, invalid
  UTF-8, 1 MB arguments, a 9 MB input, deep nesting); an end-to-end test of a stub agent under `run`
  whose records join the launch in `reconcile`, an attached agent joined by session, and the
  overhead budget; golden files of every agent's `--audit` configuration.
- Deviations and decisions: the hook takes the vendor's event names (`hook PreToolUse`), not only
  `pre` and `post`, so that a record says which event it came from. `--audit` is opt-in: the
  default configuration is unchanged (an action log is a privacy decision). The decision is always
  `allow`; blocking and approvals came with v49, which uses the same command. The digest uses a
  canonical JSON form close to RFC 8785 but keeps numbers as written, because the agents'
  numbers are not always RFC 8785 numbers. Copilot CLI's generated command ends in `|| true`, because
  that agent denies a call on any non-zero hook status.
- Not done and not validated: **none of the 17 integrations has run against a live agent**; the
  inputs are the vendors' documented ones (Kimi Code's from its source, Cursor's from the pages its
  documentation moved to, which describe the editor's Agents Window), and Cursor's terminal app,
  OpenCode 2.x's plugin API and Amp's plugin handlers are the least certain. The log is not
  tamper-evident; a hook that is off records nothing; arguments are not recorded by default, so a
  digest and a first word cannot say what a command did. Not changed: the dashboard and the
  terminal UI do not show action records yet.
### v39: Agent configuration inventory and allow-list

- The [catalog](../catalog/README.md#config) gains, per agent, operating system and scope, the files
  that define MCP servers, skills, hooks and rules, each entry with the vendor page it comes from,
  and the documented order in which the agent runs the hooks of several scopes. Six agents have
  entries: Claude Code, Codex, Cursor, Gemini CLI, the Copilot CLI and (new, class `editor`) VS Code.
- `agent-tag inventory` ([Inventory](inventory.md)) lists, for you or every account (`--all-users`) and
  for a project directory: each MCP server with its transport, command, arguments (credentials
  redacted), URL and the SHA-256 of the executable and, for an interpreter, of the script; each skill
  with a hash over its directory; each hook, with whether it is agent-tag's attach hook and whether a
  project hook may run before it; each rules file with its hash. `--json`, `inventory baseline` and
  `inventory diff` (new, changed or removed, and what changed).
- A signed **allow-list** (`agent-tag allow mcp|skill|hook|rules <hash or name>`, `--current`,
  `--remove`, `--list`), specified as [section 16](spec.md#16-allow-lists) and carried by the registry
  as an optional file kind, `allowlists/<key>.al`, pulled like a revocation list. Older verifiers do
  not know the path and ignore it. A list signed by a key the machine does not trust approves nothing.
- `scan --inventory` and `report` (`--inventory`, or `inventory --json` files as input) flag every
  artifact no trusted allow-list approves, and a planted project hook gets its own findings:
  `project-hook` and `project-hook-before-attach`.
- Tested: fixture homes and golden inventories for the five products, the drift and finding scenarios,
  the allow-list trust cases, the registry file kind, and end to end tests of allow, publish, pull and
  the findings on a machine that does and does not trust the owner.
- Deviations and decisions:
  - **A new catalog agent, `vscode`, class `editor`**, so that VS Code has a place for its files. It has
    no process names (an editor's name would flag every session) and, unlike the other agents, no
    install path: the catalog test allows that for an editor.
  - **No allow-list means every artifact is a finding**, not none. With nothing approved the
    inventory cannot tell a planted artifact from a wanted one, and `allow --current` approves what is
    there in one step.
  - **A hash prefix is accepted by `allow`** (8 or more hex characters, resolved against the current
    inventory), because the tables show a hash cut to 12 characters.
  - **Interpreter scripts are hashed** (`node server.js`) besides the executable, because the script is
    the server; runners such as `npx` and `docker` are not resolved further ([limits](limits.md#agent-configuration)).
  - **Redaction by name and prefix** keeps credentials out of the inventory while the hash still covers
    the real arguments.
- Not done: the dashboard does not show the configuration; plugins, extensions, managed settings
  delivered by MDM or a registry, nested project files and the other fifteen catalog agents are not
  read ([limits](limits.md#agent-configuration)); nothing was measured on a live agent.

### v46: Defender `AgentsInfo` as a reconcile input

- `reconcile --input agentsinfo:<file>` reads Defender's inventory of local AI agents (`AgentsInfo`,
  `Platform == "LocalAgents"`; CSV or JSON, the table as it is or the flat columns of the new
  [`rules/kql/agentsinfo-export.kql`](../rules/kql/agentsinfo-export.kql)) and joins each profile
  (device, account, agent, version, process, `TrustedProcess`, `AutoApprove`, MCP servers) with the
  verdicts by device, account and the catalog's name of the agent. Both `Name` and `AgentName` are
  read, the two spellings v8 noted. The result is the `inventory` member of `reconcile.json` and a
  section of `summary.md`.
- Findings: `inventoried-untagged` (reasons `untagged`, `claim-invalid`, `no-process`),
  `tagged-not-inventoried` (reasons `agent-not-listed`, `device-not-in-inventory`) and `auto-approve`
  on an agent whose valid tag does not allow it. A tag allows auto-approve when its `modes`
  binding (v41) names `auto-approve` or `bypass`.
- The connector `defender-agentsinfo` pulls the same query through the existing Graph
  `runHuntingQuery` endpoint and app registration, as a snapshot (no checkpoint): a hash of `AgentId`
  splits the inventory into parts, and a part that comes back full is read again as two. A part that
  fails leaves the inventory out of the report and blocks the push.
- The shared advanced hunting reader (CSV, Graph response, API response, JSON array, one object per
  line) moved to `internal/telemetry/hunting`; the `defender` reader uses it unchanged.
- Tests: the acceptance export (one tagged and one untagged agent gives one verified and one
  `inventoried-untagged`, from the table as Microsoft Learn documents it and from the export query's
  Graph response), each finding, the shared scenario with the KQL fixture, the connector contract
  test against a paged Graph response, the Kusto emulator on the export query (CI) and an end-to-end
  test of the real binary.
- Not validated: nothing ran against a live tenant. The `localAgentMetadata` members come from
  practitioners' queries, not from Microsoft's table reference. Whether Defender rewrites an
  unchanged profile is not documented, so a profile older than the hunting window may be reported as
  not inventoried. The expected result of the new KQL file was derived from the fixture by hand
  where the Kusto emulator was not available (docker was not reachable on the machine that wrote
  it); CI is its first run in the emulator.
- Conflicts: v41 (modes), v45 (framework mapping of the new findings; v45 added them).

### v48: Gateway quotas, structured refusals and verified identity upstream

- **Quotas** in the v28 policy file (`quotas`): per tag, owner, purpose or all, a token bucket of
  `requests_per_minute` (with a `burst`) and a budget of `tokens_per_day` (UTC day). Tokens are read
  from the `usage` object of OpenAI chat completions and Responses, Anthropic messages and Gemini
  responses, and from the usage events of streams; a response without one is counted `unknown`. The
  tokens are charged as they are read, before the last bytes reach the client. A breach is `429`
  `agent_tag_quota_exceeded` with `Retry-After`; observe mode only logs. The log has `quota`,
  `quota_rule`, `quota_limit`, `quota_use`, `retry_after`, `tokens_in`, `tokens_out` and `usage`.
- **Refusals** all have the same JSON body (`error`, `verdict`, `reason`, `rule`, `fix`) and an
  `Agent-Tag-Deny-Reason` field; deny and quota rules and the policy carry an operator `message`.
  The log has `deny_reason` and `deny_rule`.
- **`--upstream-identity header|body|header,body`**: `Agent-Tag-Verified-Owner`, `-Tag` and
  `Agent-Tag-Launch` on the forwarded request, and the end-user field of the body (`user` and
  `safety_identifier`, `metadata.user_id`) set to the tag id, only after a valid proof and without
  touching the signed digest. The LiteLLM hook returns the identity as `end_user_id` and request
  tags, so LiteLLM's spend reports group by tag.
- Metrics: `denials_total`, `quota_denials_total`, `tokens_total`, `usage_unknown_total`,
  `upstream_identity_total`, `quota_rules`. The dashboard's Gateway page has "Refusals by rule"
  and "Quota use" (with a Tokens tile and the new fields in the request detail), and `agent-tag top`
  has a use view on the gateway tab (`u`). A shared `gateway.Aggregator` adds up both.
- Decisions and deviations: quotas are per gateway process and in memory (a shared store is a
  larger step); the token budget is soft, because a response's tokens are known only after it;
  with `--authz` only the rate is enforced; the day is the UTC day; the OpenAI body mode sets both
  `user` and `safety_identifier` (OpenAI is replacing the first by the second); with the identity
  header the authz answer leaves `agent-tag-launch` out of the removal list because Envoy applies
  removals after it sets fields (read in the Envoy v1.40.2 source). The response fixtures follow
  the vendors' documentation; none was recorded from live traffic, and the LiteLLM hook was tested
  against stubs of its types.
- Not done: quotas shared between gateway instances, a quota over money or per model, an
  `Retry-After` for streams already running, and counting tokens of a response that is compressed
  or over 8 MiB.

### v44: Token Status List revocation

Research report gap 13: the IETF draft that the Agent Passport draft recommends for revocation,
[draft-ietf-oauth-status-list](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21)
(RFC-to-be 10100, in the RFC editor queue since 2026-12-03), had no counterpart here, and
`export passport` wrote no `status` claim. v44 adds it next to the revocation list, which stays.

- `internal/statuslist`: the bit array (1, 2, 4 and 8 bits per entry), the ZLIB and base64url
  encoding with a decompression limit, the `statuslist+jwt` token (EdDSA, `typ` in the signed
  header, no `crit`), the `status` claim and a lookup that matches a tag to a list by key and URI.
  It has no agent-tag dependency. It is checked against the draft's four appendix C vectors
  (lists of 2^20 entries with 1, 2, 4 and 8 bits, decoded and re-encoded), its section 4.1 examples
  and the payload of its example token.
- Tags get an optional `status` claim, `issue` assigns one by default (`--no-status` opts out,
  `--status-uri` chooses the list's URI once per key), and `revoke` flips the bit in the same
  step as the revocation list entry and signs the list again with the next `seq`. Entries are drawn
  at random among the unused ones; the owner's store remembers who has which in
  `state/status-alloc.json`. A new list has 131072 entries and encodes to 52 bytes; with 1000
  random revocations to about 2 KiB (a test pins both, and 100,000 entries stay under 4 KiB).
- `publish` writes `statuslists/<key id>.sl` and lists it in the index; `pull` verifies it and
  refuses one older than seen; publishing from a second store carries a newer list over, like the
  revocation list. Older readers ignore the path, since the index format says unknown paths are
  ignored.
- `verify`, `run`, `wrap`, `attach`, `list`, the gateway and `reconcile` consult the list for a tag
  with the claim. A bit that is not `VALID` refuses the tag as revoked, a list that is expired or
  too short refuses it with its own error, and no list changes nothing. Under a machine policy
  `require_revocations.max_age` applies to the list too, by the same rule with registry indexes
  vouching for it. `--revocations` takes a status list as well as a revocation list.
- `export passport` copies the claim, and `export verify` checks it against a list the machine
  holds (or `--status-list <file>`) instead of skipping it; without a list it still skips.
- End-to-end tests: the claim on a real tag, exactly one bit flipping on revoke, a verifier that
  holds only the status list refusing in `verify`, `run` and the gateway, a passport following its
  tag, rollback of lists, a registry carrying the list; unit tests for freshness, the old-verifier
  case (a pre-v44 payload struct reads a tag with the claim), and a signed worked example in the spec
  (section 5.1).
- Deviations and decisions:
  - Tags and registries from before v44 have no claim and no file; a machine policy with
    `require_revocations` refuses a tag with a claim whose list it cannot read, by design, so an
    owner must publish with v44 before issuing claims to such machines.
  - The default `uri` is a URN, not a URL: nothing fetches lists, and a URL that does not serve the
    file would be a lie. An owner who serves the registry sets a URL with `--status-uri`.
  - The status list has no revocation time. `reconcile` takes the revocation list's `at` when
    there is one and otherwise the list's signing time.
  - The compressed `lst` is not unique, so the spec vector uses the draft's own `lst` and the
    tests decode, never compare, the output of the encoder.
- Not done: no fetching over HTTP, no CBOR or CWT form, no `aggregation_uri`, no other status
  type written than `VALID` and `INVALID`, no run against a second implementation
  ([the limits](limits.md#limits), number 23).

### v43: Delegation receipts for sub-agents

Research report gap 6 (sub-agent authority): two drafts ([draft-asor-wimse-agent-delegation-chain-03](https://datatracker.ietf.org/doc/html/draft-asor-wimse-agent-delegation-chain)
and section 5 of draft-le-agent-passport-03) define a chain of signed receipts in which each hop can only
narrow what the one before it had; a tag alone said nothing about a sub-agent. Format and rules in
[spec section 17](spec.md#17-delegation-receipts), usage in [Delegation receipts](receipts.md).

- `internal/tag/receipt.go`: the receipt (an owner-key JWS, `typ` `agent-tag-receipt+jwt`), scope
  narrowing (purposes by equality, routes by prefix, hosts by name or `*.suffix`), the chain and
  its verification with one reason per rule (`widened`, `outlives-parent`, `principal-changed`,
  `depth-exceeded`, `parent-mismatch`, `revoked`, ...), the chain hash, and `Chain.Extend`, which refuses a
  receipt that would widen. The revocation list gets a `receipts` member; the status list covers receipt ids.
- CLI: `receipt issue|list|export|import`, `verify --chain` (or a receipt id), `revoke agr_...`,
  `run --receipt` (tag optional, chain verified for the host before the launch, marker, launch log and
  environment carry the chain, marker expiry is the chain's).
- Gateway: the launch certificate gets `chain`, the sidecar sends `Agent-Tag-Receipts`, step 8a verifies
  the chain and requires its hash to equal the certificate's, and the leaf's routes are enforced before
  the policy (403 `receipt-route` in `require` mode, `receipt_route: deny` logged in `observe`). All
  receipt reasons have a fix text and the log has the chain members.
- Reconcile: `receipt`, `chain`, `chain_depth` and `sub_agent` columns from the launch log; a receipt
  of the chain revoked before the launch makes the claim invalid (`revoked`), revoked after it a lapse.
  `--receipt` on a launcher's command line counts as a claim.
- Interop: `export passport --receipt <leaf> --grant-host H --receipts-out F` writes the sub-agent's
  passport (the configuration digest is the chain's policy) and the chain as Delegation Receipts of the
  Agent Passport draft; `export verify --receipts F` runs the draft's section 5.8 offline rules (digest links,
  principal, holder, attenuation, expiry, time, status) and joins them to the native chain. The WIMSE
  and Passport field mapping, with the differences, is in spec 17.8 and [Standards interop](standards.md#delegate-to-a-sub-agent).
- Tests: unit tests of every rule and each failure's own reason, a signed three-hop worked example in
  the spec that `TestSpecVectorReceipts` recomputes and compares with the text of the spec, end-to-end tests
  of the real binary and gateway (a three-hop chain verifies, a revoked middle hop fails `verify --chain`
  and `run --receipt`, the gateway refuses a route outside the leaf in `require` mode and only logs it in
  `observe` mode, crafted chains with a missing, reordered, revoked or foreign receipt are refused, a chain
  file moves to another home), and of the passport export and its refusals.
- Deviations and decisions:
  - The owner key signs every hop; an agent has no key and cannot delegate itself. The drafts let a delegating
    agent sign, so `iss` and `cnf` have no counterpart and the exported form has the owner key at every hop.
  - Own `typ` and member names; `par_hash` hashes the whole token like the passport draft, not the signing
    input like the WIMSE draft, so a WIMSE verifier cannot read it.
  - Only routes are matched against requests; purposes and hosts are checked as validity and narrowing.
  - Routes are gateway path prefixes, not host, port and method grants; the export needs `--grant-host`.
  - A receipt that leaves out `purposes`, `routes` or `hosts` is wider than a parent that has them, so
    `receipt issue` copies the parent's instead of leaving them out.
- Not done: delegating agents that hold keys, budgets, approvals and audiences as receipt claims,
  receipts for `wrap` and `attach`, a policy rule that matches the chain, and a run against an
  implementation of either draft ([the limits](limits.md#limits), number 26).
- Conflicts: v44 (the status claim is on receipts too), v48 (gateway verify; step 8a), v41 (tag claims).

### v31: Wazuh content

Proved against a real Wazuh 4.14.11 manager (the `wazuh/wazuh-manager` container), then fixed what
that showed.

- Rules `rules/wazuh/agent-tag_rules.xml` v2, ids 100800-100863: launcher records, the verdicts of
  `watch`, the enforcement records of `watch --enforce` and the new `agent-verdict` records (levels 3 verified, 5 foreign, 7 untagged, 8 expired,
  10 claim that does not hold, 12 forged, stolen, replayed or revoked), the reconcile verdict list,
  the gateway log (100840-100850) and the results of the active response (100860-100863). The
  alerts that matter carry MITRE ATT&CK ids: T1036 (forged claims), T1550.001 (revoked, expired,
  replayed tags), T1059 (untagged agents). The ids are in the manager's `mitre.db`; no mapping is
  claimed for foreign owners and routine events.
- `agent-tag scan --jsonl FILE` and `agent-tag reconcile --jsonl FILE` write one `agent-verdict`
  record per agent in the launch log format (`-` is standard output), so a Wazuh agent can ship the
  verdicts of a scan or a reconcile run without the `watch` service.
- No decoder is shipped, and the reason is a finding: the built-in `json` decoder wins for lines that
  start with `{"`, a child decoder of it drops the JSON fields, and only a decoder in the ruleset
  directory would be tried first, which upgrades and the Docker image replace. The rules key on the
  members of the record instead. Also found: a rule cannot match the static field `status`, XML
  comments cannot hold two hyphens, and the first version of the gateway rule used `status`.
- `deploy/wazuh/agent.conf` (shared agent configuration per operating system, passes
  `verify-agent-conf`), `deploy/wazuh/install-manager.sh` (rules, the two lists, `<ruleset>`, config
  test, restart; idempotent).
- Active response, off by default: `agent-tag respond --wazuh` (flag or kill), the script
  `agent-tag-ar` (and `.cmd`), `deploy/wazuh/active-response.conf` with both blocks commented out.
  It acts only on the process the alert names: same id, start time and executable hash, same host,
  a program of the catalog, never itself or its parent. Rules 100860-100863 read its result.
- Not done: Windows endpoint blocks and the Windows script have not run on a Windows agent; the
  active response is not tested on a live fleet.

### v32: Wazuh operations

- `scripts/validate-wazuh.sh` starts the manager container and checks, in order: sample events and
  events a real `agent-tag` recorded (a genuine launch, refused launches with a revoked and an
  expired tag, `watch`, `scan --jsonl`, a gateway in front of a stub upstream) in `wazuh-logtest`;
  the same events through the manager's log collector into `alerts.json` (rule, level, MITRE ids,
  decoder, every member under `data.`); `verify-agent-conf`; the installer twice; `reconcile --push`
  through the real API of the manager; the active response through the real `execd`. CI job "wazuh
  manager (rules, agents, API, active response)". Python helpers in `scripts/wazuh/`, standard
  library only.
- `deploy/wazuh/dashboard/agent-tag.ndjson`: 14 OpenSearch Dashboards saved objects (counters,
  alerts over time, verdicts, MITRE techniques, tables per host, reason, owner, gateway and response,
  a saved search, the dashboard "agent-tag"). Generated by `internal/wazuhdash`; `go test` checks the
  structure, the references and that every query names a rule group that exists. Not imported into
  a running dashboard.
- `agent-tag doctor` checks, on a machine with a Wazuh agent, that its configuration collects the
  launch log and finds the active response script; `agent-tag init` prints a hint.
- `docs/connectors/wazuh.md` rewritten as a step-by-step guide with the field, level and MITRE
  tables, the risks of the active response and the limits.
- Found by the real API: the `wazuh-cdb` target works unchanged against a 4.14.11 manager, including
  the reload.

### v50: Agent activity timeline

- `#/agent/<launch id>` in [the dashboard](dashboard.md#agent-timeline): one launch as a vertical
  timeline that joins the launch (and its refusal), the verdicts of `watch`, the tool calls of
  `agent-tag hook` (runs of four or more are one collapsible group; each row has the tool, what it
  was aimed at and the decision), the MCP servers and skills the agent was configured with and what
  drifted since the baseline, the gateway requests per minute with refusals, the processes it
  started and the enforcement records. `/api/timeline?launch=<id>` serves it.
- A header with the agent card (owner, purpose, tag, mode, account, host, command), an activity
  chart with a band for the rows in view, kind chips with counts, *Needs a look*, a search box, all
  in the address; details beside the list.
- A source with nothing for the launch says "not recorded" and shows the command that records it,
  with the launch's own tag id and agent kind; it is never empty space.
- The list is windowed (about 25 rows in the page for 10,000 events) and is a tree for the
  keyboard and for screen readers. Hostile text in a log is shown as text.
- The HTML report draws the timeline of its top six agents as static SVG, and the Markdown and JSON
  reports carry the same facts.
- Checked: a test with the logs of one session (a launch, 50 tool calls, 3 gateway minutes, one
  drift, another launch's records mixed in) that lists every event in order and once; hostile
  summaries, missing sources, 10,000 calls, cuts, caching, bad launch ids; the windowing, grouping and
  keyboard model under node; the contrast of every token the page uses; the real binary against
  the logs in a temporary home; Chrome at 1280 and 390 pixels in light and dark.
- Not done: see [Activity timeline in limits](limits.md#agent-activity-timeline). The
  timeline does not verify the hash chains of v42 or the receipts of v43 (the card shows what the start
  record says), an untagged agent has no timeline, and Firefox,
  Safari and a screen reader were not tried.

### v47: Fleet view with history

- `agent-tag snapshot --out <dir>` ([Fleet view](fleet.md)) scans this machine and writes a
  reconcile report with the time, the host name and a stable device id (the hashed machine id, or
  `--device-id`) as `<host>/<host>.<UTC time>.json`, atomically, so cron or a timer can feed a
  directory that any transport carries to one place.
- `agent-tag dashboard --fleet <dir>` adds three pages to the dashboard: **Fleet** (totals, hosts to
  look at first, untagged agents that show up on many hosts, other owners, hosts that went quiet,
  verdicts per day as an inline SVG chart with keyboard and table access, gateway requests per day),
  **Hosts** (one row per host: last report, status, verdict mix, 14 days, gateway usage; a page per
  host) and **Changes** (new untagged agents, new foreign tags, tags that started failing, hosts that
  went silent, new and returning hosts, what was resolved, between two chosen days). It reads files
  by size and modification time, only the changed ones again, and lists the directory by the
  modification times of its directories between full walks.
- Host identity: reconcile rows carry the telemetry's `device_id` (Defender, Falcon, Elastic,
  `snapshot`), `report` and the fleet view tell a host by it, and a renamed host is one host.
  This closes the double counting that v29 listed.
- `agent-tag report --compare <earlier>` writes the same diff into the HTML, Markdown and JSON
  report; the earlier report may be a file or a directory of snapshots.
- Checked: an end-to-end test with the real binary (a snapshot, a renamed host counted once, the
  changes of a seeded fleet listed exactly, `report --compare`), the guard matrix over the new routes,
  a test of the contrast of every token pair the pages put on each other (the token file has no
  literal colour, so the pages inherit it), and a performance test at 500 hosts over 30 days
  (about 14,500 files): the first answer reads every file in about a second, cached answers take
  milliseconds and 25 KB compressed. Screenshots at 1280 and 390 pixels in light and dark are in
  [docs/img/dashboard](img/dashboard/).
- Not done: see [Fleet view in limits](limits.md#fleet-view). No transport (rsync, upload, push) was
  built, the directory is unsigned, compressed files are not read, and Firefox, Safari and a screen
  reader were not tried.

### v37: UI redesign

- **Shell.** A navigation rail on a wide screen: the brand and the machine, a search button
  (Ctrl+K, Command+K on a Mac), the pages with icons and live counts (agents to look at in amber,
  or red when a claim fails; the report's findings; the gateway's refusals), the live status and
  the keyboard help at its foot. Under 960 pixels the same elements are one sticky bar with the
  pages as scrolling tabs. The rail is a deep ink layer in both themes, so colour in the work area
  is left for verdicts.
- **Overview.** One posture sentence and its action, tinted by the worst verdict, over the fleet
  map: one square per running agent in the colour and glyph of its verdict (a hatched or dotted
  pattern on bigger fleets, never colour alone), each a link to the agent's page. Under it one
  strip of five counts that link into the lists: tagged, untagged, foreign (another owner),
  invalid claims and revoked tags (with how many running agents still use one); what needs
  attention next to a chart of the launches of the last 24 hours (refusals stacked in red, the
  busiest hour named); and three status cards: the last reconcile report, the gateway log and the
  tags. A card whose file was not given teaches the commands that add it.
- **Agent page** (`#/agent?k=<device|pid|start>`): the verdict and why in plain words, the tag and
  owner, the process and its image, the process tree and the launch log records of its launch,
  with copy buttons and links into Tags and the log. Opened from the agent map, the attention list,
  the palette, the row detail or `o` on a row. A stopped agent says so and links back.
- **Keyboard.** The command palette finds pages, running agents (by name, pid, tag, owner,
  product or verdict) and tags, and runs actions. `?` opens one list of shortcuts, global and the
  page's own; `1` to `9` go to a page, `p` pauses, `/` searches the page (or opens the palette).
  The palette and the list are `<dialog>` elements: focus stays inside and returns on close.
- **Look.** Cooler neutrals, rounder cards, one icon set drawn in code (no icon font, no file),
  tabular numbers. The coloured 4 to 6 pixel edges on tiles, banners and rows gave way to tinted
  surfaces, glyphs and words. A contrast audit of every rendered text element passes WCAG AA in
  both themes. Still no dependency, no build step, no CDN and no web storage.
- **`top`.** The title bar says the posture in one sentence (`✗ 2 claims do not hold · 3/7
  accounted for`, a short form on a narrow terminal), on a band in the `dark` and `light`
  themes; the summary line draws the fleet as a bar, each verdict its share in its own colour (its
  own fill in the `mono` theme, `x . = #` in ASCII); the help shows in two columns on a wide terminal and says how to
  close it.
- Review: every page in light and dark at 1280 and 390 pixels in a real browser, and a contrast
  audit of every rendered text. Every dashboard image was taken again in the sandbox of
  `scripts/demo-sandbox.sh` (v36), so none shows the machine it was made on: the 24 pages of
  [docs/img/dashboard](img/dashboard/) with the agent page and the palette, the gateway's refusals
  and quota use (v48, from its demo log), the enforcement screens of [docs/img/enforce](img/enforce/)
  (v40, after `agent-tag enforce` reported a revoked tag in the sandbox), the README pair in
  `docs/assets/`, and the `top` recording. Two `top` screens are in [docs/img/top](img/top/).
- Merged with v40 and v48: an agent on a lapsed tag has a ring on the agent map and leads the posture
  in the dashboard and in `top`; the quota table keeps its short cells on one line next to the rail.
- Merged with v47: Fleet, Hosts and Changes are a third group in the navigation (keys `7` to `9`, with
  their own icons, and in the palette); the Fleet page leads with the same posture card as the
  Overview, its tiles lost their coloured edges, and host names no longer break at a hyphen. The
  Overview's map of this machine's agents is the *agent map*, so that *fleet* means the many hosts of
  `--fleet`. Their 16 screenshots were taken again in the sandbox, over v47's synthetic fleet.
- Not done: a theme switch in the page (the dashboard follows the operating system, and its
  Content-Security-Policy and read-only design keep it from storing a choice); the reconcile and
  gateway pages kept their layout and only took the new shell and tokens.

### v49: Human approval attestations

- **A separate approver key.** `agent-tag keygen --approver` makes an Ed25519 key with its own file
  headers (an owner key is refused where an approver key is expected, and the reverse), kept in
  `approver-keys/`. Machines trust it with `agent-tag trust --approver` or through an org trust
  bundle (`bundle --approver`, a new `approvers` list next to `owners`), and a machine policy
  directory can carry `approvers/`. An approver key cannot sign a tag.
- **`require_approval` rules** in `hook-policy.json` (machine policy directory and the user's store;
  rules of both apply, and a machine `enforce` cannot be relaxed): matchers `tools`, `classes`,
  `commands` (word prefix, per sub-command, through wrappers and `bash -c`), `paths`,
  `outside_workspace` (symbolic links resolved), `mcp_servers`, `mcp_tools` and `hosts`. Mode
  `report` (default) logs `approval: required` and holds nothing; `enforce` refuses a matching
  call with exit status 2 and a message that names the exact call and the `agent-tag approve`
  command, and writes a pending request (`apr_` and 16 hex of the call digest, so a retry is one
  request).
- **`agent-tag approve <request id> [--ttl 10m] [--once]`** shows the call (secrets replaced,
  control characters removed), asks to confirm and signs a compact JWS over the digest of the
  call, the tag and a lifetime of at most 24 hours. The retry passes; another digest (a replay for
  another call), another tag, a key that is not a trusted approver, an expired approval and a
  second use of a `--once` approval (claimed with an exclusive file) are refused. `--list`,
  `--out` and `--install` carry approvals between machines.
- **Gateway.** A `require_approval` list in the policy file holds a route for owners, agents,
  kinds, purposes and routes; the approval is for the tag and the rule, comes in the
  `Agent-Tag-Approval` header or from the gateway's approvals directory, and a refusal is 403
  `approval-required` with the command to approve it. In observe mode it is only logged.
- **Audit records** have `approval` (`required` or `granted`), `approval_rule`, `approval_request`,
  `approval_id` and `approved_by`, in the action record schema and the gateway log.
- **UI.** `top` has a third tab, Pending (key `3`), with a state filter, a detail pane and the
  `approve` command as text; the dashboard has an Approvals page, a card on the overview, an
  entry in the palette and `/api/approvals`. Both are read-only: nothing in them approves.
- **Integrations.** Copilot CLI's generated `preToolUse` command passes exit status 2 on (every
  other status still becomes 0); the `integrate --audit` note says what the hook now does.
- Tests: unit tests of the approval token, the digests, the policy matcher, the grants (expiry,
  once, many parallel retries, replay, untrusted key) and the bundle members; the hook driven
  through the CLI; end-to-end tests with the real binary for the hook (deny, allow, after the TTL,
  once, replayed, untrusted key, workspace and MCP rules) and for a gated gateway route in front
  of a fake model API; a golden screen of the Pending tab; a payload test of `/api/approvals`.
- Chained by v42, which merged first: refusals and approved calls are records of the action and
  gateway logs and join their hash chain; the request files are not chained.
- Not done: no run against a live agent; a rule cannot yet match the path a shell command touches;
  approvals are not checked at the gateway across several gateways at once (the once-claim is one
  directory).

### v51: A2A Agent Card and Signature Agent Card

- `agent-tag card sign <tag> --card agent-card.json` adds a detached JWS signature to an A2A v1.0
  Agent Card: the RFC 8785 form of the card without its `signatures`, signed with the owner key
  (EdDSA), `kid` the RFC 7638 thumbprint of the key that the key directory lists. The card must
  name the tag's agent and owner. The signature is the one `a2acrypto` of `a2a-go` v2.9.0 computes:
  a vector it made is recorded in `internal/card/testdata`, and the tests check that agent-tag
  signs the same bytes and verifies the library's signature.
- `agent-tag card verify` checks a card against this machine's trust only. It never fetches
  `jku`, and a signature whose `kid` is not a trusted key fails whatever its `jku` says. It then
  checks that a valid, unrevoked tag of the signing key has the card's `name` as agent and
  `provider.organization` as owner. Repeated member names are refused.
- `agent-tag export sig-agent-card <tag> --client-id <url>` writes a Signature Agent Card
  (draft-meunier-webbotauth-registry-04) that is also an OAuth Client ID Metadata Document
  (draft-ietf-oauth-client-id-metadata-document-03): `client_id`, `client_name`, a `jwks_uri` at the
  v26 key directory, `token_endpoint_auth_method` `private_key_jwt` and the `web_bot_auth` object.
  The card is validated against the drafts' members and rules; the draft's own example validates
  and rebuilds identically.
- `agent-tag publish --sig-agent-card <file>` places the card beside the key directory
  (`.well-known/signature-agent-card`) and makes sure the directory has its headers file with the
  working group's media type, also when it is not signed for an authority.
- Spec section 15.8 has the formats and a worked example checked by `TestSpecWorkedExample`; the
  end-to-end tests `TestAgentCard` and `TestSignatureAgentCard` drive the real binary.
  [Limits](limits.md) item 19 says what a card signature does not show.
- Not done: fetching keys from a `jku` (refused by design), A2A cards signed with other
  algorithms, and serving the card (a registry is a directory of files). ECMAScript number
  formatting for RFC 8785 was done later (quick win QW4).

### v42: Tamper-evident logs and an evidence bundle

- **The three logs are hash chains.** The launch log, the action log (v38) and the gateway log have
  `seq` (the record's number) and `prev` (the SHA-256 of the previous line). Editing, deleting and
  reordering a record each break a link and are reported at the record's number; a log written
  before this version is *unchained*, not an error. Rotation (v28) continues the chain across files:
  the first record of the new file links to the last of the old one, and `audit verify` reads the
  rotated files. Writers of separate processes (hooks, launchers) take a lock on `<log>.lock` and
  read only the last line; the gateway keeps the end of its chain in memory. A record costs about
  40 microseconds, flat in the size of the log (`internal/chain` benchmark and a test with a limit).
- **Signed checkpoints.** After every 100 records, after 5 minutes (checked when a record is written)
  and after the first record of a new file, a checkpoint record says which record the log ends with
  and its hash, signed with the device key (or the only owner key). It goes into the log and into
  `checkpoints/<log file>`, so that cutting off the tail is found, and rewriting the chain needs the
  key. `agent-tag audit seal` writes one now. Readers (reconcile, report, the dashboard, `top`, the
  gateway summary) skip checkpoint lines.
- **`agent-tag audit verify [<log>...]`** reports the first broken link, a missing tail, a record out
  of order, an added line, a checkpoint that does not match, and a checkpoint signed by a key that is
  not trusted (`--key`, `--signer <fingerprint>`); notes for an unchained log, a chain that starts
  late and records after the last checkpoint (`--strict` fails on those). `--json` and exit status 1
  on a break.
- **`agent-tag evidence export --since --until --out <dir>`** writes the records of the window as a
  contiguous run of each chain, the checkpoints that cover them, the reconcile report of the
  records, the tags the records name, the keys and revocation lists that verify them and a manifest
  that lists every file with its SHA-256, signed with the device key or the owner key. **`evidence
  verify <dir>`** checks it on any machine with no state directory: the signature, the files
  against the manifest (one changed byte, an added or a deleted file fail), every chain from its
  anchor and its checkpoints. Without `--signer <fingerprint>` the signer is what the bundle says it is.
- Tests: the unit tests in `internal/chain` (edit, delete, reorder, duplicate, added line, cut-off
  tail, rewritten chain, wrong signer, unchained and mixed logs, rotation, a missing rotated file,
  parallel writers, the gateway's stream across a restart and a rotation, an altered checkpoint) and
  `e2e/evidence_test.go`, which writes the logs with the real commands and runs the same
  tampering through `audit verify`, exports a bundle and verifies it from another `HOME`.
- Deviations and decisions: the checkpoint is a record of the log (and its copy), so that removing
  it breaks the chain; after a rotation the checkpoint comes after the first record of the new
  file, because the gateway's size-based rotation is decided inside its writer. The first record of
  a log is checkpointed at once, so a machine with a key attests from record 1. A key that is not on the
  machine (no device key, several owner keys) means no checkpoints, not an error.
- Not done and not validated: the signing key is a file of the account (limit 24); there is no
  off-machine anchor (a timestamp service, a transparency log) and no shipping of checkpoints beyond
  the log shippers that already read the log; `top` and the dashboard do not show the chain status;
  `doctor` does not check it. The format has no second implementation. Not changed: a log written
  before this version is not rewritten.

### v52: Agent BOM and provenance statement

- `agent-tag bom <tag> --model vendor/model-id` writes a CycloneDX 1.6 BOM of one tagged agent: the
  harness as an `application` with the executable's SHA-256 (the tag's single `sha256:` binding, or
  the launch recorded by `--launch`), the model as a `machine-learning-model` named by the operator,
  and the MCP servers, skills (with one nested component per file), hooks and rules files of the
  v39 inventory as hashed components, with the inventory's own artifact hashes. The BOM is the
  predicate of an in-toto Statement v1 (`https://cyclonedx.org/bom`; subjects the tag and the
  executable) in a DSSE envelope signed with the owner key, written to `bom/<tag id>.dsse.json`.
- `agent-tag bom verify` checks the envelope, every signature against this machine's trust, the
  statement, the tag, and then reads the configuration again as the BOM recorded it: a new, changed
  or removed component is a failed check that names it, a changed skill the file as well.
- `export passport --bom <file>` lists the BOM digest (SHA-256 over the RFC 8785 form) in
  `agent_build.tools` as `agent-tag:bom`, where the draft's strict `agent_build` has a place for it;
  `export verify --bom <file>` checks it.
- `scan --inventory` and `report --inventory` check the BOMs of the state directory against the
  configuration they read; the fleet report has an **Agent BOM drift** section and a "what to do"
  entry. The reconcile JSON has a `bom` member ([schema](schema/reconcile.schema.json)).
- Golden BOMs for the five v39 fixture homes and a signed envelope, a test that validates each
  against the pinned CycloneDX 1.6 JSON schema (a small validator in the test, no new module), the
  DSSE protocol's PAE vector, a round trip and tamper cases, and `TestAgentBOM`, which drives the real
  binary through sign, verify, a changed skill file, scan, report and a passport.
- Reviewed in Chrome at 1280 and 390 pixels in light and dark ([bom.md](bom.md)).
- Not done: signing with a keyless (Sigstore) identity, a BOM of the harness's own dependencies
  (SPDX or CycloneDX of the agent's code), model weights or model-card data, continuous drift
  detection, and enforcement on drift. [Limits](limits.md#agent-bom) has the rest.

## Not planned

- A privileged attestation daemon with TPM-held keys: the EDR is already the privileged
  observer.
- Operating-system code signing of release binaries (Authenticode, Apple Developer ID and
  notarization): v35 signs the release checksums with Sigstore and attests the build provenance,
  which `scripts/verify-release.sh` and `gh attestation verify` check but neither Windows nor macOS
  does. A binary from a release is therefore unsigned to the OS; the reconciler and the rules pin
  the launcher binaries by hash, and a paid certificate or an Apple account is a decision for the
  owner.
- Tagging cloud and SaaS agents through EDR: they never run on your endpoints. Identity
  systems, audit logs and the gateway cover them.

Where a standard already covers part of the problem, agent-tag maps to it instead of competing:
Defender's local AI agent inventory for discovery, Entra Agent ID and SPIFFE for workload
identity, RFC 9421, WIMSE and Web Bot Auth for request signatures, the OpenTelemetry GenAI
conventions for telemetry, Sigma for detection logic, and the Agent Passport draft for the
owner-binding vocabulary.
### v53: OpenTelemetry in and out

- **`reconcile --input otel:<file>`** and **`agent-tag audit import otel:<file>`** read OTLP JSON
  logs (one export request per line: the OpenTelemetry Collector's file exporter, `format: json`) of
  agents that export tool events. Claude Code (`claude_code.tool_decision`, `tool_result`,
  `user_prompt`) and Codex (`codex.tool_decision`, `tool_result`, `user_prompt`) map to the action
  records of v38: a decision is a `pre` record (`allow` or `deny`, never an unknown word as `allow`),
  a result a `post` record with its status, a prompt a record of class `prompt` that is not a tool
  call. Records are marked `"source":"otel"` and join launches by the `agent_tag.launch_id` that
  `run` and `wrap` already put into `OTEL_RESOURCE_ATTRIBUTES`, else by session id, else by a tag
  with one launch (the join keys the brief names: session id and `gen_ai.agent.id`).
- **Redacted fields stay redacted, and so do the ones that are not.** No prompt text, tool arguments,
  tool output, error text or e-mail address is copied, whether the agent redacted it or not; there is
  no `args` and no digest; the summary is what the hook writes without `--record-args` and exists only
  when the agent exported its tool details. Codex exports arguments and an output preview on every
  `tool_result`; none reaches a record.
- **`unaudited-session`**: a verified agent process whose launch no action record and no OTel stream
  names, reported only when an audit input was given. It is in `reconcile` (JSON, Markdown, schema),
  the fleet report's *What to do*, and the OTLP output.
- **`reconcile --format otlp`** and **`report --otlp FILE`** write the verdicts and the action
  findings as OTLP JSON log records: `gen_ai.agent.id` and `gen_ai.agent.name` (only for a claim that
  holds; a claim that fails is `agent_tag.claimed_tag_id`), `agent_tag.*`, `process.*` and
  `host.name`, severity by verdict. The attribute names are pinned to
  `semantic-conventions-genai` v0.1.0 (released 2026-11-21, every attribute *Development*) and
  documented as such.
- **`top` has a third tab, Activity**: the tool calls of the action log (`--action-log`, default
  `actions.jsonl`) and of OTLP files (`--otel-log`), newest first, followed live (each refresh reads
  what was appended), a call's before and after record and a hook and an export record of the same
  call in one row (`hook`, `otel` or `both`), filters by tool class, failed and denied, search, and a
  detail pane.
- Reports and the dashboard-facing JSON carry `sources` and `prompts` per launch; the action record
  schema has `source` and the class `prompt`.
- Tests: golden action records of a Claude Code and a Codex session; redaction; the join and the
  finding; golden OTLP output (the writer and two reconcile scenarios) read back by the reader;
  golden screens of the Activity tab; an end-to-end test of a stub agent under `run` that writes OTLP
  (`reconcile --input otel:`, `audit import`, `--format otlp`, the finding).
- Not done: an OTLP receiver or exporter over the network (files only), protobuf and compressed
  files, other agents' events (OpenCode, Copilot CLI and others export OpenTelemetry too), metrics and
  traces, and a test against a live agent: the fixtures follow the vendors' documentation of
  2026-12-06 and the Codex source. [Limits](limits.md) item 24 says what an export does not show.

### v45: Threat framework mapping on every verdict, finding, rule and report

- **One data file**, [`rules/frameworks.json`](../rules/frameworks.json), maps every verdict, verdict
  reason (reconcile, gateway, delegation receipts and inventory), finding and detection rule to
  MITRE ATLAS v2026.11 techniques and mitigations, the OWASP Top 10 for Agentic Applications 2026
  (`ASI01` to `ASI10`), the OWASP Top 10 for LLM Applications 2025 and the OWASP Non-Human
  Identities Top 10 2025. Each entry has a one-line reason. Package `internal/framework` reads it; the
  file is embedded in the binary.
- **Where the ids show:** `reconcile` JSON (`frameworks` on rows and on every finding; also
  `--format csv --frameworks`, the Markdown summary and the OTLP records), the report in HTML,
  Markdown and JSON (chips on each agent, a *Threat frameworks* section), the dashboard detail view of
  an agent and the card of the activity timeline, and the detail pane of `top`. A reconcile.json from
  before the mapping gets the ids when the report is built.
- **Generated into the rules:** `go run ./cmd/rulegen` writes Sigma `tags`, an Elastic `threat`
  member (framework `MITRE ATLAS`) and tags, and comment blocks in KQL, CrowdStrike and Wazuh files.
  `sigma check` passes with the tags (`scripts/validate-sigma.sh` leaves out the namespace validator).
- **[`docs/threat-model.md`](threat-model.md)** has the coverage table per item of the three OWASP
  lists (full, partial or none, with what agent-tag does and does not do; nothing is rated full) and
  the generated tables of every code, every rule and every ATLAS id in use.
- **Tests:** `go test ./internal/framework` fails for a reason code, a gateway denial, a finding or a
  rule file without an entry, for a binding kind reconcile can report without one, for an ATLAS id,
  name or tactic that is not in the pinned release
  ([`rules/testdata/atlas-v2026.11.tsv`](../rules/testdata/README.md)) and for an id that no entry
  uses. Golden files: the reconcile JSON, Markdown and OTLP, the report HTML, Markdown and JSON, the
  `top` screens. The framework blocks of the rules are checked by `go test ./rules` like the
  catalog's. The Sigma tags go through `sigma check` in CI.
- Not done: see [Threat framework mapping in limits](limits.md#threat-framework-mapping). The mapping
  is this project's judgement and nobody reviewed it, the OWASP ids were typed and not machine-checked,
  the osquery pack and the Sysmon configuration carry no ids, and the Elastic `threat` member was never
  imported into a Kibana.


### v54: SIEM event formats: OCSF 1.10, CEF and LEEF

- **One event model** (`internal/siemfmt`) for a verdict, a finding, an enforcement record, an action
  record, an approval and a gateway decision, and three encoders: **OCSF 1.10** (JSON lines), **CEF**
  and **LEEF 2.0**. Verdicts, findings and enforcement records are Detection Findings (2004) with the
  agent in `evidences[0].ai_agent` (1.10 puts the `ai_operation` profile on System and Application, not
  on Findings); shell tool calls are Process Activity (1007), file tools File System Activity (1001),
  MCP, web and other tools, approvals and gateway decisions API Activity (6003) with `ai_agent`,
  `ai_capability`, `ai_status.permission_result` and, for a gateway decision under receipts,
  `delegation`. `ai_agent.uid` is the tag id, `uuid` the launch id as a UUID, `name` the agent;
  the owner is in `unmapped.agent_tag.owner` because 1.10's `ai_agent` has no `vendor_name`. ATLAS ids
  are `attacks[]` objects with the ATLAS uids, OWASP ids `unmapped.owasp`. The roadmap's "Application
  Activity (6003)" is class **API Activity**; the category is called Application Activity.
- **Where:** `reconcile --format ocsf|cef|leef` (one event per agent and per finding: the line count of
  `--format json`'s agents plus findings), `scan --format`, **`audit export`** (new: the launch, action
  and gateway logs and the approvals directory, ordered by time, `--since`, `--until`, `--out`),
  `report --ocsf|--cef|--leef <file>` and `evidence export --format` (the events of the window in
  `events/`, covered by the signed manifest).
- **CEF** with `cs1` agent id, `cs2` owner, `cs3` verdict, `cs4` frameworks (plus `cs5` launch id and
  `cs6` session id), and the CEF escaping (header `\` and `|`; value `\`, `=` and line breaks).
  **LEEF 2.0** with the tab as the delimiter (`x09`) and the same fields.
- **Hostile text is bounded and cleaned in every format:** invalid UTF-8, control and format
  characters are dropped, line breaks become a space, and every field is cut (1024, 256 or 128 bytes).
  A megabyte of summary is a kilobyte in the event; a forged `CEF:0|` or `LEEF:` inside a tool name is
  plain text.
- **The schema check.** `internal/siemfmt/testdata/ocsf-1.10` is a trimmed copy of `ocsf-schema` at the
  1.10 release commit `2d209039` (SOURCE.md says what was cut), and `internal/siemfmt/ocsfschema` checks
  every event against it: defined attributes, profiles, required attributes, types, enums with their
  captions, no unknown attribute outside `unmapped`. A vendored file that no event uses fails the test.
- **Tests:** golden NDJSON, CEF and LEEF for 23 events, one or more of every kind; the CEF and LEEF
  escaping vectors and a receiver-style parser; hostile events (control characters, a megabyte of
  summary, forged lines); the schema check and mutations it must reject; the reconcile scenarios
  (events, gateway, s1ngularity) in all three formats with the line count and the schema; an end-to-end
  test of the binary (`TestSIEMFormats`: `run`, the hooks, `audit export`, `evidence export` and
  `verify`, `reconcile`, `report`, `scan`).
- Not done: sending the events (Splunk HEC, Azure Monitor Logs Ingestion, syslog and OTLP over the
  network are v55); the launch log's `start`, `stop`, `refused` and `attach` records and the
  approver-side records are not exported (the verdicts, findings and enforcement records of `watch`,
  the action, gateway and approvals records are); `ai_model`, `charter` and the prompt are not
  written; class 6009 and the profile on Findings wait for a release that has them; the events were
  never fed to a SIEM (see [limits](limits.md#siem-event-formats)).

### v55: Event push targets: Splunk HEC, Sentinel Logs Ingestion API, syslog, OTLP/HTTP

- **`agent-tag forward --to <target>`** follows the launch log, the action log and, with
  `--gateway-log`, a gateway log, turns each record into the event model of v54 and hands batches to an
  event target of the connector configuration (a new `Events` registry beside sources and targets;
  `reconcile --push` refuses an event target and `forward --to` a verdict target, each with a message
  that names the other command). `--once` for cron; without it the logs are followed until stopped.
- **The cursor** (`internal/forward`, `forward/<target>.json`): per log the file, the byte offset, the
  record's `seq` and its hash, written atomically after the target accepted the batch, so a `kill -9`
  resumes at the first record not accepted. It follows rotation, resumes inside a line that makes
  several events, leaves a half-written line for the next poll, and takes a rotated-away file that was
  read to its end for what it is, no break. One forwarder per target (a lock).
- **The chain is checked as the log is read.** A record whose `seq` is not the next or whose `prev`
  is not the hash of the line before it, a line added by something that is not the writer, a log
  shorter than the cursor, a cursor whose line was replaced, and records rotated away unread are a
  chain break: the records before it are sent, the other logs are sent, `forward` exits 1 naming the
  log, the record and the reason, and the next run stops at the same place until `--accept-break`.
  `doctor` shows it.
- **Four targets**, each with its documented retry rule: `splunk-hec` (`/services/collector/event`,
  `Authorization: Splunk <token>`, sourcetype `agent-tag:<kind>`, index, request size and event count
  limits, 429 and every 5xx retried with back-off and `Retry-After`), `sentinel-logs` (the Logs
  Ingestion API with `api-version=2023-01-01`, Entra client credentials through the existing token
  code, audience `https://monitor.azure.com`, calls cut at the documented 1 MB), `syslog` (RFC 5424 over
  UDP, TCP with octet counting or TLS, payload CEF, LEEF or OCSF, facility and hostname options, a
  dead connection found before the next batch) and `otlp-http` (`POST /v1/logs`, JSON, the encoder
  of `report --otlp` extended to every kind of event, 429, 502, 503 and 504 retried, partial success
  logged). Secrets come from `env:` or `file:` and are redacted everywhere; plain `http` only to
  loopback.
- **`agent-tag sentinel dcr`** writes an ARM template for the table `AgentTag_CL`, a data collection
  endpoint and the rule with the stream `Custom-AgentTag_CL`, and the role Monitoring Metrics
  Publisher for an app; the columns are the event model's, and the first ten are the columns of the
  verdict lookup, so the shipped `.watchlist.kql` rules' projections work on the table (a test reads
  them from the rule files). **`agent-tag rules --format splunk`** writes `TA-agent-tag`
  (`props.conf`, `eventtypes.conf`, `tags.conf`, `app.conf`, `default.meta`): JSON extraction,
  CIM Alerts aliases and the tag `alert` on the events that are alerts.
- **`doctor`** has a section "Event forwarding": per target the last success, the records behind,
  the last error, whether the endpoint answers (`--offline` skips that) and a break; `top` adds
  "forwarding: N behind (sink)" to its notes.
- **Tests:** contract tests of the four targets against servers that replay the documented shapes
  (URL, headers, auth, body, batch size, back-off on 429 and 5xx, a refused token, partial success,
  a secret echoed by the server) and local TCP, UDP and TLS listeners with a generated certificate
  that parse the frames; 14 tests of the cursor (failure and restart without duplicates, inside a line,
  rotation, deleted, edited, truncated, replaced and rotated-away records, a half-written line,
  unchained logs, `--from-now`, `--reset`, the other logs past a break, the lock); CLI tests of the
  100 records, a collector that breaks off, 50 more and a restart (exactly 150 events with distinct
  `seq`), `doctor`, the two new commands; `e2e/forward_test.go` runs the real binary against a fake HEC,
  kills it with SIGKILL after 100 records, writes 50 more, restarts it and counts 150, then edits the
  log and checks the break.
- Not done: contract-tested, not live-tested: no Splunk, Sentinel workspace, syslog collector or OTLP
  backend has received an event, and the ARM template was not deployed ([limits](limits.md#event-targets-forward));
  syslog has no acknowledgement, so what a breaking connection swallows is lost; a process that dies
  between the target's answer and the cursor sends one batch again, and nothing deduplicates but the
  `event_id` a search or a rule can use; `forward` does not verify the checkpoints' signatures or read
  a record it has sent again (`audit verify` does); the approvals directory is not forwarded; one
  target per `forward` process; no Protobuf or gzip for OTLP, no OTLP receiver, no indexer
  acknowledgement for HEC, no Azure managed identity (a client secret only), no Kafka, S3 or Amazon
  Security Lake target; `top` shows a lagging sink or a break only in its notes, not in the
  header, and the dashboard not at all; and the Splunk add-on has no correlation search or dashboard
  and was not run through AppInspect.

### v69: Fix the flaky Windows tests

- **The cause of two of the three was a shipped bug, not a slow runner.** `approve` signed
  `exp` as `now.Add(ttl).Unix()`, which truncates, so `--ttl 1s` held for anywhere from a few
  milliseconds to a second depending on where in the second it was signed. The chance
  that a retry lost the race was the delay between `approve` and the retry as a share of a second:
  a few percent on a fast machine, far more on a slow Windows runner
  (`TestApprovalHook/after_its_time`, `TestApprovalEndsAfterItsTime`). The end is now rounded up
  (`approvalWindow`, `internal/cli/approve.go`): an approval holds for at least its `--ttl` and less
  than a second more, except at the 24 h a token may claim at the longest, where it can end up to a
  second early.
- **A clock for tests.** `App` takes its time for `approve` and the hook's approval gate from one
  field, so `TestApprovalEndsAfterItsTime` signs at a fixed point late in a second and runs the hook
  at chosen offsets: it no longer sleeps, and it failed 400 ms into a 1 s approval before the fix.
  `TestApprovalWindowIsAtLeastTheTTL` pins the rounding. The end-to-end test, which drives the
  binary and needs real time, uses a 3 s approval and waits 4.2 s.
- **`TestAttachContract/amp`** failed because Windows gave the amp agent the process id of the codex
  agent from an earlier case, and the launch log (and `list`) keep the records of every case. The
  record lookup by session (3ddd28b) came after the failing run; the `list` row was still found by
  process id alone and took whichever matching row came last. Both lookups are now `ofSession` and
  `rowOf`, pinned by `TestAttachLookupsSurviveAReusedProcessID`.
- **`TestSysmonChainsaw`** needed a second attempt on the `v0.35.0` tag commit for the Sysmon DNS
  event that arrived after the probe had exited; fde0aca keeps the probe alive until Sysmon has logged
  it. None of the three red `ci` runs of `main` in the last 30 failed that job, and the runs since are
  green; no further change was needed.
- **One more found on the way:** `TestFleetStaysResponsiveAt500HostsAnd30Days` failed at 508 ms
  against its 500 ms limit for a cached answer on a machine at load 58. It now takes the fastest of
  three requests, which still fails a page that is slow every time.
- **`flake-hunt.yml`** (weekly, by hand, and in a pull request that edits it or one of the three
  tests): `go test -json -count=N` on a Windows runner, a job summary of the failed tests and an
  artifact with their output. [Flake hunt](quality.md#flake-hunt) says how to use it.
- Evidence: the pull request's own `flake-hunt` run is 50 repetitions of the five tests on Windows.
- Not done: the same truncation is in the other places that sign a lifetime with `.Unix()`
  (`issue --ttl`, `publish --ttl`, passports, receipts, device records); they were left as they are
  because nothing reads them at second precision for a decision a person is waiting on, and a
  change would move every signed lifetime. The flake hunt reads no history, opens no issue and does
  not run on macOS or Linux; the gateway test of an approval that ran out (`TestGatewayRequireApproval`)
  still sleeps 2.2 s for real; and a flake that needs a busier runner than the shared one may not
  show in 50 runs. See [limits](limits.md#flaky-test-hunt).

### v73: EDR detection lab (Elastic) in Docker Compose

- **`deploy/demo/compose.edr.yaml`**: two services. `elasticsearch` is the 9.5.7 image pinned by tag and digest as in
  `scripts/validate-elastic.sh`, security on, nothing published. `lab` is the `edr` stage of `deploy/demo/Dockerfile`
  (Alpine with `agent-tag`, `curl`, `jq`, two copies of `sample-agent` named `claude` and `codex`, the lab scripts and
  `rules/elastic/llm-egress.ndjson`); it shares Elasticsearch's network namespace, so the connector's rule that plain
  http goes to a loopback address only holds. Everything the lab does is one container because
  `--abort-on-container-exit` stops the lab when the first container exits, which the one-shot services of the
  gateway lab would trigger.
- **Five steps** (`deploy/demo/edr/*.sh`): the owner's key and tag; Elasticsearch's index templates and three
  least-privilege identities (a sensor user, a read-only API key for the source, a lookup-index user for the
  target); three real processes and a sensor that writes their ECS events from `/proc` (image path and SHA-256, parent,
  command line, account, start) and ships them with `_bulk`; `reconcile --from es --push es-lookup`; and a report
  with `LOOKUP JOIN` that prints a verdict per agent, runs the ES|QL text of the shipped rule over the DNS events
  of the endpoint, and fails the lab unless the answer is one `verified`, one `claim-invalid`
  (`launcher-not-genuine`) and one `untagged`, and the rule hits the second and the third.
- **CI**: the `edr-lab` job shellchecks the scripts and runs `scripts/validate-edr-lab.sh`: the documented command,
  its exit code and output, no published port, teardown.
- **Found on the way and fixed**: `reconcile --from ... --push ...` printed a `fix: run 'agent-tag doctor' ...` line
  after every progress line (what a source pulled, what a target pushed), because those lines went through the
  error printer. They are now `infof` lines with no fix line (`internal/cli/errors.go`); `TestConnectorSecretsRedacted`
  pins it.
- Not done: see [the lab in limits](limits.md#edr-detection-lab-v73). The sensor is a script and not Elastic Defend,
  the DNS events are made up, there is no Kibana so no alert, the indices are plain indices and not data streams,
  one forgery (a launcher that is not a known build) and one host, no macOS or Windows run of the lab, and the
  image installs two Alpine packages from the network when it is built. No Compose profile for an Elastic Stack with
  Kibana, no Splunk or Wazuh variant, and the lab was not run under Docker Desktop.

### v57: Tool scope bound to the tag, and deny rules

- **A signed `scope` claim** in the tag payload (format 2), made with `agent-tag issue --scope FILE`: allow and
  deny lists for `tools`, `classes`, `commands`, `paths`, `mcp_servers`, `mcp_tools`, `hosts` and `args` (JSON
  pointer and glob), and the booleans `outside_workspace` and `strict`. At most 64 entries per list; validated at signing
  and when parsed. `verify`, `list`, `reconcile` rows and the dashboard show it.
- **`agent-tag hook` enforces it** on PreToolUse: out of scope exits 2 with the matcher and the command to ask for a wider
  tag on stderr, and the action record gets `decision: denied:scope`, `scope`, `scope_by`, `scope_matcher` and
  `scope_detail`. `scope_mode: report` (default) lets the call run and records `would-deny`. A contract test feeds the
  documented payload of each of the 17 integrations (`internal/cli/testdata/hook-contract.json`) for out of scope,
  in scope and report mode.
- **`deny` rules** in `hook-policy.json` beside `require_approval`, with the same matchers and `args`; a machine policy
  `deny` rule and `scope_mode: enforce` cannot be relaxed by the user's file.
- **Paths of a shell command:** `paths` and `outside_workspace` now also see what a shell command touches (arguments,
  redirections, option values, `bash -c`, `eval`, `$(...)`), with `~`, `$HOME`, `cd`, symbolic links, quotes and escapes handled,
  and a line that cannot be read (`${x:-$(cmd)}`, the shape of CVE-2026-29783) is "cannot tell", refused with `strict`.
- **Receipts** carry a `scope` of their own that may narrow and never widen the parent's (`receipt issue --scope`,
  `verify --chain` reason `scope-widened`, enforced by the hook for the receipt of a launch).
- **The gateway** holds the route against the scope: `hosts` against the upstream host, `mcp_servers` against `/mcp/<server>/`;
  403 `tool-scope` in `require` mode, `scope_route: deny` in `observe` mode.
- **UI:** the scope on the agent card and in Tags (dashboard) and the agent detail of `top`; denied calls and `would deny`
  in the Activity tab and on the timeline.
- Tests: per-dialect contract tests, extraction vectors (`cat ~/.ssh/id_ed25519`, `cp a /etc/x`, `bash -c 'rm -rf ~/'`, quoted
  and escaped paths), the narrowing table, the machine deny rule, and real-binary e2e tests of the hook (exactly the seeded
  calls refused), the gateway and a widening receipt.
- Not done: see [Tool scope in limits](limits.md#tool-scope). No script-file or shell glob reading, `apply_patch` paths unread,
  the hook is fail-open without a verifiable tag, a call to a tool that opens files by itself is judged by its text only, no
  Cedar, CEL or AuthZEN, and nothing here has run against a live agent.

### Quick wins QW4, QW5, QW6 and QW9

Four small items of the round-2 research (`agent-tag-gaps2-features`, section 4), one pull request, none a new command.

- **QW4: RFC 8785 numbers for Agent Cards (v51).** `passport.CanonicalizeNumbers` writes every number as ECMAScript's
  Number-to-string does (RFC 8785 section 3.2.2.3): the shortest digits that read back to the same double (Go's `'e'`
  format with precision -1), plain form for 1e-6 up to 1e21 and exponent form outside it (`1e+21`, `1.5e-7`), `-0` as `0`,
  integers above 2^53-1 rounded to the double a JSON consumer reads. `card.Payload` uses it, so a card with `1.5e-7` or `0.5`
  is signed and verified, and `2.50`, `2.5` and `250e-2` give one payload. A number outside the double range is refused.
  `passport.Canonicalize`, which the tag's `agent_build.config` digest and the attestation statements use, still refuses
  non-integers: the agent passport draft asks a canonicalizer to refuse them. `TestRFC8785AppendixB` runs all 24 number
  vectors of RFC 8785 Appendix B (bit patterns and text) through the formatter and through the document path;
  `TestNonIntegerNumbersAreCanonicalized` replaces the refusal test and signs, verifies and re-spells a card.
- **QW5: the OWASP ids are machine-checked, and the osquery pack carries ids (v45).** `rules/testdata/owasp-agentic-2026.tsv`,
  `owasp-llm-2025.tsv` and `owasp-nhi-2025.tsv` pin the three lists beside `atlas-v2026.11.tsv` (ids and titles, copied
  from the OWASP pages named in `rules/testdata/README.md` on 2026-12-07). `go test ./rules -run Frameworks` fails for an
  item or a coverage entry outside the pinned lists, a changed title, a pinned id the data lacks, and any verdict, reason,
  finding or rule that names an OWASP id outside them (a mistyped `ASI11` fails). The osquery pack now has one entry per
  query in `rules/frameworks.json` (`osquery/agent-tag.conf#<query>`, as an Elastic file has one per rule) in place of one for
  the file, and `go run ./cmd/rulegen` writes `Framework ids: ...` at the end of each query's description;
  `TestFrameworksOsqueryIDs` checks every description against its entry.
- **QW6: detection content for `enforced` records (v40).** The report's evidence line was out of date for Wazuh: rules 100818
  (every record) and 100819 (`failed`, `denied`) already existed from v31-v32. What was missing was a rule for the
  record that matters most, an agent that was stopped, and anything outside Wazuh. Added: Wazuh 100821 (level 10,
  `terminated` and `killed`) and 100822 (level 3, `gone` and `skipped`, nothing left to do), each with an
  `<info type="text">Framework ids: ...</info>` line (`TestFrameworksWazuhEnforcedRules` checks the ids against the data),
  sample lines for both in `rules/wazuh/testdata/logtest.txt`, and a real scenario in `scripts/wazuh/record-events.sh`: an agent
  whose tag is revoked while it runs, `enforce` (report) and `enforce --stop`, whose two recorded `enforced` lines the Wazuh
  CI job must match to 100818 and 100821. osquery: `agent_tag_enforced` reads the CEF enforcement messages of
  `forward --to syslog` from the `syslog` table ([how](scan.md#enforced-records-in-osquery)); the query was run
  with osquery 5.24.1 and its fields checked against `enforcement-stop.cef`. There is no `enforce-failed` record: a failed
  stop is an `enforced` record with the outcome `failed` or `denied`.
- **QW9: quoted flags in the generated rules (v41).** `UnsafeMode.Patterns` also returns `--flag "value"`, `--flag 'value'`,
  `--flag="value"` and `--flag='value'` for a flag with a value (and the two space forms for a short flag), so the Sigma,
  KQL, Elastic (EQL and ES|QL) and osquery rules, which are all written from it, match what cmd.exe and `sh -c` leave on
  a command line. The generators escape the quotes for their language. `TestUnsafeQuotedCommandLines` reads the flag texts
  back out of every generated file and applies them to command lines (bare, quoted, `=` form, and values that must not match);
  `TestUnsafeFlagsAreInEveryRule` covers every pattern of the catalog. The Sysmon job of CI also starts a `claude.exe` with
  `--permission-mode "bypassPermissions"` as its literal command line (`detach-raw` of the fake launcher) and requires the
  Windows rule to fire for it.
- Not done: the Wazuh job, the Sysmon job and the osquery syslog path did not run in this session (no Docker, no Windows host);
  CI is the first run. No KQL query for `enforced` records: the Kusto emulator test would need fixtures for the `AgentTag_CL`
  table, which no rule reads yet. Quotes that are escaped themselves (`sh -c "claude --permission-mode \"bypassPermissions\""`)
  and a flag in an environment variable or a settings file are still not matched. The ECMAScript formatter is checked against
  the RFC's vectors and not against a JavaScript engine. `Canonicalize` of the passport is not extended.

### Quick wins QW1-QW3: log chains in doctor, gzip input, a circuit breaker for stop

Three small fixes found by the round-2 research report (section 4) on shipped features, in one change.

- **QW1, `doctor` checks the log chains (v42).** A "Log chains" section runs the `audit verify` check (`chain.Verify`, against this
  machine's trusted, owner and device keys) on the launch log and the action log, and on each gateway log named with `doctor --gateway-log`
  (the gateway chooses the path with `--log`, so doctor cannot know it). One check per log: `fail` with `chain broken at seq N (file:line):
  <kind>: <detail>` and a `fix:` that says what a break is and to keep the file as evidence; `warn` for a chain that is intact and whose last
  checkpoint leaves records uncovered (or has no checkpoint at all), with the age of the checkpoint and `agent-tag audit seal` (a gateway: its
  own checkpoint flags); `pass` with the age of the last checkpoint. A log that does not exist is left out. `chain.Result` has a new member,
  `attested_at`, the signing time of the checkpoint that covers `attested_seq`.
- **QW2, gzip input (v47, v48, v53).** `telemetry.Decompress` reads what starts with the gzip magic number as the file it holds (several members
  as one stream, a cut-off stream as an error, an optional limit on the decompressed size). `dashboard --fleet` takes `*.json.gz`, `*.jsonl.gz`,
  `*.ndjson.gz` and `*.log.gz` besides the plain names and reads the agents of a file again from it, with the 64 MiB limit applied after
  decompression (a file that expands past it is named in the Fleet page's problems). `reconcile --input <any format>:<file or ->`, `--gateway-log`
  and `--action-log` of reconcile and `audit import otel:` read gzip. The gateway's usage tap decodes a copy of a gzip or deflate response (the zlib
  form of RFC 9110 or a raw deflate stream; a coroutine over the standard library readers, so a stream is charged chunk by chunk, before the client
  has the bytes) and passes the compressed bytes on untouched.
- **QW3, circuit breaker (v40).** `--max-stops N` (default 10, 0 for no limit) on `watch` and `enforce`: one pass of stop mode ends at most N
  agents, in scan order, and the rest are found again by the next pass. Independently, when at least three agents turn expired in one pass and they
  are more than half of the verified agents of the machine (`enforce.Verified`: a verified or other-owner agent, or one whose tag expired before
  the launch), nothing is stopped in that pass: a clock jump. `--no-clock-guard` turns that check off. Each case writes one `enforce-suspended`
  launch log record (`reason` `clock-jump` or `max-stops`, `outcome` `suspended` or `limited`, `action` `stop`, `pids` the agents held back and a
  `detail` with the numbers); a watch writes it when the condition starts and when it changes, `enforce --stop` every time and exits 1. The findings
  of an emergency halt are exempt from both.
- **Tests:** a doctor golden test with a log edited in one byte (`chain broken at seq 3`), an unattested tail and an intact log, and a gateway log;
  `TestGzipSnapshotsGiveTheSameFleet` (the overview, the hosts and the agents of a directory of `.json.gz` files equal those of the plain files),
  files that are not what their name says, a bomb; a real-binary reconcile and `audit import` of the same OTLP file compressed and plain (the same
  report, the same action log); unit tests of the gateway tap (all recorded fixtures as gzip, `x-gzip`, zlib and raw deflate, in pieces of 1, 5 and
  4,096 bytes, charged before the client has them; a bomb, `br`, a cut-off body) and an end-to-end gateway test with a gzip upstream whose log
  records the same tokens as the plain one; `TestGuardCheck` and, in the CLI, 20 agents with a clock 10 years ahead (0 stopped, one record) and 20
  revoked agents with `--max-stops 5` (5 per pass), and a real-binary `enforce --stop --max-stops 1` over two revoked agents.
- Not done: see [limits](limits.md#quick-wins-qw1-qw3). The `enforce-suspended` record is not in the SIEM formats, `top` or the dashboard; doctor
  does not find a gateway log by itself; gzip is read but zstd, brotli and `.zip` are not; the gateway still asks the upstream for an uncompressed
  body; `report`, `scan --input` and `top --action-log` do not read gzip.

### v83: Report polish (dark, phone, privacy, print)

The UI review of 2026-12-06 (findings 6, 21 and 28) found that the report, the one file made to be sent around, was
the surface with the most small faults: unreadable text in dark mode, drawings too small for a phone, the paths of the
machine that made it, and wording and spacing slips in the HTML and the Markdown.

- **Dark timelines.** On `main` the dark axis text was already drawn in the muted token (the rule `.agent-tl .axis` came with
  v78); what was missing was a test. `internal/report/contrast_test.go` reads the three schemes of the style sheet (light,
  dark, print) and checks 4.5:1 for every text pair (body and muted text on the page, card and soft background; the ink of
  each verdict, traffic class and severity on its tint and on the card; the label on each bar fill) and 3:1 for the bars on
  the card. It found two light pairs under the line, white on the untagged fill (3.99:1) and on the let-through fill (4.40:1),
  and those labels are black now (`--on-bar-dk`). A second test fails when a class of timeline text has no fill rule.
- **Outside labels.** `barLabel` puts the label inside the bar when it fits, else to its right, else to its left, and
  else shortens it to the count (`123 calls`) with the whole text as the tooltip, so it never runs under the lane names or
  off the plot.
- **A phone drawing.** `timelineSVG` returns two SVGs, `agent-tl wide` (720 units) and `agent-tl narrow` (250 units: a lane is
  its name, its bar and its label under the bar). The style sheet shows the narrow one up to 720 pixels (at most 340 wide) and
  the wide one above and in print. Measured in Chrome: 13.5 px at 390 pixels, 11.2 px at 320.
- **Base names.** `baseName` and `hidePaths` (`internal/report/privacy.go`): the Inputs table of the HTML and Markdown, the
  configuration and BOM headings, the "Compared with" line and the input problems name a file by its last element, with `/` or
  `\`, and any other absolute path in a problem is cut to its file name. The JSON is unchanged.
- **Plurals and Markdown.** `data-unit` for the phone cards of Owners and Hosts (the CSS wrote "agents" for any count), plural
  labels for the traffic and tool call tiles, "1 request" in the Markdown traffic line; `mdTimelines` no longer starts with a blank
  line, so there is one blank line before every heading, and a What to do title ends in a full stop inside the bold text.
- **A traffic finding.** When the gateway refused requests, What to do says "N model API requests refused by the gateway" (severity
  4) and points to the traffic section, so a gateway-only report never ends in "Nothing stands out" with refusals in it.
- **Print.** `break-inside: avoid` on findings, list items, stats, legends and drawings as well as cards and rows; the print
  block sets every token the dark block sets (a test compares the two); host names stay whole on screens of 721 pixels or more.
  `Chrome --print-to-pdf` of the golden report and a six-agent timeline report: 72 and 42 blocks, none split over two pages
  (the same check on a copy with the rules turned off splits 6).
- **Tests:** `TestGoldenOneLaunch` (the "1 launch" report, HTML and Markdown byte for byte, in `testdata/report-one-launch.*`),
  `TestReportNamesInputsByFileName`, `TestMarkdownHeadingsAreSeparatedByOneBlankLine`, `TestPhoneTimelineText`,
  `TestBarLabelsStayInTheirLane`, `TestNarrowTimelineHoldsItsLabels`, `TestReportTextReachesAA`, `TestTimelineTextHasAFillOfItsOwn`
  and `TestPrintUsesTheLightTokens`; the other golden reports were regenerated after reading their diff.
- Not done: see [limits](limits.md#report-polish-v83). Print was checked in Chrome only; the refusal entry names no owner; the JSON keeps
  the paths; the shared fills are not darkened; the dashboard and `top` are not part of this version.

### v82: `top` on small terminals

The UI review of 2026-12-06 (findings 15, 16, 17 and 27) captured `top` at 140x40, 100x30, 80x24, 60x20, 40x10 and 24x6
and found that the smaller the terminal, the less it said about the machine: the title bar spent its width on the
device name and dropped the posture, a narrow table kept the tag and cut the name of the agent, the help and the notes
overlay lost what mattered without saying so, and a selected invalid row was a grey bar with red blocks.

- **Posture first** (`header` in `internal/tui/view.go`). The title bar picks, from the widest to the narrowest, the first
  plan that fits: the sentence, then its short form (`× 3/7 accounted for`), each in front of tabs with the long names
  (`Launch log`, `Activity timeline`), the short ones (`Activity`, `Log`), the inactive tabs without padding, the active
  tab named and the others as digits, and last the symbol and the count (`× 3/7`) with digits only. The device name takes
  what is left, cut to fit, or goes. Waiting approvals stay on the tab (`4:3`). This replaces the plan v79 had added
  (which still lost the posture at 80 columns).
- **Column priorities.** `AGENT` keeps 14 columns and `OWNER` 10 (a column whose content is narrower keeps only that);
  the order in which columns go is the tag, the purpose, the owner. When nothing is left to drop, the columns give up
  down to 8 instead of pushing `UPTIME` off the screen. The summary line loses the verdict words before it is cut.
- **Overlays.** The help is chosen by rank for the rows it has: everything when it all fits, else the legend of the verdicts
  first and then the keys by rank (`q quit` is rank 0, the keys that move, open, filter and search next), with the count of
  the keys left out on the bottom edge. Long descriptions have shorter forms, and the box is as wide as its longest line
  (two columns from 120 columns, as wide as they need; it was a fixed 116). The notes box shows whole notes only and its
  bottom edge says `… 964 more` (`... 964 more` in ASCII).
- **Footer and status line.** Each hint has a rank; the footer shows them in order while they fit, never a lesser one while a
  greater one is gone, and `? help  q quit` always. The status line drops `every 3s` and then the time of the scan before it
  would cut the count of notes. The notice after `s` says `sort agent`, as the summary line does.
- **Selection.** In a theme that highlights with reverse video the selected row is one bar, and the verdict (the first run of
  colored cells) keeps its color; the shaded themes keep every color as before.
- **Too small.** Below 40x6 the message is the whole sentence, a shorter one, or the sentence wrapped over the rows, never cut.
- **Gateway findings.** The kind of a finding is under `AGENT`, its launch under `OWNER` and its text where the counts are.
- **Tests:** golden screens at 80x24, 60x20, 40x10 (Unicode and ASCII), 24x6 and 30x5 and the help at 80x24, 60x20 and 40x10;
  the posture on the first row at every width from 40 to 140 in both charsets; whole names at 80x24 (a 14-character name
  among them); 1,000 notes ending in `… 964 more`; `q quit` in the help at seven sizes; the footer's order at every width
  from 40 to 110; the verdict color of a selected row; and `TestTopOnA80x24Terminal`, which drives the real binary on a
  pseudo-terminal of 80x24.
- Not done: see [limits](limits.md#top-on-small-terminals-v82). Only the Agents tab was reworked for width: the Log, Activity,
  Pending and gateway tables keep their own column rules. No terminal other than a Linux pseudo-terminal and tmux was tried.

### v81: Dense logs and timeline first

The UI review of 2026-12-06 (findings 14, 20 and 29 and the time rules of its section 8) found that the pages
meant for reading many rows showed few of them, that the Overview paid for data it did not show, and that a time
said nothing about its zone.

- **Compact density.** `AT.densityToggle` (`core.js`, styles in `density.css`) puts a Comfortable | Compact switch in the
  toolbar of the Gateway log, the Launch log and Hosts; `data-density` on the root element is the one setting, kept in
  local storage under one key. Compact is one line per row (fixed column widths, an ellipsis, the second line of a
  cell in its hover text), about 30 pixels: 25 requests fit 1,280x900 where comfortable rows of 118 pixels showed 6.
  Not on a phone, where rows are cards. A test (`TestScriptsBuildPagesOnlyFromText`) used to forbid all web storage;
  it now allows this one use (`DENSITY_KEY`, the string "comfortable" or "compact") and nothing else.
- **Sticky headers.** The table header already stuck from 1,100 pixels (v76 noted it); it is kept and checked
  (`TestDashboardDenseLogs` scrolls 1,500 pixels and looks for it). The day of the Launch log sticks as well.
- **Empty columns.** The Gateway request table is drawn from a list of columns and leaves out a column no loaded request
  has anything in (Verdict, Agent, Request, Size), and Hosts leaves out Gateway; each says so in a line above the table.
- **Lighter polling.** `GET /api/gateway?summary=1` answers `GatewayTotals` (about 500 bytes for 1,500 requests, 530 KB
  for the full payload; each answer has its own cache entry and ETag). The Overview uses it, the navigation count is
  fed from it, and the Gateway page is no longer prefetched (a route can say it is `heavy`). A route can say how
  often its data changes (`refreshMs`): Fleet, Hosts and Changes 30 seconds, Tags and the report 15, the rest 5. The live
  pill waits three of that page's refreshes before it says the data is stale.
- **Timeline.** A source that is not recorded is a chip with an arrow in the strip; a press shows why and the command
  under the strip (the commands are the same text, in `AT.cmdBlock`). With three or more sources missing the first event
  starts at 745 pixels of a 900-pixel window (it started below it). "Since the start -0:22" reads "22s before the start".
  The strip says "Times in CET".
- **Time zones.** `ATTime.full` (`timefmt.js`) is the hover text of every `<time>` and of the labels of the charts: the
  local time with the zone's name, the zone and the UTC time. A line with a clock in it has `ATTime.note` ("Times are in
  Europe/Prague (CET)") on hover. `TestTimeHelpersRunUnderNode` runs the helpers under `TZ=Europe/Prague`; the browser
  test visits eleven pages and fails for a `<time>` without a zone.
- **Go to the requests.** A button in the head of the Gateway page scrolls to the table, with its header at the top.
- **Tests:** `TestGatewaySummaryHasTheTotalsAndNoRequests`, the time-zone cases of `TestTimeHelpersRunUnderNode` and
  `TestDashboardDenseLogs` (a Chrome run at 1,280x900 over a log of 1,200 requests: 25 rows, the header, the Overview's
  requests, a missing column, the timeline's first event, a zone on every time), asked for by the brief's acceptance.
- Screenshots (from the demo, after the change): [Gateway, compact](img/dashboard/v81/gateway-compact-1280-light.png),
  [Gateway, comfortable](img/dashboard/v81/gateway-comfortable-1280-light.png),
  [timeline with sources folded](img/dashboard/v81/timeline-1280-light.png),
  [Hosts, compact, dark](img/dashboard/v81/hosts-compact-1280-dark.png),
  [Gateway requests, phone, dark](img/dashboard/v81/gateway-requests-390-dark.png),
  [timeline, phone](img/dashboard/v81/timeline-390-light.png).
- Not done: see [limits](limits.md#dense-logs-and-time-zones). The hover text is for a pointer, the zone is the browser's and
  not on a touch screen, the empty-column rule looks at the loaded rows only, the Overview still asks for seven endpoints
  every five seconds, compact has no phone form, other browsers and Windows were not run, and the review's other findings
  (one verdict language v78, vocabulary v79, approvals joined v80, `top` v82, report v83) are not part of this version.

### v77: Honest data states

The UI review of 2026-12-06 (findings 3, 4, 8, 9 and 18 and the empty-state copy of its section 7)
found places where the pages said something the data did not.

- **Zero time:** `first` and `last` of `/api/fleet` are left out when there is no report; the page
  treats an epoch or zero time as missing in every helper (`parse`, `clock`, `ago`, `timeEl`) and
  shows one empty state, with when it looked, instead of a banner and an empty state.
- **Restarts:** `fleet.Compare` pairs an untagged process that is gone with an untagged one that was
  not there, for the same host, product and account, and reports the pair as `restarted_untagged`
  (the Changes page, the Fleet card, the report summary). They are in neither "new" nor "resolved".
  `internal/fleet/diff_test.go` pins it.
- **Clock ahead:** a time more than 5 minutes ahead of the clock reads "clock ahead (7 h)" with both
  clocks in its tooltip. `/api/gateway` has `ahead` (the requests the server read as ahead), the
  Gateway page a banner and the Overview card a line.
- **Offline:** when the server stops answering, the page redraws once with every relative time "as of"
  the last answer, dims the data, and says so in the notice and the connection pill; it redraws when the
  server is back. A tag's time to expiry keeps counting forward (`agoRaw`).
- **`top`:** the reconcile input of a gateway log has `skipped` and `skipped_why`
  (`docs/schema/reconcile.schema.json`); the gateway view says `1000 lines skipped: unknown verdict.`
  instead of "no records".
- **Copy:** "Nothing to look at yet" with a neutral mark instead of the green check on the Overview of
  an account with no agents, neutral KPI lines, and the scan time in the Agents empty state.
- Not done: see [Honest data states in limits](limits.md#honest-data-states). Paired restarts can hide
  a real new untagged agent of the same product and account, a clock that runs behind is not flagged,
  "as of" is the browser's last answer and not the data's time, the redraw loses state that is not in
  the address, only the gateway view of `top` says what it skipped, and the other findings of the
  review (layout containment v76, one verdict language v78, vocabulary v79 and the rest) are not part
  of this version. The pages were checked in Chrome at 1280 and 390 pixels in light and dark; the
  Overview of an account with no tags and the Changes page still widen the page past their viewport
  (findings 1 and 11, v76).

### v80: Approvals and response, joined

The UI review of 2026-12-06 (findings 5 and 26) found that a call held by a `require_approval` rule showed as
**Denied** on the activity timeline and as **Waiting** or **Approved** on the Approvals page, that neither page
linked to the other, that the timeline dropped the arguments of the call, and that the page of an agent whose claim
does not hold explained the verdict and offered no next step.

- **One state for a held call.** `/api/timeline` joins each tool call that a rule matched (the `approval`,
  `approval_rule` and `approval_request` members of the action record) to its request in the approvals directory,
  read again on every request: `waiting`, `approved` (with the end of the approval, one use or not, and the approver
  key), `expired`, `used`, `would-hold` (report mode: the call ran) or `unlisted` (the request has left the directory).
  Each carries the request id, the rule and its message, the call as `agent-tag approve` prints it (the log keeps
  only "git"; the request has `git push origin main`) and the approve command. The row says "Waiting for a person",
  "Approved until ...", "Expired" or "Used"; the details have the whole request and an "Open in Approvals" link to
  `#/approvals?r=<request id>`, which scrolls to the row, focuses it and marks it. "Denied" stays for deny rules,
  the tool scope, a halt and the AuthZEN policy decision point: a held call is no longer counted as refused in a
  group's badge, in the chart or in the "Needs a look" filter's tone.
- **Approvals rows say whose they are.** `/api/approvals` adds `owner` and `agent` (from the tag in the store) and
  a row shows "release-bot of Petr Hromádka" and a link to the timeline of its launch.
- **A Respond card on the agent page** of an agent that is not yours or verified: copyable commands (text; the page
  still never runs anything). "Record that it was found" and "Stop it" are `agent-tag respond --wazuh` fed the one
  JSON line that Wazuh would send, built from the scan (same pid, start time and executable hash, so a reused pid
  is not hit; `--action flag` first), and "Revoke its tag" is `agent-tag revoke <tag id> --reason "..."` when the tag
  exists and is not revoked already. Without the executable hash (another account's process, not run as root) the
  card says so and offers `sudo agent-tag scan --json`.
- **Framework ids link out:** ATLAS techniques, mitigations and tactics to `atlas.mitre.org/<kind>/<id>` (all
  three page kinds opened in Chrome on 2026-12-06), OWASP ids to the list page of the source named in
  `rules/frameworks.json` (the lists have no page per item that is stable). A plain anchor in a new tab with
  `noopener noreferrer`; the dashboard never loads anything from those sites, and its `Referrer-Policy` is `no-referrer`.
- **Tests:** `TestDashboardTimelineApprovals` (three held calls and one plain call under the seeded enforce policy,
  one approved with the real `agent-tag approve`: 1 approved and 2 waiting, none "denied", the call and rule of each,
  owner, agent and launch on the Approvals API); the layout demo now also approves one of its three requests, so
  the layout test sees both states.
- Not done: see [limits](limits.md#approvals-and-response-v80). The row link is in the details, not on the row; the
  card shows commands and runs none; nothing was checked against a real Wazuh; no screenshots of Firefox or Safari.

### v76: Layout containment and reflow

The UI review of 2026-12-06 found four pages that were wider than their window (first-run Overview, the
approval cards on a phone, a Changes heading, the Hosts table), all with one cause: text that cannot wrap
inside a flex or grid item whose minimum width is its content. v76 fixes them at the cause and adds the
test that finds the next one.

- **One command block.** `AT.cmdBlock` and `.cmd` in `app.css` (a grid of `minmax(0, 1fr) auto`, `pre-wrap`,
  `overflow-wrap: anywhere`, a 24 pixel Copy button) replace the four copies (`.ov-cmd`, `.ap-cmd`, the
  empty state's and the timeline's). A command wraps; it never scrolls.
- **Containment rules.** Grid and flex items that hold text may shrink (`min-width: 0` on card heads and
  page heads, `minmax(0, 1fr)` on the setup steps and the approval how-to, `align-items: stretch` in the
  phone layout of an approval); `body` has `overflow-wrap: break-word` and `.page-sub` `anywhere`, so a long
  path (the state directory, a log file) is cut at the edge of its box. A heading badge may run to two lines
  (`:is(h1, h2, h3) .badge`); a card heading may wrap under 720 pixels.
- **Smaller fixes.** Hosts: the gateway cell breaks after the dot, not inside "139 req", so the table fits
  its card at 1,280. Overview: the stat labels wrap instead of ending in "Let thr...". Agents: one cut of a
  tag id (the script's middle cut), not a second one by CSS. Fleet and Changes: host names do not break at
  their hyphen on a wide screen. Tags: the Owner column keeps "Platform team" on one line. The host history
  and the gateway "By launch" verdict pairs fit a 320 pixel window.
- **The timeline list** is as tall as its rows up to its limit, so the last row is never cut by a few pixels,
  and a list that goes on shows a shadow at the edge that has more behind it (scroll shadows, pure CSS).
- **The check.** `go test ./e2e -run TestDashboardLayout` starts headless Chrome (`--remote-debugging-pipe`,
  a small DevTools client in `e2e/chrome_test.go`, no new module), loads every route of a dashboard with
  data and of an account that never ran agent-tag at 1280x900, 390x844 and 320x640, and runs
  `e2e/testdata/overflow.js` on each: the document may not be wider than the window, no element may end past
  the window or past its card outside a box that scrolls or clips, no box may hold text wider than itself, no
  command may scroll. It finds Chrome through `AGENT_TAG_CHROME` or the usual names, skips without one, and
  fails instead when `AGENT_TAG_REQUIRE_CHROME` is set (CI sets it on Linux and macOS). `AGENT_TAG_E2E_SHOTS=<dir>`
  keeps a screenshot of the timeline at each size. A test in `internal/dashboard` fails for a `white-space: pre`
  rule without `overflow` and for a command box built outside `cmdBlock`.
- Screenshots (from the demo, after the change):
  [first-run Overview, 1280](img/dashboard/v76/overview-empty-1280-light.png),
  [first-run Overview, phone, dark](img/dashboard/v76/overview-empty-390-dark.png),
  [Approvals, phone](img/dashboard/v76/approvals-390-light.png),
  [Changes, phone](img/dashboard/v76/changes-390-light.png),
  [Hosts, dark](img/dashboard/v76/hosts-1280-dark.png),
  [timeline with the shadow at its foot](img/dashboard/v76/timeline-1280-light.png).
- Not done: the Windows run of the browser check (Chrome's pipes cannot be passed to a child there; CI skips
  it), other browsers (Firefox, Safari), widths between the three checked ones, zoom and text-size changes,
  and the `#/hosts` header that sticks under the app bar only from 1,100 pixels (below that the table sits in
  its scroll box). The Gateway request table already keeps its header at 1,280. The Fleet "Let through"
  colour, the vocabulary of reason codes and the density toggle are v78, v79 and v81. See
  [Dashboard layout in limits](limits.md#dashboard-layout).

### Quick wins QW7 and QW8: emergency halt, and "approved but did it run?"

- **`agent-tag halt`** (QW7, extends v40 and v49): signs a halt order with an owner key and stores it in the user store or, with
  `--machine`, in the machine policy directory; `--owner` halts one owner's agents, `--reason` is signed into it, `--status`
  shows it and `--clear` removes it. While it is in force the hook refuses every tool call (exit 2, `decision: denied:halt`,
  `halt: hlt_...`) before any policy, scope or approval, `run` and `wrap` refuse to start an agent (exit 125, a `refused`
  record), the gateway answers 503 with the reason `halted` in `observe` and `require` mode (`deny_reason`, `halt` in its
  log) and `watch --enforce=stop` ends the tagged agents that run, with the enforced reason `halted`. A halt file that
  is there and cannot be used halts every agent. `doctor` warns while a halt is in force. See [Emergency halt](halt.md).
- **`approve --list` joins the action log** (QW8, v49): each approval shows `approved, ran (exit 0)`, `approved, not run` or
  `approved, ran, failed (exit 1)`, from the post record of the same tag, tool and arguments digest after the approval was
  signed, with the number of runs for an approval that was used again. `--json` has `ran.outcome` (`ran`, `failed`,
  `not-run`, `unknown`). `--action-log` names another log. See [Did the approved call run?](approvals.md#did-the-approved-call-run).
- Evidence: the research report's QW7 (codex#59060, Pipelock and agent-governance-toolkit kill switches) and QW8
  (agent-governance-toolkit#4617, where "consumed" cannot tell "not run" from "ran").
- Tests: an end-to-end test of the binary (a hook call is refused, `run` exits 125, the gateway answers 503 `halted`, and after
  `halt --clear` all three pass again; an owner's halt; a file that is not an order), one in which `watch --enforce=stop` ends a
  tagged agent and its child and leaves an untagged one, and an approve test that seeds three requests (ran, not run, failed)
  with a run from before the approval that does not count.
- Not done: see [Emergency halt and approved calls in limits](limits.md#emergency-halt-and-approved-calls). No halt in `top`
  or the dashboard, no per-tag or per-agent halt (revoke a tag for that), no expiry or scheduled clear, no signed clearing
  record, `attach` is not refused, nothing was run against a live agent product, and an approval's outcome is read from the
  action log only (no gateway log join, no crash recovery).

### v58: Offline verification of foreign agent identity tokens

- **A verifier of its own, `internal/jose`,** reads a compact JWS (RFC 7515), a JWKS (RFC 7517), a single
  JWK or a SPIFFE bundle, with the standard library only. Algorithms: EdDSA (RFC 8037), ES256, ES384,
  RS256, RS384, RS512 and PS256, each profile with its own allow-list. `none` and the HMAC algorithms are
  refused under their own reasons, so a token that swaps its algorithm for HS256 and signs with the public
  key fails; an RSA key under 2048 bits, a private member in a key file, a duplicate `kid`, a `crit`
  header, a padded or duplicated segment and a token over 32 KiB are refused. A key set of more than one
  key needs a `kid`. The signature is checked before any claim is read.
- **Profiles:** `jwt-svid`, `entra-agent` (`xms_act_fct`, the tenant and the issuer), `aws-sts`
  (the `https://sts.amazonaws.com/` claims), `id-jag` (`typ` `oauth-id-jag+jwt`) and `txn-token`
  (`typ` `txntoken+jwt`); `auto` detects the profile from the unverified header and claims.
- **`agent-tag token verify <token|file> --keys <file>`** prints the normalised claims, or the reason
  (`alg-none`, `alg-hmac`, `bad-signature`, `kid-not-found`, `audience`, `expired`, `not-yet-valid`, `key-type`
  and the others) with a fix line. `--tag` compares the token with the tag's links.
- **`run`, `wrap` and `attach` take `--identity-token`** (and `--identity-keys`, `--identity-aud`,
  `--identity-iss`, `--identity-profile`). The launcher verifies the token, compares its subject with the
  tag's `spiffe_id` or `entra_agent_id` link and writes `link: verified`, `mismatch` or `claimed` to the
  launch log. The new binding **`identity: required`** (`issue --identity required`) refuses a launch
  without a verified token with exit 125.
- **Where it shows:** `verify`, `scan` and `reconcile` list each link as claimed, verified or mismatch;
  the Agent Passport's `agent_tag` extension says `identity_link` when a token verified or contradicted the
  link; the dashboard agent card and the detail pane of `top` show "linked identity: verified / claimed /
  mismatch".
- **The gateway** takes `--require-identity-token --identity-keys <file>`: after a valid proof it also needs
  a JWS in `Authorization: Bearer` (or `Agent-Tag-Identity-Token`) that verifies against the key file and names
  the tag's linked identity. The refusals are `identity-token-missing`, `identity-token-invalid` and
  `identity-link-mismatch`, each with ATLAS and OWASP ids in `rules/frameworks.json`.
- **Tests:** `go test ./internal/jose -run 'Vectors|Profiles|Negative'` (the RFC 7515 A.2 and A.3 and RFC 8037
  vectors, a fixture per profile and every algorithm, and the six negative classes), `FuzzJWS` and
  `FuzzKeySet`, and the end-to-end tests of the binary (`e2e/identity_token_test.go`,
  `e2e/gateway_identity_test.go`).
- Not done: see [Foreign identity tokens in limits](limits.md#foreign-identity-tokens). Keys are never
  fetched (no JWKS URI, no SPIFFE federation endpoint, no OIDC discovery), the launch log is the launcher's
  own record and the token is checked once at launch, no live issuer (Entra, SPIRE, AWS) was used, only
  fixtures that follow the documented claims, and Google Cloud and SAML are out.

### v60: AuthZEN 1.0: ask a policy decision point, or be one

- **`internal/authzen`** is the AuthZEN 1.0 HTTPS JSON binding, standard library only: the information model, a client (timeout,
  `on_error`, no redirects, a bearer token from an environment variable, a decision cache in memory or in files keyed on the whole
  request and the PDP's URL, single and boxcarred evaluations) and a server (`/access/v1/evaluation`, `/evaluations` with defaults and
  the three `evaluations_semantic` values, `/.well-known/authzen-configuration`, bearer authentication, `X-Request-ID`, the errors of
  the specification's table). The wire vectors are the examples of `api/authorization-api-1_0.md`.
- **The hook** asks after the halt, the deny rules and the scope and before `require_approval`: `denied:authzen` in enforce mode
  (`scope_mode`), `authzen: would-deny` in report mode, the reason on stderr; `error` with `on_error` deny or allow, each recorded
  with `authzen_reason` and `authzen_cached` in the chained action log, the schema and the timeline and `top`. **The gateway** asks for
  a request with a valid proof after the scope and the policy rules (403 `authzen-denied`, 503 `authzen-error`; logged in observe
  mode). **`run` and `wrap`** ask before the launch with `authzen.launch: true` (exit 125).
- **`agent-tag pdp serve`** verifies the tag (signature, expiry, revocation, status; from the store or `subject.properties.token`),
  honours a halt, and decides `tool.call` from the hook policy's deny rules and the scope of the tag and its receipt, `http.request`
  from the scope's hosts and MCP servers, the receipt's routes and a gateway policy file, and `agent.launch` from the tag; any other
  action is denied. A listener that is not loopback needs a bearer token.
- **Tests:** the specification's examples against the server and the client; the client's failures (timeout, 401, 500, a redirect, a
  body that is not a decision) under both `on_error` values; the cache against a clock (the TTL to the second, every member of the
  request as part of the key, failures never kept, the file cache across hook processes); the hook per agent dialect with a fake PDP
  in `httptest` (every `Bash` call denied with its reason, no `Read` call, report mode, timeout, the cache); the gateway through the
  binary with a fake PDP that denies one route (require, observe, `on_error`, the cache); `run` through the binary; `pdp serve`
  through the binary (scope, hosts, MCP servers, revocation, halt, bearer token, the hook that asks it).
- Not done: see [AuthZEN in limits](limits.md#authzen). The Access Request and Approval Profile (Draft 1) is only noted as a later mapping
  to `agent-tag approve`; no search endpoints and no signed metadata; the PEP does not read the PDP's metadata; no tool arguments go to
  the PDP; nothing was run against Cedar, OPA, Topaz or another live PDP; `pdp serve` does not evaluate `require_approval` rules or quotas
  and keeps no chained log.

### v61: Cloud and background coding agents

- **Tag claims** `identities` (`github-app:<slug>`, `github-bot:<login>[bot]`, `github-actor-agent:<name>`, `git-email:<address>`),
  `repos` (`owner/name`, or `owner/*`) and `requesters` (`github-user:<login>`), set by `issue --cloud-identity`, `--repo` and
  `--requester`. Shapes are checked, a wildcard is refused everywhere except as the name of a `repos` entry, `repos` and `requesters`
  need `identities`, and format version 1 cannot carry them (spec section 6.10).
- **`reconcile --input github-audit:<file>`** reads the audit log export (one array, `gh api --paginate`'s arrays, `--slurp`'s array of
  arrays, or NDJSON) and groups the agent events by `agent_session_id`. **`--input git:<directory>`** runs `git log` with a fixed format
  (no library, a hardened configuration) and reads trailers. A session or a commit is `verified`, `other-owner`, `claim-invalid`
  (`expired`, `not-yet-valid`, `revoked`, `binding-mismatch:repo`, `binding-mismatch:requester`, `trailer-only`) or `untagged`. A
  trailer under a human author is a claim and never `verified`. The audit log and the commits of one session are joined.
- **Catalog:** class `cloud` and an `identity` member (actors, bots, authors, trailers, a note, sources). Copilot's coding agent and
  Cursor's Cloud Agents have documented shapes; Devin, Jules and Codex cloud are listed as "no identity documented", with what was read.
  Claude Code and the Copilot CLI got their documented trailers.
- **Findings** `cloud-agent-untagged` and `cloud-agent-workflow-write`, with framework ids; the report and the fleet view have a
  "Cloud agents" section and card (sessions, repositories, verdicts), the report has entries in What to do; the reconcile JSON has a
  `cloud` member in its schema.
- **Tests:** the audit log readers on every export form and on hostile text; the trailer reader on every shape, on a generated git
  repository and on a hostile message; the reconciler's four verdicts, the lifecycle of the tags, the join of audit and commits, and a
  golden scenario with the seeded counts; tag and binding validation; the schema against the types; the report, the fleet overview and
  two end-to-end tests through the binary.
- Not done: see [Cloud agents in limits](limits.md#cloud-agents) and [cloud-agents.md](cloud-agents.md#not-covered). Nothing was run
  against a live organisation or a live vendor; only GitHub; no connector for the audit log (the export is a file you fetch); commit
  signatures are not verified; Devin, Jules and Codex cloud have no documented identity to bind; the SIEM formats, the CSV, `top`
  and the terminal views carry no cloud sessions; enforcement of a cloud agent's access is the organisation's.

### v59: Shared Signals: CAEP and RISC events out and in

- **`internal/ssf`:** the SET (RFC 8417) with a strict receiver profile (`typ: secevent+jwt`, no `exp`, no `sub`, a `sub_id`, one event), the subject
  identifiers `opaque`, `uri`, `iss_sub` and `complex`, signing with EdDSA (the owner key) or RS256 (`keygen --ssf-rsa`), and verification with the
  v58 `internal/jose` against key files you configure. Config is `ssf.json` in the state directory; without it nothing is sent or read.
- **Out:** `revoke` sends one event per receiver, CAEP `credential-change` (`change_type: revoke`) or RISC `credential-compromise` when the reason says
  so; `watch --enforce` and `enforce` send `session-revoked` for a stop or an expiry, and for a verdict that went from `verified` to `claim-invalid`.
  Delivery is push (RFC 8935, the `ssf-push` target, retried on 5xx and 429, kept and sent again by `ssf flush`), poll (RFC 8936, `ssf serve` on
  loopback) or files. Each delivery is an `ssf-emit` record of the launch log. `publish` writes `.well-known/ssf-configuration` and the key set.
- **In:** `ssf receive` takes SETs from a directory, a loopback push endpoint or a poll; refuses a wrong issuer, audience, signature, algorithm, stale or
  future `iat`, and a replayed `jti`; stores a revoking SET as its signed JWS and verifies it again on every read. A `session-revoked`,
  a revoking `credential-change` or a `credential-compromise` naming a tag id, an Entra agent id or a SPIFFE ID is honoured by `watch --enforce`
  (reason `ssf:<event>`, "SSF: session-revoked from <issuer>" in `top` and the dashboard) and by the gateway (403 `ssf-revoked`). A session event only
  covers sessions that started before it.
- **WISE (draft 04):** `credential-revoked` and `workload-disabled`, behind `wise` and a receiver's `profile`.
- **Tests:** the RFC 8417 example SET, push and poll round trips in httptest, `jti` replay, wrong `iss` and `aud`, an untrusted key, tampering, stale and
  future `iat`, the subject matching and session scope, planted files, per-receiver failure and `flush`, the connector contract; end-to-end tests
  of the binary (a SET stops a running tagged stub agent and its child within interval plus grace, the receiver's refusals, subjects by Entra id and
  SPIFFE ID, the gateway, and `revoke` sending exactly one SET to each of a push receiver (with a 503 first), a poll receiver and a file receiver).
- Not done: see [Shared Signals in limits](limits.md#shared-signals). No stream management API, no long poll, one event per SET, no key fetching,
  nothing run against a live Entra, Okta or Google, WISE is a draft, and `credential_type: agent-tag` is not a registered value.

### v65: Managed settings: generate and verify the vendors' administrator files

- **`agent-tag managed generate --agent claude-code|codex [--os linux|macos|windows] [--out dir]`** writes the system-level file of the vendor
  ([Managed settings](managed.md)): Claude Code's `managed-settings.json` at its three documented paths, Codex's `requirements.toml` at
  `/etc/codex/` and `%ProgramData%\OpenAI\Codex\`, and for Codex on macOS the `.mobileconfig` that carries the same file in
  `requirements_toml_base64` of the `com.openai.codex` domain. Each runs `agent-tag attach` and `agent-tag hook`, forbids the catalog's
  bypass modes (`permissions.disableBypassPermissionsMode`, `allowed_sandbox_modes` without `danger-full-access`) and ignores user
  and project hooks (`allowManagedHooksOnly`, `allow_managed_hooks_only`). The paths and their sources are the `managed` member
  of the catalog; the hook entries are the ones `integrate --managed --audit` writes (shared, with a new `ForbidBypass` option).
- **`agent-tag managed verify [--root dir]`** reads the deployed files: `managed-missing`, `managed-weaker` (a hook gone, the
  bypass mode or user hooks allowed) and `managed-drift` (not the file that was signed). The signed digest is an entry of kind
  `managed` (`<agent>:<os>`) in the owner's allow-list, so it is signed, published, pulled, rollback-checked and trust-checked like
  any allow-list; one from an untrusted key is refused.
- **`doctor`** has a "Managed settings" section, `scan --inventory` a `managed` member and section, and `watch` says once per agent
  that a running catalogued agent has neither a hook nor a managed file (the case of node9-proxy#522).
- **Tests:** golden files per agent and OS, each generated file read by its format's rules (a second, minimal TOML reader for the
  TOML), the catalog's bypass settings against the file, verify on temp roots (ok, weaker, drift, missing, the macOS profile),
  an untrusted digest, the CLI success check, the `doctor` golden output and the watch alert.
- Not done: see [Managed settings in limits](limits.md#managed-settings). No file was read by a live Claude Code or Codex, and
  the macOS profile was not installed by an MDM; only Claude Code and Codex are generated (the other agents' system files are
  printed by `integrate --managed` and not verified); the auto-approve modes are not forbidden; `verify` reads files, not what the
  agent loaded; no deployment and no monitoring between two runs; the statuses have no ids in `rules/frameworks.json`.

### v64: Secret access and agent-config writes by agent descendants

- **Classifier:** `catalog/sensitive-paths.json` (about 26 classes, each path with a `source` URL or a `reason`, a test) plus the config
  paths of every agent in `catalog/agents.json` (class `agent-config/<kind>`). `catalog.Sensitive.Match(path, home)` takes `~/`, absolute
  and relative patterns, case-insensitively, with `*`, `?` and `**`; a shell glob in the path overlaps the patterns. Trusted
  writers (git, agent-tag, and the editors of the catalog) are named in the file.
- **Action log:** `FactsOf` classifies the paths the hook already extracts (v57); `audit.Record` gains `finding: "secret-access"` and the
  class ids (at most 8, no path), on the before and after records. `sensitive: true` is a policy matcher (credential classes only;
  with `strict` an unreadable command counts). `reconcile --action-log` makes a per-launch `secret-access` finding; the dashboard timeline,
  the `top` Activity tab and the report show it. Report mode only: nothing is refused for it unless a policy rule says so.
- **File telemetry:** `internal/telemetry/files` reads Sysmon event 11, Defender `DeviceFileEvents` (writes) and `SensitiveFileRead` of `DeviceEvents`
  (reads), osquery `process_file_events` and eslogger `open`, `create`, `write` and `rename`; each reader names its vendor fields in its doc
  comment and is marked untested live. `reconcile` joins the events with the process tree: `agent-config-written` (reasons
  `lifecycle-ancestor`, `agent-descendant`, `other-process`; the agent writing its own files and trusted writers are left alone) and
  `secret-access` (the reader is an agent, below one, or below a package manager that runs install scripts). One finding per process, file and reason.
- **Rules:** Sigma `file_event` for Windows, Linux and macOS, Defender KQL (Kusto emulator fixture and expected rows), Elastic EQL, the osquery query
  `agent_tag_config_written`, and a Sysmon `FileCreate` filter, all generated by `go run ./cmd/rulegen` from the catalog; `go test ./rules` fails on drift.
- **CI:** `TestSysmonChainsaw` runs a stub that writes `.claude\settings.json` (fires) and a copy named `claude.exe` (silent) under Sysmon and Chainsaw.
- **UI:** timeline rows and a group badge (`Secret access`), a `secret access` count and a `!` mark in `top`, a "Secret access and agent configuration" section
  in the report (HTML, Markdown, JSON, with What to do entries).
- **Correction:** the research report names ATLAS `AML.T0082` for "Credentials from AI Agent Configuration"; in the vendored ATLAS v2026.11 that is `AML.T0083`
  (`AML.T0082` is RAG credential harvesting), so `rules/frameworks.json` uses `AML.T0083`.
- Not done: see [secret access in limits](limits.md#secret-access-and-agent-configuration-writes). The hook finding reports what a command line names, not that a file was read;
  Sysmon has no read events and event 11 misses in-place changes; Defender's `SensitiveFileRead` is not documented by Microsoft and its coverage is unverified;
  trusted writers are judged by image name; a git checkout of a planted config is not flagged; OTel-imported records are not classified; no connector pulls file tables;
  no live Sysmon, Defender tenant, osquery audit setup or `eslogger` was read, and the Kusto emulator and the Windows Sysmon CI job did not run for this change before the pull request;
  the SIEM formats of action records carry no finding; there is no custom classifier flag.

### v63: AI egress attribution

- **`catalog/endpoints.json`** lists 207 hosts of model APIs and AI services: provider, category (model provider, inference platform,
  aggregator, gateway, relay, developer tool, web assistant, agent infrastructure, model download), `shared`, confidence (`high`: the provider
  documents it; `medium`; `low` for resellers), a source URL for every entry (a test), and Anthropic's documented address ranges. It
  also names the base-URL variables that point an SDK at another host. The old hard-coded lists (the agents' `llm_domains`, the
  providers' `llm_api_domains`) are covered by it, `llm_api_domains` is empty in `agents.json`, and `go run ./cmd/rulegen` writes the six
  LLM-egress rule files from it: they list the 48 old hosts and 119 new ones (167 in all), none removed (test `TestEndpointsGeneratedRules`; the diff of the
  generated files is in the pull request).
- **Six inputs of `reconcile`** (`internal/telemetry/network`): `sysmon-net` (events 3 and 22), `defender-net` (`DeviceNetworkEvents`),
  `elastic-net` (ECS `network` and `dns`), `zeek` (`dns.log` and `conn.log`, TSV and JSON), `proxy` (CSV with `--proxy-columns`) and
  `network` (normalized events), with `--client-map`, `--dns-window` and `--endpoints`.
- **The join** in `internal/reconcile/egress.go`: events to processes by device and entity id or process id and start time; connections to
  hosts by name, by the DNS answers of the same client in the window, or by a documented range; findings `egress-unattributed`,
  `egress-outside-scope` (the tag's `hosts` scope, the matcher the hook enforces) and `relay-candidate` (base-URL variable on the command line or
  an ancestor's, or a model API path), with framework ids; shared hosts, browsers and editors make none.
- **Output:** the member `egress` of the JSON (schema), a section of `summary.md`, one SIEM event per finding, the **Unattributed AI egress**
  section of the report (HTML and Markdown, per host, with entries in What to do) and the findings on the dashboard's Reconcile page.
- **Tests:** a reader test per format (golden events, and the four cases through the reconcile join), the golden scenario of the success
  check (one `egress-unattributed`, one `egress-outside-scope`, none for the shared host), the DNS window, pid reuse, a process not in the
  telemetry, browsers, relay candidates, the schema against the types, the catalog (sources, coverage of the old lists, matching, ranges), the generated rules.
- Not done: see [AI egress in limits](limits.md#ai-egress). The catalog is a snapshot that nobody checked against live providers (about 20 entries
  are documented by the provider); Zeek and a proxy name no process, so they judge devices and accounts and cannot make `egress-outside-scope`;
  DNS names are attributed within a window and not beyond it, and DoH, VPNs and relays are invisible; `relay-candidate` sees command lines and
  request paths, not environments; nothing blocks; no live Sysmon, Defender tenant, Elastic cluster or Zeek sensor was read; no connector pulls
  network events (the inputs are exported files); the fleet view and `top` carry no egress findings.

### v62: Long-lived agent servers: local model runners, exposed listeners, detached daemons

- **Catalog:** class `runner` with a `runner` member (ports, bind variables and flags, model directories per operating system, each
  with its source) for Ollama, LM Studio and `lms`, llama-server, vLLM, Jan and GPT4All; a `daemons` member on Codex
  (`app-server`), Cline (the hub) and Mistral Vibe (`vibe-app-server`). Runners are in no untagged-agent rule and no integration.
- **Sockets:** `proc.Listeners` reads the TCP listeners of a set of processes (Linux `/proc/net/tcp{,6}` through `/proc/<pid>/fd`,
  Windows `GetExtendedTcpTable` through `golang.org/x/sys/windows`, macOS `lsof`), and `proc.EnvValue` the launch id in a process's
  environment (`/proc/<pid>/environ`, `kern.procargs2`, the process environment block). `ProcessEvent` has `listens` and `detached`.
- **Findings and binding:** `exposed-listener`, `runner-untagged` and `detached-agent` in `scan`, `watch`, `reconcile` rows and
  `reconcile.json`, with framework ids (`AML.T0132` is new in `rules/frameworks.json`); the tag member `listen` (`loopback` or `any`,
  `issue --listen`, spec 6.11) and the reason `binding-mismatch:listen`.
- **Detached daemons:** a process whose parent is gone or a service manager, that carries the id of a launch in the log for this host
  and account, and that started after the launched process, is attributed to that launch (`detached`) and shown under it.
  This is attribution, not verification: the verdict is unchanged.
- **Inventory:** model directories with file, byte and model counts in `inventory` and `scan --inventory`.
- **Rules:** `rules/sigma/ai-runner-exposed-bind.yml`, `rules/kql/ai-runner-listening.kql` (a Kusto emulator fixture and expected
  rows) and the osquery query `agent_tag_runner_listeners`, generated by `rulegen`; `go test ./rules` fails on drift.
- **UI:** a LISTENS column in `top` (shown only when an agent listens) and listens, detached and the findings in its detail pane;
  listens and detached on the dashboard agent page. The dashboard stays read-only and loopback-only.
- **Tests:** the socket table parsers on recorded text, live listeners on all three operating systems, the join and its refusals,
  the three findings, the binding, the rules against the catalog, and end-to-end tests through the binary (a listener under a
  renamed test binary on 0.0.0.0 and on 127.0.0.1, a stub launched by `run` that double-forks a daemon, a codex `app-server`).
- Not done: see [limits](limits.md#runners-listeners-and-detached-daemons). No real runner was run and nothing was fetched from a
  vendor (the facts are from documentation pages read on 2026-12-06); UDP and Unix sockets, containers' network namespaces and
  firewalls are not seen; macOS uses `lsof`, not `proc_pidfdinfo`; the join of a detached daemon is attribution, not verification;
  `run` cannot check `listen`; the SIEM formats and the CSV carry no sockets; the dashboard's agent list has no listens column.

### v66: Docs truth pass after v0.35.0

- **Where `v0.35.0` is not `main`.** The README capability table has a **Since** column: `v0.35.0` for a row whose commands are in the
  release (the set is the table of the README at the `v0.35.0` tag), `main` for the rest, and `v0.35.0` with the redesign on `main` for the
  dashboard. The roadmap numbers stay in the names as step numbers, not versions. The quick start and getting started give
  `go install ...@main` for the commands the release lacks.
- **"No release" removed.** SECURITY.md has a supported-versions table (`main`, the `v0.35.x` line, older), GOVERNANCE.md, CONTRIBUTING.md,
  the limits page, the getting-started page, the Azure Function and GitHub Actions examples and the post-release step of
  [Releasing](releasing.md) no longer say that no release exists. `CHANGELOG.md` and the PR template's changelog item are untouched (a
  captain call), and the history in this file stays as it was.
- **Revocation.** The README limit, the SECURITY.md out-of-scope list and the two bullets of specification section 12 (expiry and the clock,
  revocation freshness) point at limit 7 of the limits page: checked at launch, and afterwards only where `watch --enforce=stop` runs, which is opt-in.
- **Defects of the command audit.** `issue` prints the signed token on a second line (the README shows it, with the warning) and its output
  sits under the `issue` block, the `gateway` row and the `completion` and `man` rows of the CLI reference are in one table, the completion
  examples create their directory, `gen-man.sh` is documented as a bash and Go script, and the "Cutting a release" block of the install page
  writes to a temporary directory.
- Not done: the next release is not cut, so the **Since** column will be stale on the day it is (the post-release step in Releasing says to
  update it, and nothing checks it); the `v0.35.x` row of the supported-versions table states an intention (a patch release or the next release carries a
  fix) and no `v0.35.1` exists; the capability table has not been shortened for a landing page, and the `(vNN)` numbers are still in the row names; the flags the
  CLI reference leaves out (`--home`, `--pub`, `--revocations`, `--this-user`, `--exe`, `--signer`) are not added, since that is the
  two-way check of a later step; no command in the README is run by a test yet; `docs/spec.md` and this file are still long.

### v67: Executable docs

- **What runs.** `e2e/docs_test.go` reads the fenced blocks of the README ("Try it in 60 seconds" and "Quick start"), `docs/getting-started.md`
  and `docs/onboarding.md` (and `docs/quickstart.md` once it exists) and runs the ones a marker comment calls `run` in a sandbox account
  (`HOME`, the XDG and Windows profile directories are empty temporary directories) against the binary the test builds, with
  `sh -c "echo hello"` (`cmd /c echo hello` on Windows) for the agent and a copy of the test binary named `claude` for `agent-tag list`. A block
  that is not run says why in a `skip` marker, and a `sh` or `text` block with no marker fails the test, so a new block cannot go untested.
- **Output.** The lines a page shows (a comment under a command, or a `text` block marked `output`) must be lines of the real output, in order;
  ids, key ids, fingerprints, tokens, times, dates, process ids, host, account and home directory are placeholders. A failure names the
  page and the line. Breaking one flag or one shown line of a page, as the acceptance asks, fails the test with that page and line.
- **CLI reference.** `TestCLIReferenceMatchesHelp` reads the pages of `agent-tag man` (every command and subcommand with its flags) and the rows of
  `docs/reference/cli.md`: each documented command and flag exists, each command has a row, and each flag is on a row, is `--home` or `--json`
  (documented once in the introduction), or is on `e2e/testdata/cli-flags-undocumented.txt`. That list is the decision of "which flags belong
  on the page": the bindings, `--pub`, `--revocations` and `--host` of `issue`, `verify` and `run`, and the `--home` introduction were added; the
  other 107 stay on the list until someone documents them, and the test fails when a flag is added to neither, and when a line outlives its flag.
- **Pages the test found wrong.** The `init` transcript and the `help verify` excerpt of the onboarding page did not match the binary (the
  summary line, the help text of `--exe`), and `receipt list`, `export` and `import` are documented only in the description of the `receipt issue` row (the test accepts a command written there as `receipt list [--tag ID]`).
- **Tests:** the two tests above, run in the `test` job of CI on Linux, macOS and Windows in about two seconds each; no new dependency.
- Not done: see [limits](limits.md#executable-docs). Only four pages are run (not `install.md`, `doctor.md`, `scan.md`, `report.md`, the
  examples' README); `go install`, the `install.sh` download, Docker, `agent-tag top`, the interactive `init` and the completion installation
  are skipped with a reason; shown output may omit lines the command prints; the 107 flags on the baseline are not documented; the
  README's "Try it" and "Quick start" commands are run; `docs/quickstart.md` was added by v72 and is run too.

### v70: Code scanning findings closed and Best Practices evidence prepared

- **The alerts.** CodeQL's first runs on `main` opened five code alerts (and Scorecard's seven, which are about repository settings and are
  not touched). `go/unsafe-quoting` (critical, `JWKThumbprint`): the RFC 7638 JSON is made by `json.Marshal` of a three-field struct, byte for
  byte the old string. `go/incorrect-integer-conversion` (`defender.num`): a process id outside 0 to 2^31-1 is an error. Three
  `go/clear-text-logging` alerts (`proxy.go`, `authz.go`, `metrics.go`): all one flow, a request field the operator names with
  `--session-header` into the log record's `session_id`. CodeQL treats a read of `http.Request.Header` as a credential unless the field name is a
  constant that is not `Authorization` or `Cookie`; the code now refuses at start any session field whose name says it carries a credential,
  and `encodeSessionID` bounds the value to 256 bytes of printable ASCII (`%XX` for the rest) before it is logged. The comment next to the
  read says why it is an identifier. The SARIF of `main` (read through the code scanning API) showed the flow and the alerts' lines moved
  since the audit (`proxy.go:127`, `authz.go:111`).
- **The gate.** `codeql.yml` waits for the upload to be processed, tests `scripts/codeql-gate.sh` (eight cases, shellcheck), and then fails
  when the code scanning API lists an open CodeQL alert of `high` or `critical` security severity for the ref. It reads alerts, not the SARIF
  file, so an alert that the owner dismisses with a reason (C9) stops counting; GitHub's own check for a merge needs a ruleset (C1).
- **Pinned.** `scripts/requirements/check-jsonschema.{in,txt}` (`uv pip compile --universal --generate-hashes`, 440 hashes) replace the
  `pip install check-jsonschema==...`, `pipx run` and `uvx` lines; the script installs into a throwaway environment with `--require-hashes`;
  Dependabot has a pip entry for the directory.
- **Evidence.** `docs/openssf-best-practices.md`: 67 rows from bestpractices.dev (`/en/criteria/0`, read 2026-12-06), each Met, N/A,
  Maintainer or Not met, with links; `e2e/openssf_test.go` fails on a missing or duplicated criterion or a row with no link; the page's last
  section lists what only the owner can do (register, badge, dismiss, ruleset). `SECURITY-INSIGHTS.yml` is the same facts for tools, schema
  2.2.0 (the release of 2026-01-31), valid against `spec/schema.cue` with `cue vet` v0.14.2.
- **Release notes.** `.github/release-notes-stub.md` and `releasing.md#security-fixes-in-the-notes` say how a release names the vulnerabilities it
  fixes (`release_notes_vulns`). `CHANGELOG.md` is not touched (a captain call).
- **Tests:** `internal/passport/thumbprint_test.go`, `internal/telemetry/defender/pid_test.go`, `gateway/session_test.go`,
  `scripts/test-codeql-gate.sh` (run by the CodeQL job), `e2e/openssf_test.go`; no new dependency.
- Not done: see [limits](limits.md#code-scanning-and-the-best-practices-evidence-v70). The project is not registered for the badge and the
  README shows none (C4); no alert is dismissed (C9) and the alerts of `main` close with the first CodeQL run on `main` after the merge (on the pull request CodeQL reported none); the
  gate does not block a merge (C1); the Scorecard alerts (`BranchProtection`, `CodeReview`, `Maintained`, `CIIBestPractices`) are untouched;
  no race-detector job, so `dynamic_analysis_enable_assertions` is the one criterion marked Not met; nothing reads `SECURITY-INSIGHTS.yml`
  yet and CI does not run `cue vet`.

### v71: Fuzz the parsers of untrusted input

- **Targets.** 56 new native fuzz targets (`docs/quality.md#fuzzing` lists all 67 with the property of each): the readers of the Defender,
  Sysmon, Falcon, osquery, Elastic, OTLP and Defender inventory (`agentsinfo`) exports and of the file, egress, launch log, GitHub audit and
  git inputs; the action log and hook input parsers; the gateway log summary; the chain and checkpoint verifier; the launch log writer;
  receipts, passports and grants; the DSSE envelope, in-toto statement and CycloneDX parsers and `bom.Evaluate`; status list tokens,
  lists and claims; approval requests and approvals; the JSON, JSONC and TOML readers of `inventory`, `Collect` over any bytes in any
  agent's configuration files and the redaction of credentials; and `reconcile` end to end over six inputs at once.
- **Properties.** Never panic; never write (the targets that touch a directory compare its tree before and after; `reconcile` runs in an
  empty directory that must stay empty); never `verified`, valid or intact unless a trusted key made the signature or every link holds, which
  the target checks with a second implementation of the rule; `reconcile` with no trusted key has no row, in any section of the report, that
  says `verified` or `other-owner`. The telemetry readers share theirs in `internal/telemetry/fuzzcheck` (determinism, an `emit` error
  stops the read, `Normalize` is idempotent).
- **Seeds** are the existing testdata (golden inputs of every reader and the reconcile scenario), signed artifacts built in the target
  with fixed keys and a fixed clock, and malformed shapes (empty, NUL, deep nesting, a long line, invalid UTF-8).
- **Defects found and fixed,** each input kept as a seed: `git.RepoOfRemote("0@0: /0")` returned a blank owner; the GitHub audit reader
  emitted an event whose action was only blanks; `inventory` showed the user and password of an MCP server URL that Go could not parse
  (a `#` in the password, a space in the user name) - such a URL that holds an `@` now shows nothing after `scheme://`.
- **CI.** `scripts/fuzz.sh --shard K/N` runs a slice of the sorted target list; the `fuzz` workflow runs eight slices (15 s per target on a
  push or pull request, 5 minutes weekly, about nine targets and under an hour per slice), uploads `fuzz-crashers-<slice>`, and runs
  `scripts/fuzz.sh --check-docs`, which fails when a target has no row in `docs/quality.md`.
- **Tests:** the fuzz targets themselves (their seeds run in `go test ./...` on Linux, macOS and Windows); each target ran 60 seconds
  locally with no failure; no new dependency.
- Not done: see [limits](limits.md#fuzzing). No OSS-Fuzz or ClusterFuzzLite (a captain call); the readers are fuzzed one at a time through
  their Go API, not through the CLI; there is no corpus kept between CI runs; the gateway's request path and the dashboard's handlers are
  not fuzzed; `git.Read` (a `git` process) and the code that reads a directory tree of skills beyond one `SKILL.md` are not.

### v72: Five-minute quickstart and three new examples

- **`docs/quickstart.md`.** Seven steps: install, `init` (with the agent, kind and purpose of the first tag), `run`, `list`, `top --once` and
  `scan`, `report --html`, `revoke`. Every block carries a `doctest` marker, so the commands run in v67's sandbox account and the output the
  page shows is compared with what they print. The README, the docs index and `examples/README.md` link it.
- **Example 5, revoke a running agent.** A tagged agent with a child process and an untagged agent run; `watch --enforce` in report mode logs
  one `enforced` record (`report`/`reported`) and ends nothing; after `--enforce=stop` the agent and its child are gone (`terminated`) and the
  untagged agent still runs. `top --once` and `scan` show the lapsed tag. The script fails if report mode ends anything, if either process of
  the tree survives 20 s, or if the untagged agent is touched.
- **Example 6, human approval.** The hooks `integrate --audit` writes are run the way Claude Code runs them (the tool call as JSON on stdin,
  exit status 2 is a refusal). A `require_approval` rule holds `git push`; `approve --once` lets the retry through once; the second retry and
  a `git push --force` are held; `audit seal` and `audit verify` find the log intact with the approval recorded (`approved_by`), and
  `evidence export` / `evidence verify --signer` check a signed bundle that stops verifying after one byte is appended.
- **Example 7, configuration drift.** A project with a rules file and an MCP server is saved with `inventory baseline` and signed into a BOM
  (`bom`, `bom verify`); a project `SessionStart` hook, a second server, a changed server program and a rules line are added; `inventory diff`
  says "2 new, 2 changed, 0 removed" with the reason for each, `bom verify` fails naming the four components, and `report --inventory` lists
  the findings (`project-hook` first).
- **The harness.** `examples/lib.sh` now points `HOME` and `XDG_CONFIG_HOME` at the scratch directory after the builds and runs the script
  there, so the examples read neither the agent configuration of the account that runs them (a `claude` session of the developer showed up as
  a configuration finding) nor the project files of the checkout. `TestExamples` also fails an example that takes 90 s or more.
- **Tests:** `TestExamples` has seven cases; `TestDocsExecutable` runs the new page; no new dependency.
- Not done: see [limits](limits.md#examples-and-the-quickstart-v72). The examples use stand-in agents and a hand-made hook call, not a live
  Claude Code or Codex; Windows is not covered (the scripts are POSIX shell, use WSL); the quickstart's `top` is shown with `--once`, the
  interactive view is not tested; nothing is recorded as a terminal cast.
  README's "Try it" and "Quick start" commands are run, but `docs/quickstart.md` (v72) does not exist yet, so it is listed and not run.

### v68: CI speed and hygiene

- **Measured** (December 2026, medians of whole-workflow runs, same hours): before 2207 runner-seconds and 324 s wall time (six re-runs of a
  run of `main`; the ten runs of the day before gave 2075 and 269 s); after 1816 runner-seconds and 300 s (ten runs of the pull request): -18 %
  runner-seconds, wall time not worse. Per job: the six `build` jobs (174 s) are gone; the release candidate costs 130 s and `reproducible`
  falls from 224 to 130 s; the two `install.ps1` jobs fall from 376 s to 51 s (no rebuild, and the two-minute `Stop-Job` wait is gone); the
  gateway image 66 to 44 s; the race job adds 90 s. Data and scripts: the pull request description.
- **Why not 30 %.** The three `test` jobs are 40 % of the cost and the `e2e` package, serial, is most of them; see [limits](limits.md#ci-speed-and-hygiene).
- **Changes job.** `scripts/ci-changes.sh` compares the base and head of the pull request (three dots), a push (before and after) or a merge
  group; unknown means code. A job that skips reports success under its own name; a job with a matrix cannot be skipped by `if:` (GitHub
  reports one check under the unexpanded matrix name, verified in the GitHub documentation on skipped but required checks), so `test`,
  `install-sh` and `install-ps1` run on Linux and skip their steps.
- **Release candidate.** `scripts/build-release.sh` once, the six targets and the packaging templates, artifact `release-candidate` (`dist/`,
  `packaging/`). `check-reproducible.sh --use-a DIR` verifies DIR against its `SHA256SUMS` and rebuilds as before.
- **Tried and reverted:** building the six targets at a time in `build-release.sh`: no faster on a four core runner (93 s against 85 s).
- **Tests:** none written; `scripts/ci-changes.sh` was run on documentation, code, `CHANGELOG.md`, a new branch and an unknown base; the
  race detector was run locally and in CI over all 63 unit packages with no finding.
- Not done: the target of -30 % (see above); `e2e` in parallel or under `-race`; a coverage threshold; required checks and a merge queue
  (the owner's call); a merge-group run; the Windows and macOS jobs for a documentation change; `fuzz`, `codeql` and the other workflows are not
  skipped for documentation (CodeQL and Scorecard still run).


### v74: Documentation site, built in CI

- **Generator.** Zensical 0.1.5 (PyPI, 2026-12-02, "Beta"), by the team that made Material for MkDocs. The choice, from sources read on
  2026-12-06:

  | Candidate | Finding | Source |
  | --- | --- | --- |
  | Material for MkDocs | In maintenance mode since 2025-11-05: critical fixes only, support until 2027-05-05; MkDocs 2.0 drops the plugin system and is not compatible with it. Starting a site on it means a migration within months. | [fdetimes.net](https://fdetimes.net/en/tools/material-for-mkdocs-end-of-support-handover-docs/) (2026-12-06), [duerrenberger.dev](https://duerrenberger.dev/blog/2025/11/06/material-for-mkdocs-is-no-more-long-live-zensical/) (2025-11-06) |
  | Zensical | Active (0.1.5 on 2026-12-02), MIT, reads the Material configuration; an `offline` plugin "makes sure that the site search works when you distribute the contents of your site directory", with a shim for the `file://` scheme (`setup/offline.md` of the Zensical docs, read with `ctx7` as `/zensical/docs`). No hooks yet, which this build does not use. | [PyPI](https://pypi.org/project/zensical/), Zensical docs |
  | Starlight | Search is Pagefind, which "uses ES modules which don't work with file:// protocol"; a folder opened from disk has no search. Needs Node and an npm dependency tree. | [Starlight docs](https://starlight.astro.build/guides/site-search/), [stardust commit](https://github.com/nexlabstudio/stardust/commit/ca7b4aa8c4ed33eedd173944f7c63718cd5398f9) (2026-01-18) |
  | Hugo | One Go binary and CommonMark rendering like GitHub's, but no search of its own (the Hugo docs list third-party tools) and no docs theme that works from a folder; it would mean writing and keeping a theme and a search. | [Hugo docs, search tools](https://gohugo.io/tools/search/) |

  The generator is isolated behind `scripts/docsite stage`, which writes its input, so replacing it later (Zensical's own CommonMark
  engine is on its roadmap) changes `config.go` and nothing in `docs/`.
- **What it builds.** 62 pages (`docs/` and the pages it links to), 85 manual pages and the CLI reference, a sidebar from `docs/README.md`,
  search over 1,406 sections, 37 MB (the screenshots that pages show are copied, the rest of `docs/img` is not). Opened from a folder in
  Chrome at 1280 and 390 pixels, in light and dark: search finds "egress attribution" in the Reconcile, Roadmap, Limits and Detection pages;
  the network panel lists only `file:` and `data:` requests.
- **Checks.** `scripts/docsite check` fails on a broken link or anchor (15,633 resolve), an address starting with `/`, anything loaded from
  the network, a missing page, search entry or search file; it found the generator's own `404.html` (links with `/`, removed by the script)
  and the README's badges (the README stays on GitHub, which is where it is read). `zensical build --strict` adds its own link check.
- **GitHub keeps its reading order.** No file under `docs/` is edited for the site; the stage copies adjust nested lists, blank lines and
  table pipes where Python-Markdown and CommonMark differ.
- **Tests:** none of Go's own (the tool is checked by building the site in the `docs` workflow, and by breaking a link, an anchor, the shim
  and a page in a copy of the output, which `check` reported); no new Go module dependency; the Python generator is pinned by hash in
  `scripts/requirements/docs.txt`.
- Not done: see [limits](limits.md#documentation-site-v74). Not published (Pages, a domain, the repository homepage are C6); no versioned
  docs; no custom logo, theme or favicon; the site is checked in Chrome only; the nav and the staging rules are only as good as
  `docs/README.md`; a page that GitHub renders with features Python-Markdown lacks (alerts, task lists) would differ, and none of the pages
  in the site does today.

### v75: Linux packages and archives in the release

- **What a release gains.** `scripts/build-release.sh --packages` (run by `scripts/package-release.sh`) writes, next to the six binaries, a
  `.tar.gz` (Linux, macOS) or `.zip` (Windows) per target and a `.deb` and an `.rpm` per Linux target: ten files, all in `SHA256SUMS`
  (sixteen lines), so the signature of `SHA256SUMS` and the build provenance of the workflow cover them. Each archive holds the binary,
  `LICENSE`, the man pages and the shell completions; the packages install them where Debian and Fedora expect them
  ([Install](install.md#linux-packages-and-archives)).
- **Tools, and why.** The archives come from `scripts/mkarchive`, a program of the Go standard library (`archive/tar`, `compress/gzip`,
  `archive/zip`), so `tar`, `gzip` and `zip` of the build machine cannot change a byte. The `.deb` and `.rpm` come from nfpm v2.49.0
  (12 November 2026), installed with `go install` at that version (no change to `go.mod`); `dpkg-deb` and `rpmbuild` were the alternative, but
  `rpmbuild` is not on every build machine and neither makes a package without the other's tooling. nfpm honours `SOURCE_DATE_EPOCH` for
  every file time and the rpm build time; checked: two builds at different times, in another time zone, on one core, give identical bytes,
  and so does a build in a copy of the tree with an empty Go cache.
- **Reproducible, and checked.** `scripts/check-reproducible.sh --packages` (the `reproducible` job reads `packages=true` from the candidate's
  `BUILD-INFO`) compares every file, and its control build one day later must differ in the archive, the `.deb` and the `.rpm`.
- **`verify-release.sh`.** Checks that all ten are listed once, present and unchanged, that `SHA256SUMS` lists nothing else, that each
  archive holds the binary of its target (a swapped binary behind a matching `SHA256SUMS` fails), and the provenance of each file; a release
  without `packages=true` (v0.35.0) still verifies and says that it has none. `scripts/test-release.sh` has the cases.
- **Install tests.** `scripts/test-packages.sh` runs in a container of Debian 13, Ubuntu 24.04, Fedora 45 and Rocky Linux 9 (amd64) and Debian
  13 and Fedora 45 (arm64, on GitHub's arm64 runners), by digest: it installs with `apt-get` or `dnf`, compares the man pages and completions
  with what the installed binary writes, runs the binary, has the package manager verify the files, installs again, removes and looks for leftovers.
- **Release workflow.** The `build` job compares the packages too; the SBOM is made from the six binaries alone (Syft would otherwise list the
  archives' contents as well) and attested against those; the SLSA provenance is attested for every line of `SHA256SUMS`; the dry run lists the
  new assets in its summary.
- **Tests:** `scripts/test-packages.sh` and the new cases of `scripts/test-release.sh`, both asked for by the brief; nothing else.
- Not done: see [limits](limits.md#linux-packages-and-archives-v75). No release carries the packages yet (cutting one is the owner's call), there
  is no apt or yum repository and no GPG signature, `lintian` and `rpmlint` were not run, the install tests cover four distributions and not
  Debian 12, RHEL 8, SUSE or Alpine, no Homebrew formula or Scoop manifest uses the archives, and the Windows `.zip` has no installer.

### v78: One verdict language

Source: the UI review of 2026-12-06 (findings 7, 19 and 25 and the design system of its section 8).

- **One table.** `internal/ui/tokens.go` holds the five verdict classes with their word, glyph (`×` `!` `◇` `○` `✓`), light and dark colours
  (a tint, an ink and a mark), dashboard icon, terminal colours (16, 256 and bright) and bar fill, and the families `traffic.*`, `state.*` and
  `sev.*` with the same three colours. The values of the dashboard are the ones it had, so its look does not change; the report and `top`
  moved to them.
- **Three renderers, generated.** `go generate ./internal/ui` rewrites the `ui:begin` regions of `app.css` (`--mine-bg`, `--invalid-ink`,
  `--traffic-through-bar`, ...), `internal/report/tokens_gen.go` (the custom properties, the same in the light, dark and print schemes, and the rules
  that put the glyph before a badge) and `internal/tui/tokens_gen.go` (the class table the themes are built from), and the colour table of the three
  documents. `ui.Generate(root, false)` is the check that the test runs.
- **`top`.** Five classes, `ClassVerified` (a valid tag of a key you trust that is not yours) added; it counts as accounted for, sorts between other
  owners and yours, and shows in the summary line only when there is one. The glyphs are `✓ ○ ◇ × !` (ASCII `+ o ~ x !`; they were `● ◐ ✗ ○`, with
  `○` meaning untagged). The fleet bar gives every class its own fill (`█ ▓ ▒ ▚ ░`, ASCII `# - = x .`) in every theme, as the mono theme did.
  Other owner is magenta (violet on the web) and verified cyan (teal on the web) in the 16-colour theme.
- **The report.** The verdict hues are the dashboard's (verified teal, other owner violet, invalid red, untagged amber) and the glyph stands before
  every badge, tile label and legend swatch, from the stylesheet (`content: "×"` with an empty alternative text, since the word is beside it). The
  `✓ mine` chip is green. While there, the agent timelines' axis text got a fill (it was black on the dark card).
- **Gateway decisions.** "Let through" is `--traffic-through` on the Gateway, Fleet and Overview pages, refused `--traffic-refused` (hatched), errors
  `--traffic-error`.
- **Checked.** Chrome (chrome-devtools-axi) at 1280 and 390 pixels in light and dark on seeded data: Overview, Agents, Reconcile, Gateway, Fleet,
  no page wider than its window; the report in light, dark and at 390 pixels; the five `top` themes rendered from their escape sequences.
  The browser found one regression of the work (the Refused tile lookup of the Gateway page), fixed before the commit.
- **Tests.** The table's glyphs, uniqueness and contrast (4.5:1 for ink on its tint and on the surfaces, 3:1 for a mark on them and for the text a
  report prints on a bar); every verdict word of `reconcile.AllVerdicts` has a class, and `classOf` of `top`, `verdictClass` of the report and the
  `CATS` of the dashboard agree with the table; every `top` theme gives each class its own colour and the fleet bar has every class's fill, with and
  without ASCII; the generated files are current. Golden screens of `top` and the report, `docs/top.md` and `docs/top-demo.cast` were regenerated.
- Not done: see [limits](limits.md#one-verdict-language-v78). The documentation screenshots of `top` and the report still show the old
  glyphs and hues; `--state-*` and `--sev-*` are defined and not used by a page yet (the Approvals page and the timeline are v80); the report
  groups by four verdicts, so an agent of your key is a verified agent with a `✓ mine` chip and not a class of its own; the dashboard draws the
  glyphs as SVG icons whose names the test compares to the table, they are not generated.

### v79: Plain-word vocabulary and component rules

Findings 12, 13, 22, 23 and 24 of the UI review of 2026-12-06 and the component rules of its section 8: the same plain words on
three surfaces, and the list pages built from the same parts. Details: [Words and components](dashboard.md#words-and-components).

- **One table of words.** `internal/ui/reasons.go` has every reason code of the reconciler, the enforcement and the launch log, and every
  finding code, with a title and a sentence. `go generate ./internal/ui` writes `internal/dashboard/web/reasons.js` and a table in
  `docs/dashboard.md`; the report (`internal/report/words.go`) and `top` (`reasonWords`) call the Go table. Unknown codes read as plain words.
  `TestEveryReasonCodeHasWords` fails when a code in the code has no row.
- **Codes only where a code belongs.** The dashboard puts the code in a `title` or a `<code>`; the report does too and, in Markdown, in a
  code span after the words; `top` shows it in brackets in the detail pane. `TestReportHasNoReasonCodeOutsideCodeAndTitle` and the
  browser test `TestDashboardWords` (eleven routes, each with its details opened) fail for a code with a hyphen or colon in the text of a page.
- **Names.** "Claim invalid" everywhere (it was "Invalid" on chips); `top` tabs are Agents, Launch log, Activity timeline and Approvals
  (it said Log, Activity and Pending), with short forms below about 110 columns and a posture-first header; the hash aliases `#/log`,
  `#/launch-log`, `#/pending`, `#/reconcile` and `#/activity/<id>` open the pages.
- **Filter bar.** `AT.filterBar` builds search, selects, chip groups with counts, the count with Clear filters, and the view controls;
  five pages use it and fold it behind a Filters button on a phone. `TestDashboardFilterBar` checks that all five have the same bar, in
  the same place, and that Clear filters clears.
- **Links, tiles, tables.** List links are `a.go` ("All agents →") and not underlined, row names are bold in the text colour, a tile with a
  count of zero has a muted number.
- **Charts.** The Launch log and the Overview choose the smallest bin of 1 minute to 1 hour (Launch log: 1 s to 1 day) that draws at most 96
  (Overview: 48) bars, and the Launch log draws at least 24; the Overview says its span on the axis and the tallest bar's count.
- **Overview.** The approvals card shows what waits (three at most, a copy button each, no command block) and says how many approvals are in
  force; the agent map's legend leaves out verdicts with no agent. `TestOverviewFitsTwoScreens` checks the card and that the last source card ends within two windows (1,800 pixels) of a 1,280x900 viewport.
- Screenshots: see [the dashboard page](dashboard.md#components).
- Not done: see [limits](limits.md#plain-words-and-components-v79). The 64-column `top` still loses the posture and the device name (v82); the
  charts' bins were checked on a demo of minutes, and the code for spans of days and months by reading only; links
  and tables of the other pages (Fleet, Changes, the agent page) follow the new rules through shared CSS and were not each audited; the
  documentation screenshots of earlier versions (and `docs/img/top`) still show the old tab names.
