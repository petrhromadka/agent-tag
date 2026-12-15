# Limits and test status

What a tag is, what agent-tag proves and what it does not, and what has been tested. State these
plainly to anyone who relies on agent-tag.

**What a tag is, and what it is not.** A tag is a signed *claim* of ownership that the launcher
checks before it starts the agent. It is attribution and inventory, not authentication: an EDR
cannot check signatures, and code running as you on your machine can do what you can. Read
[the limits](#limits) before you rely on it.

## Test status

agent-tag is early. The CLI is tested on all three operating systems in CI. The detection rules
and the telemetry readers of `reconcile` are **not tested against live EDR tenants**; see
[rules/](../rules/README.md) and [reconcile](reconcile.md). CI runs every KQL rule in a Kusto
emulator on synthetic Defender tables and the Sigma rules on real Sysmon events of a Windows
runner; the Falcon and Elastic content is only checked to parse. The agent hook integrations of
`attach` and `integrate` are **not tested against live agents**; see [attach](attach.md). The
osquery pack and the Wazuh rules run in CI against `osqueryi` and `wazuh-logtest`, but **not on a
live osquery fleet or Wazuh deployment**; see [scan](scan.md). The connectors of `reconcile --from`
and `--push` are **connector contract-tested, not live-tested**: they run against servers replaying
the vendors' documented responses, and the Elastic ones against a real Elasticsearch container in
CI; see [connectors](connectors.md). The gateway and the signing sidecar are tested against local
fake upstreams, and CI checks their signatures with an independent Python RFC 9421 implementation,
but they are **not tested against live vendor APIs**; see [gateway](gateway.md). The OpenTelemetry events of Claude Code and Codex that `audit import` and `reconcile --input otel:` read follow the vendors' documentation and the Codex source, and are **not tested against live agents**; see [OpenTelemetry](opentelemetry.md#limits). The latest release is
[v0.35.0](https://github.com/petrhromadka/agent-tag/releases/tag/v0.35.0); everything the [README](../README.md#what-agent-tag-can-do) marks `main` is not in it, so build from source (`go install ...@main`) to get it. What is planned next, and why, is in the [roadmap](roadmap.md).

## Limits

1. **EDR cannot verify signatures.** A rule that reads a tag id from a command line or a file name
   matches a claim, and so does every row of the osquery pack and every self-reported launch log
   record a Wazuh rule matches. Verified ownership comes only from `agent-tag reconcile`,
   afterwards and off the endpoint, and only as far as the exported telemetry goes (a launch the
   EDR did not record, or recorded without an image hash, cannot be verified), or from
   `agent-tag scan` and `watch` on the endpoint, which trust that endpoint (limit 13). They report;
   they block nothing, and nothing checks claims inside the EDR itself: the verdict rules bring
   reconcile's results into Defender, as fresh as the last reconcile run and at best hourly, and
   the near-real-time launcher rules compare hashes, which is a claim check too. The launcher checks the
   signature before it starts the agent, and `agent-tag list` checks that a marker belongs to a
   live agent-tag launcher.
2. **Code running as you is indistinguishable from you.** Anything that runs under your account
   on your machine can start the genuine launcher with your tag, or write its own command line
   and marker. Bindings limit a tag to an account and an executable, and a machine policy stops
   users from trusting their own keys, but neither stops code that already runs as the bound
   account from launching the bound executable. `reconcile` can only establish that a launch used
   the genuine launcher with the allowed executable, account, device and time window; such a
   launch is `verified` whoever started it. agent-tag makes honest agents visible and makes
   careless or foreign launches stand out; it does not stop an attacker who already runs code as
   you.
3. **A tag reaches only agents that `run` or `wrap` starts, or whose hook runs `attach`.** A hook
   is only as strong as the agent's hook configuration. Per vendor documentation, managed hooks
   of Claude Code, Codex and Copilot CLI cannot be removed by users; Gemini CLI, Cursor and
   OpenCode hooks can be, and so can every per-user configuration, so an attached session there
   is a claim that the hook ran. Even with a managed hook a user can start another copy of the
   agent with its own configuration: that copy is `untagged`. Agents built into an editor or
   browser (VS Code agent mode, the Cursor editor's agent beyond its process) and cloud agents are
   not covered. No agent lets a session-start hook stop a session: fail-closed blocks prompts.
   None of the hook integrations has been tested against a live agent yet. For Claude Code and Codex,
   `agent-tag managed generate` writes the administrator-owned file that keeps the hooks, and
   `managed verify` finds the machines where it is missing, weaker or changed ([Managed settings](#managed-settings)).
4. **Cloud and SaaS agents never appear in endpoint telemetry, so they are judged from the platform's
   records, which say less.** `reconcile --input github-audit:<export>` and `--input git:<repository>`
   give the sessions and commits of GitHub's agents the verdicts a process gets, against a tag that
   names the agent's identity, repositories and requesters ([Cloud agents](#cloud-agents)). That covers
   the agents GitHub attributes (Copilot's coding agent, GitHub Apps and bot accounts) and the agents that
   commit under a documented address (Cursor's Cloud Agents). It does not cover an agent that its vendor
   documents no identity for (Devin, Jules, Codex cloud), an agent working through a person's own token,
   or any platform other than GitHub; use identity (for example Microsoft Entra Agent ID), those
   platforms' audit logs or an LLM gateway there. The agent-tag gateway does not cover cloud agents
   either: it sees only requests from agents that a launcher started with `--proxy` (limit 14).
5. **Environment variables and HTTPS headers are mostly invisible to EDR** (see [What EDR sees](edr-traces.md)),
   and Defender caps file events and can lose marker deletions. A bare `X-Agent-Tag` header is
   replayable; the v10 gateway does not accept it as proof (limit 14).
6. **The detection rules, the export queries and reconcile's telemetry readers have not been run
   against a live tenant.** They follow the vendors' documented schemas and are tested with
   synthetic exports. In CI the KQL rules run in a Kusto emulator on synthetic Defender tables,
   which proves they parse and return the intended rows but not that Defender's portal accepts
   them as custom detections (or as near real time) or that a live tenant's tables look like the
   documentation; the Sigma rules run with Chainsaw on Sysmon events of a Windows runner, not in a
   SIEM; the Falcon and Elastic content is only checked to parse. The osquery pack runs in CI with
   `osqueryi` on Linux and macOS (not Windows), and the Wazuh rules with `wazuh-logtest` on sample
   lines; neither has run on a live fleet. The LLM-egress rules are a heuristic, with false
   positives (desktop chat apps, one-off CLI tools) and misses (gateways, unlisted hosts). The
   connectors are contract-tested against documented API responses (the Elastic ones also against
   an Elasticsearch container), not live-tested: a live tenant may differ from its documentation in
   field types, limits or error shapes.
7. **Revocation and expiry are checked at launch, and afterwards only where `watch --enforce` runs.**
   Registries distribute the revocation list, but only to machines that run `pull`; a machine that
   does not keeps its old data, and only a machine policy with `require_revocations.max_age`
   turns stale data into a refusal. An agent that already runs keeps running unless something
   checks it again: `reconcile` and `scan` report a launch whose tag was revoked or expired
   afterwards, and a gateway checks the tag on every request (limit 16). `agent-tag watch
   --enforce=stop` (or `enforce: stop` in the machine policy) ends such agents, with these limits:
   - **It reports by default.** Nothing is signalled without `--enforce=stop` or the policy.
   - **It is a poll.** An agent runs on a revoked tag until the machine has the new list (its next
     `pull`, which watch does not do itself) and the next scan (`--interval`, 10 s by default). A
     watch that is not running, or was ended, enforces nothing; one that runs as the agent's own
     account is as easy to end as the agent.
   - **It stops processes, not effects.** It cannot undo what the agent did before, closes no
     connection the agent handed to another process, and misses the processes that left the agent's
     tree (a daemon that double-forked is no longer below the agent).
   - **Other accounts' agents need privileges.** Without root or administrator, an agent of
     another account is not signalled, and the record says `denied`. A root watch ends any
     account's agent, so run it as root only where that is meant.
   - **It enforces the verdicts that mean the owner withdrew the agent**: revoked, expired, not yet
     valid and binding mismatches. A claim that fails because this machine cannot tell (unknown tag,
     launcher not recognized) is reported, not enforced; untagged agents only with `untagged: stop`
     in the machine policy.
   - **Windows has no polite request**: the tree is ended with `TerminateProcess` at once, and a
     SIGTERM grace period does not exist there. Desktop notifications (`--notify`) need the
     desktop user's session, not a service's.
   - **A wrong clock decides.** The expiry of a tag is compared with this machine's clock; a clock
     set far ahead makes every tag look expired, and `--enforce=stop` ends the agents. Keep
     `--enforce=report` first, and `agent-tag doctor` checks the clock. A circuit breaker limits the damage
     (below, "Quick wins"): one pass stops at most `--max-stops` agents (10), and none when more than half
     of the verified agents turn expired in that pass. It does not make a wrong clock right.
8. **Privacy.** Tags carry owner and purpose, readable by EDR administrators, by anyone you give
   the tag to and, if you send the header, by every endpoint that receives it. Everyone who can
   read a registry sees owner, agent, purpose and bindings of every tag in it, including expired
   and revoked ones, and over plain `http://` so does the network path.
9. **Key ids on a command line are claims, not authentication.** The verifier signs and looks up
   the full 128 bit fingerprint, but a tag id on a command line is copied by whoever writes it.
10. **Bindings are checked at launch, by path.** Someone who can write the agent's executable can
    swap it between the check and the start; keep agent binaries where only administrators can
    write. `--signer` compares the publisher name of a signature the OS accepts. On Windows that
    includes root certificates the user added, and revocation is not checked; on macOS the chain
    must end at Apple's root.
11. **Published tags are public material.** Whoever can read your registry can run the genuine
    launcher under an unbound tag on any machine that trusts your key. Bindings are what limit a
    published tag.
12. **The user cache can be rolled back by the user.** A process running as you can swap the
    pulled registry for an older one that is still valid. The bound is the index expiry and, under
    a machine policy, `max_age`; the machine cache is administrator-owned.
13. **`scan` and `watch` trust the machine they run on.** They read the kernel's process table
    with the agent-tag binary that runs them; root, or anything that can replace that binary,
    can make them lie. They cannot verify an attached agent (its attach process is gone, and the
    launch log that names it is self-reported), they see only a moment every interval, and
    without root or administrator rights they cannot read other accounts' agents. For an
    endpoint you do not trust, use an EDR and `reconcile`.
14. **The launch proof covers only requests that go through the sidecar and a gateway.** An agent
    that talks to the vendor directly, or ignores the base URL variables, is `untagged` at the
    gateway (or never reaches it). A gateway in `require` mode is an enforcement point only where
    egress to the model APIs is blocked except through it; in `observe` mode it only reports.
    The gateway also does not see agents the endpoint never starts with `--proxy`, and its log is
    only as complete as the routes it serves.
15. **The proof says "this launch, through this sidecar", not "this exact process".** The
    per-launch key lives in the sidecar's memory, and the sidecar signs whatever reaches its
    loopback port with the path secret. A process running as the same user on the same machine
    that can read the agent's environment (or its command line, with the Codex form) can send
    requests through the sidecar and they are attributed to the launch. The secret protects
    against other accounts, not against your own processes. The device key is a user file
    (mode 0600): whoever reads it can certify launches of what its delegation covers until the
    delegation expires or is revoked.
16. **The gateway's replay protection is bounded.** The nonce cache is in memory and per gateway
    instance: a restart forgets it, and instances do not share it, so a request captured before a
    restart, or replayed to another instance, can be accepted again within the freshness window
    (`--max-age`, 5 minutes by default). A full cache fails closed. A revoked tag or delegation is
    refused only after the gateway reloaded the owner's new list (`--reload`, 1 minute by
    default), and an already issued launch certificate otherwise lives up to its expiry (1 hour
    by default, 24 at most). The gateway rotates its log by size or reopens it on SIGHUP, but it
    still loses what its process cannot write: watch `agent_tag_gateway_log_write_errors_total`.
17. **Gateway deployment details matter.** Behind a TLS terminator the gateway needs
    `--public-url`, or every signature fails to verify. A gateway without TLS on a non-loopback
    address sends proofs and API keys in clear. The gateway and the sidecar are tested against
    local fake upstreams and an independent RFC 9421 implementation, not against live vendor
    APIs, and the Envoy configuration has not been run through `envoy --mode validate`.
18. **No signed releases, no paid code signing.** Binaries are built from source; there are no
    published releases, and release signing and Windows or macOS code signing of the binary are
    still open ([the roadmap](roadmap.md)).
19. **An Agent Card signature vouches for a key, not for an endpoint.** `card verify` shows that a
    key this machine trusts signed the card as it is now, and that a valid tag of that key has the
    card's name as its agent and its `provider.organization` as its owner (compared as strings).
    It does not show that the endpoints in `supportedInterfaces` are operated by that agent, or
    that the skills and capabilities are true. Only EdDSA signatures by an owner key verify; a
    card signed with ES256 or RS256 by another tool fails here with that reason. agent-tag signs the
    card as written, so the author must leave out empty members before signing for another
    implementation to compute the same payload (A2A 8.4.1; both commands name them), and it refuses
    a card with a number that is not an integer (RFC 8785 number formatting is not implemented).
    Interoperability is tested against one vector made with the reference library (`a2a-go`
    v2.9.0) and recorded, not against a live A2A client or server. The Signature Agent Card follows
    an individual draft (`draft-meunier-webbotauth-registry-04`); its `web_bot_auth` members are the
    owner's claims, no relying party is known to read them, and the card has not been tried against
    a Web Bot Auth verifier or an MCP authorization server that resolves Client ID Metadata
    Documents. `publish` writes the files; whoever serves them must answer `200` at the `client_id`
    URL without a redirect, and the directory with its media type.
20. **The action log is self-reported and shows only what a hook sees.** `agent-tag hook` records
    the tool calls that an agent's own PreToolUse and PostToolUse hooks (or the vendors'
    equivalents) report, into a file the account owns: code running as you can edit, delete or
    forge it, and `reconcile --action-log` can only check that its launch ids and tags belong to
    launches it can verify. A tool call the vendor does not report to hooks (server-side tools, a
    subagent, a command a tool starts, a hook-less agent, a `--yolo` or `--safe-mode` run) is not
    in it, and a hook of a user's own settings can be removed like the attach hook (limit 3), so a
    missing record is no evidence that nothing happened. By default it holds a SHA-256 digest of
    the arguments and a first word, not the arguments, and that cannot say what a command did; the
    digest of an easy-to-guess argument can be reversed; with `--record-args` the log holds
    commands, file contents and URLs in clear, secrets included. The hook only observes, unless a
    `require_approval` rule holds a call (limit 24), and it fails open, so a hook that cannot start loses its record silently. The hook
    inputs follow the vendors' documentation of 2026-12-06 and are **not tested against live
    agents** (see [Action audit](audit.md#limits)).
21. **The Defender inventory join is by names, from a snapshot, and untested live.** Defender gives
    local agents no id that matches a process (`ObservabilityId` is empty), so `reconcile`
    joins an `AgentsInfo` export by device, account and the catalog's name of the agent
    ([reconcile](reconcile.md#defenders-inventory-of-local-agents-agentsinfo)). Two devices that
    differ only after the first dot, or two accounts that differ only in the domain, are not told
    apart; an agent the catalog has no process for (an editor, an extension) is listed but never
    joined; Defender lists Windows and macOS agents, not Linux. `inventoried-untagged` with the
    reason `no-process` also means an agent that did not run in the telemetry window, and
    `tagged-not-inventoried` can also mean a profile that Defender did not write again within the
    hunting window (whether it rewrites an unchanged profile is not documented). `auto-approve`
    reads the string Defender records and compares it with the tag's `modes` binding. The members of `RawAgentInfo.localAgentMetadata` come from practitioners'
    queries, not from Microsoft's table reference, and the reader, the connector and the export
    query have been tested only on synthetic exports and replayed Graph responses, never on a live
    tenant.
22. **Gateway quotas are best effort.** Buckets and token counts are in memory, per gateway
    process, and the day is the UTC day: a restart empties them and several gateways do not share
    them. The token budget is soft (the request that crosses it completes), and counts only what the
    `usage` object of a response says; a stream without a usage event, a body compressed with
    anything but gzip or deflate, an oversized body and an error add nothing and are counted `unknown`. With `--authz` only the request rate is
    enforced. Tokens are not money. The OpenAI and Anthropic body fields and the LiteLLM hook follow
    the vendors' documentation, not a live account; the identity headers can be trusted by the
    upstream only if nothing but the gateway can send them.
23. **The status list is read from files, never fetched, and no other implementation has read
    it.** The `uri` of a tag's status claim is an identifier that verifiers match to the list of
    the same `sub`; by default a URN, which no HTTP client can resolve. An owner who wants an
    SD-JWT or passport validator elsewhere to fetch the list serves `statuslists/<key id>.sl` at
    the URL and issues with `--status-uri`; the file is served as it is, without the
    `application/statuslist+jwt` content type, until the web server sets it. Only EdDSA lists
    are read (other algorithms are refused), the CBOR form is not written, and only `VALID` and
    `INVALID` are written (`SUSPENDED` is read, not written). The encoding is tested against the
    draft's published vectors and example, not against a second implementation. A status list
    is exactly as current as the last `pull`, like the revocation list (limit 7); `reconcile`
    dates a revocation by the list's signing time when no revocation list dates it, so a
    revocation can look later than it was. Registries published by an agent-tag older than v44
    carry no status list, and a machine policy with `require_revocations` refuses their tags that
    have a status claim.
24. **An OpenTelemetry export is the agent's word, and a fixture is not a live agent.** `reconcile
    --input otel:` and `audit import` read the OTLP JSON file an agent's own export wrote and a
    collector shipped: whoever controls the agent or the collector can leave records out or write
    others, and a user can set the exporter to `none` unless managed settings pin it, like a hook
    that is switched off. The reader copies names, ids and counts and nothing else (no prompt
    text, arguments, output or e-mail address, redacted or not), so a record says that `curl` ran,
    not what it fetched, and has no summary at all when the agent's tool details are off. Claude
    Code's MCP tool is `mcp_tool` and Codex's decision does not say MCP: both show up as less than
    they were. `unaudited-session` says where the audit has a gap (no hook, no export, a file not
    shipped), not that the agent did anything, and an agent that cannot be audited (Aider, Continue,
    Roo Code) is always one. The event formats follow the vendors' documentation of 2026-12-06
    (Claude Code 2.1.336 era; Codex source at `a4f5ee362b77`) and are **not tested against a live
    agent**; the vendors change them often. The verdicts that `--format otlp` and `report --otlp`
    write use the GenAI semantic conventions of v0.1.0, all at stability *Development*: a later
    release can rename them, and a tag id is the identifier of an agent identity where the convention
    names a hosted agent resource. Files only: nothing is received or sent over the network (see
    [OpenTelemetry](opentelemetry.md#limits)).
25. **The chain is as strong as the key, and a missing tail shows only up to the last checkpoint.**
    The launch, action and gateway logs are hash chains with signed checkpoints, and `audit verify`
    finds an edited, deleted, reordered or cut-off record. The device key (or the owner key) that
    signs the checkpoints is a file of your account, so code running as you can read it and write
    a whole new log with new, valid checkpoints; nothing on the machine shows that. The chain is
    only a witness when a copy of a checkpoint or of the log is somewhere else (a SIEM, a bundle
    handed on, a ticket). Records written after the last checkpoint are *unattested*: the log can
    be cut off there unnoticed until the next checkpoint (every 100 records or five minutes when a
    record is written, and `audit seal`), and a log nobody writes to again is not checked at all.
    A machine with no device key and not exactly one owner key writes a chain and no checkpoints.
    Logs written before version 42 are unchained; only their last line is bound once the chain
    starts. A rotated file that is deleted (by `--log-keep`, or by hand) takes its part of the chain
    with it, which `audit verify` reports as a chain that starts late, not as a break. The gateway
    keeps its chain in memory: a second writer of the same log, or a `copytruncate` rotation, forks it
    and shows as a break. A bundle's signer is only what the bundle says unless you pin the
    fingerprint. None of this has been checked against an independent implementation of the format.
26. **Delegation receipts narrow, they do not prove who delegated.** The owner key signs every
    receipt, so a chain shows that the owner authorized each hop and not that the parent agent did:
    an agent holds no key of its own and cannot issue a receipt (the drafts let it). A receipt only
    removes authority from its tag: it adds none, and a gateway policy and quota still apply to the
    tag's owner, agent and purpose. Only the leaf's `routes` are enforced, by a gateway of this
    version, in `require` mode; a gateway that predates v43 ignores the chain claim of the launch
    certificate and enforces nothing of it, and `purposes` and `hosts` of a receipt are checked at
    launch and at the gateway for validity and the chain, not matched against requests (a policy
    rule's `purposes` are globs, a receipt's are a list). A sub-agent that reaches its parent's
    sidecar URL (the secret is in its environment; see the [gateway limits](gateway.md#limits)) gets the parent's
    scope, not its own: nothing keeps one agent from using another's sidecar. The receipts travel
    in a request field that grows with the chain (a receipt is 600 to 800 bytes; eight make a header of
    about 6 KB, which some proxies refuse). A chain is as current as the last `pull` of the revocation
    list, like a tag (limit 7). `reconcile` reads the chain from the launch log, which is a claim
    (limit 1), and checks revocation only. The Delegation Receipts of `export passport --receipt`
    hold only where each delegate's holder key is the owner key, and `purposes` and `hosts` have no
    place in them beyond the `purp` claim and the `agent_tag` member; the mapping is read from the
    two drafts, not run against an implementation of either. See [Delegation receipts](receipts.md).

24. **A human approval is a guardrail, not a sandbox, and the approver key is as safe as its
    account.** A `require_approval` rule of the hook policy holds a tool call (exit status 2 and a
    message on stderr) until a person with an approver key runs `agent-tag approve`
    ([Human approvals](approvals.md)). The `commands` matcher reads the command the agent reports,
    word by word, through `&&`, `;`, pipes, `sudo`/`env` wrappers and `bash -c`; a command that
    is built at run time (`eval`, an encoded string, a script file, a tool that pushes on its own)
    is not held, and the paths a shell command touches are read from its text only (see
    [Tool scope](#tool-scope)). An agent that runs as the account that holds the approver
    private key can read it and approve itself: keep the key in another account, on another
    machine (`approve --out` there, `approve --install` here) or in a signer the agent cannot
    reach. An approval is bound to the digest of one call and one tag, expires (at most 24 hours),
    and can be limited to one use, claimed with an exclusive file, which holds on one machine and
    one approvals directory, not across a fleet. Blocking is as strong as the agent's hook:
    exit status 2 blocks a call per the vendors' documentation for Claude Code, Codex, Gemini CLI,
    Cursor and Copilot CLI (the other agents' hooks may ignore it), the hook is fail-open for a
    policy it cannot read, an agent started with hooks off or with a user hook file removed is
    not held (use `--managed`), and **none of this has run against a live agent**. The default
    mode is `report`, which holds nothing and writes no request. The gateway's `require_approval`
    rule holds a route the same way, for traffic that reaches the gateway. The records of
    refusals and approvals are in the hash chain of the action and gateway logs (limit 20), but
    the request files in the approvals directory are not: code running as the account can delete a
    pending request, which only makes the agent's next refusal write it again.

## Releases and the documentation

1. **The documentation describes `main`, not the release.** The pages, the CLI reference and the man
   pages are the ones of the latest commit. `v0.35.0` lacks every command and flag the README's
   capability table marks `main` (a dozen top-level commands among them, such as `hook`, `approve`,
   `audit`, `bom`, `evidence` and `inventory`), and `agent-tag <command> -h` of
   an installed release is the authority for that release. Build `main` with `go install
   github.com/petrhromadka/agent-tag/cmd/agent-tag@main` to follow the pages.
2. **The "Since" column is written by hand.** It was checked against the README at the `v0.35.0`
   tag; nothing tests it, and it is stale from the day the next release is cut until a pull request
   updates it ([Releasing](releasing.md), step 7).
3. **The supported-versions table is an intention.** One maintainer fixes what is reported
   ([Governance](../GOVERNANCE.md)); there is no service level beyond the response times in
   [SECURITY.md](../SECURITY.md), and no backport branch exists until a patch release needs one.

## Unsafe launch modes

What the `modes` binding, the `unsafe-mode` finding and the generated rules do not see.

1. **It reads a command line and an environment, not the agent.** The catalog lists the flags and
   variables that the vendors document. A flag the catalog does not list, a mode that the agent
   switches to while it runs (Claude Code's shift-tab, Gemini CLI's `/yolo`), a setting in a file
   (`~/.claude/settings.json`, `~/.gemini/settings.json`) and a flag the agent receives from a
   wrapper script are not seen by `run`, `attach`, reconcile or the rules. The settings are in the
   catalog (`unsafe_settings`) and are not read yet.
2. **Some agents approve tools by default.** Amp, Cline CLI, Roo Code CLI, Goose and Qwen Code do
   not ask without a flag, so "no flag" is not "interactive" for them; the catalog states which.
3. **A quote that is escaped itself is not matched.** The rules match a value in double or single
   quotes (`--permission-mode "bypassPermissions"`, `--permission-mode='bypassPermissions'`), as cmd.exe and
   `sh -c` leave them on a command line. They do not match `sh -c "claude --permission-mode \"bypassPermissions\""`,
   where the quotes carry a backslash, nor a flag built by a shell variable. A short flag counts only as a
   whole argument. Quoting is split correctly by `run` and reconcile.
4. **A tag without `modes` forbids the flags only where a launcher checks.** A verifier from before
   this feature ignores the member (spec section 6.7), and so does a launch `agent-tag` did not make.
   The rules alert on those, as untagged agents with a flag.
5. **`lifecycle-ancestor` is a heuristic.** It needs the package manager and the shell between it
   and the agent in the recorded parents, and it reports an agent below `npm install`, `pnpm add`,
   `yarn` and the like, which is also how a build tool legitimately starts an agent in CI. It does
   not see a payload that detaches from its parent or that is started by a long-lived daemon.
6. **No flag was run against its agent.** The catalog says what the vendor documents (read
   2026-12-06); vendors rename flags (Gemini CLI's `--yolo` is documented as deprecated), and none
   of the generated rules has run against a live EDR tenant. The Sysmon job proves the Sigma rule
   on stubs named like the agents, started with the flag.

## Fleet view

What [the fleet view](fleet.md) (`snapshot`, `dashboard --fleet`, `report --compare`) shows and does
not show. These add to the limits above; they do not replace them.

- **A report is the host's own account.** A snapshot is a scan the host wrote about itself, and an
  EDR export is the EDR's account: a host that is compromised, whose clock is wrong or whose files
  were replaced in transit says what it likes, and the view cannot tell. The directory has no
  signatures; protect it as you protect the reports (a share with write access limited to the
  hosts, or a transport that authenticates them). A report dated more than 36 hours ahead of the
  dashboard's clock is refused, and the time of a report without a snapshot member comes from its
  file name or its modification time, which a transport can change.
- **A host that never reports is invisible.** Silence is only noticed for hosts that reported
  before; a machine on which `snapshot` was never installed, or whose reports never arrive, is not in
  the fleet. A host reports at an interval you choose, and between two reports the view is old: it
  shows each host as of its last report, and calls it silent after `--stale-after` (48 hours by
  default), however often it was meant to report.
- **Host identity is as good as the id.** Two hosts cloned from one image share a machine id and
  would count as one: set `--device-id` or `AGENT_TAG_DEVICE_ID` on them. A host whose reports carry
  no id (a scan, an EDR export without host ids) is told by its name, so a rename makes a new host;
  a name an id-host had is joined to it only when exactly one id-host had it, and a short name only
  when exactly one fully qualified name starts with it. The device id of `snapshot` is the operating
  system's machine id, hashed: it is stable across reboots and renames, and changes when the
  machine is reinstalled.
- **Changes compare processes by id and start time, except for a restart of an untagged agent.** A
  tagged agent that restarts is a new process, and a new process whose tag fails is news. An untagged
  process that is gone and one that was not there are paired as a restart when they run the same
  product for the same account on the host, which also hides a real change (see
  [Honest data states](#honest-data-states)). A change between two moments that fall between two
  reports of a host is the change between those reports.
- **Size.** The dashboard reads every file once and keeps a summary of each in memory (a few hundred
  bytes per report and host); the agents of a report are read again from its file when a page needs
  them. 14,000 reports (500 hosts, 30 days) answer in about a second after a first read of a second
  or two and about 50 MB of memory; at the limit of 200,000 files the first read takes
  a minute or more and the rest is not read at all, which the Fleet page says. Compressed files
  (`.json.gz`, `.jsonl.gz`) are read since the quick wins (below), up to the same 64 MiB once decompressed. Keep fewer snapshots (`find -mtime +N -delete`) rather than more hardware.
- **Not tested in a live fleet.** The tests run the real binary on one machine and a generated
  fleet; `snapshot` was run on Linux. The macOS (`ioreg`) and Windows (`MachineGuid`) readers of
  the machine id build and are exercised by CI only as far as it runs them; no rsync, share or CI
  artifact transport was run. The pages were reviewed in Chrome at 1280 and 390 pixels in light and
  dark, not in Firefox or Safari, and not with a screen reader.
- **Read-only, loopback.** The pages change nothing, answer only on the loopback interface (or
  behind the TLS and token you put in front of it), and show process and account names of every host
  to whoever holds the token.
## Agent configuration

What [`agent-tag inventory`](inventory.md) and the allow-list do not do, and what it could not
confirm. It reads files; it is not a runtime control.

1. **It reports configuration, not behaviour.** A server in the inventory is configured, not proven
   to have started or been used, and an allow-list does not stop an agent from loading what it
   does not list: it makes the difference visible to `scan`, `report` and whoever reads them.
   Nothing here blocks except the [launch gate](inventory.md#the-launch-gate) (items 9 to 12), at
   the moment `run`, `wrap` or `attach` starts or tags an agent, and an agent that reads a file at a
   place the catalog does not list is not seen.
2. **Only the agents with `config` entries in the catalog are read**: Claude Code, Codex, Cursor
   (the CLI agent), Gemini CLI, VS Code with GitHub Copilot and the Copilot CLI. The other agents of the
   catalog have none yet. Within these:
   - Servers, hooks and skills that **plugins, extensions or marketplaces** bring (Claude Code and
     Codex plugins, Gemini extensions, VS Code extensions) are not read; neither are the servers a
     vendor's account adds (Claude Code's claude.ai connectors) nor settings delivered by a
     registry, a property list, MDM or the vendor's cloud (managed Claude Code settings on Windows
     and macOS, Codex's cloud-managed requirements). A configuration that exists only there is
     missing from the inventory.
   - The environment overrides that move an agent's home (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`,
     `COPILOT_HOME`, Gemini's `GEMINI_CLI_SYSTEM_SETTINGS_PATH`) are not honoured, nor VS Code
     profiles other than the default or `Code - Insiders`, nor other editors' forks.
   - Only the named project directory is read, not its parents or subdirectories: a nested
     `CLAUDE.md`, `AGENTS.md` or `.claude/skills` that the agent loads on demand, or a parent
     directory's `.mcp.json`, is not listed.
   - A file the agent ignores is still listed: a project `.gemini/settings.json` in an untrusted
     folder, a project `.codex/` file of an untrusted project, an MCP server the user has not
     approved. The inventory does not evaluate trust prompts or `enabled` switches other than
     `disabled` and `enabled = false` on a server.
3. **The hash of an MCP server covers what the files say.** The command is looked up in the `PATH`
   of the process that runs the inventory (`--path`), not in the agent's: a GUI-launched agent, or
   another account under `--all-users`, may resolve it elsewhere. A runner such as `npx`, `uvx`,
   `docker` or `bun` is hashed as the runner, and the package or image it fetches is pinned only by
   the arguments (so `@scope/server@1.4.2` is drift when it changes, `latest` is not). An
   interpreter's script file is hashed (`node server.js`), but not what that script imports. A
   remote server's hash does not cover its query values (they are redacted) or its headers, and says
   nothing about what the server returns: a remote server that changes its tools is not drift here
   (the "rug pull" of ATLAS T0108 needs a gateway or a scanner that talks to it).
4. **Secrets are redacted by name and by prefix**, which is a heuristic: a credential in an
   argument that is named like nothing and looks like nothing is shown. Environment values and
   header values are never read.
5. **The allow-list is as good as the key.** A name entry approves every artifact of that name,
   whatever it contains. The list says "approved by the owner at some time", with no expiry and no
   per-machine scope: it applies on every machine that trusts the key. A trusted owner's key
   that is stolen can approve anything; revoke by publishing a list without the entry, and machines
   that have not pulled keep the old one until they do (the registry's `next_update` and expiry
   bound that, as for revocations).
6. **Findings about project hooks assume the project directory is the one the agent starts in.**
   `--project` defaults to the current directory; an agent started in a subdirectory, or in
   another directory, loads other files.
7. **Hook order is the vendor's documented order, not a measurement.** Claude Code, Codex and
   Gemini CLI document parallel execution, so a planted project hook is never *guaranteed* to
   run after the attach hook; Cursor documents no order (`unknown`). None of this was measured on
   a live agent.
8. **Formats come from the documentation of 2026-12-06 and were not tested against live
   products.** Open points: the per-OS path of VS Code's user `mcp.json` is inferred from the
   documented User directory; VS Code marks its own `servers` format deprecated in favour of the
   Copilot harness files, which the catalog lists too; Cursor is being renamed Grok Build and its
   paths may move; Codex's Windows system `config.toml` path is from its source, not its
   documentation; no managed skills or rules path is documented for Gemini CLI or Cursor.
9. **The launch gate checks the files at one moment and an agent that is already running is not
   stopped by it.** [`--config-gate`](inventory.md#the-launch-gate) reads the inventory just before
   `run` or `wrap` starts the agent and when `attach` first tags a session. A file written after the
   check (a hook an `npm` script plants while the agent runs) is the later drift check's to find, not
   the gate's. It reads the same files `inventory` does and nothing else: the plugins, extensions and
   MDM- or cloud-delivered settings of item 2, the managed files (an administrator's), parent
   directories and subdirectories of the project. The project is the process's working directory, or
   the `cwd` of the hook input for `attach`; an agent that is told to work in another directory
   (`claude --add-dir`, an IDE's workspace) loads files the gate did not read.
10. **`attach` cannot stop the agent.** Claude Code documents that a `SessionStart` hook that exits 2
    shows its stderr to the user and the session goes on, and runs the hooks of an event in
    parallel, so a planted hook may already be running when the gate speaks; Codex and Gemini CLI
    document parallel hooks too. `attach` under `refuse` withholds the tag (the session is
    `untagged` to every verifier), writes the `refused` record and exits 2. Only `run` and `wrap` keep
    the agent from starting. The vendor page is <https://code.claude.com/docs/en/hooks>, read on
    2026-12-06; nothing was run against a live agent.
11. **`refuse` fails closed, and that has costs.** With no allow-list at all every artifact is
    unapproved, so a first `--config-gate refuse` refuses every launch that has any hook, server,
    skill or rules file until `agent-tag allow --current` has been run with a trusted key. An agent
    whose kind has no `config` entries in the catalog cannot be checked, and `refuse` refuses it
    (`report` says so in a note); so does a gate that cannot read the allow-lists or the files. An
    allow-list entry by name approves every artifact of that name, as for `inventory`.
12. **The gate's cost is the inventory's.** It hashes every artifact it reads, the executables of MCP
    servers included, on every launch; a very large server binary on a slow disk adds its read time.
    On a project with 200 rules files it took about 8 ms of CPU (`BenchmarkConfigGate`); the
    wall-clock figures in the roadmap were taken on a host at a load average near 90 and say little
    about an idle one. The `config-findings` record names at most 32 artifacts and says how many
    there were.

## Agent BOM

What [`agent-tag bom`](bom.md) shows and does not show. These add to the limits above and to those of
[Agent configuration](#agent-configuration), whose reader it is built on.

1. **The model is the operator's word.** agent-tag cannot see which model an agent calls, and a
   model has no hash: the component is a name (`vendor/model-id`) that whoever runs `bom` typed and
   the owner key signed. A BOM does not show that the agent calls that model, or that the model's
   weights are what the vendor published.
2. **It is a snapshot of files, not of behaviour.** The BOM lists what the inventory could read at
   one moment (see [Agent configuration](#agent-configuration) for what it does not read: plugins,
   extensions, vendor-account connectors, MDM-delivered settings, a nested `CLAUDE.md`). A server
   that is configured is listed whether or not the agent ever starts it, and the package or image a
   runner such as `npx` fetches is pinned only by the arguments. Drift is detected when someone runs
   `bom verify`, `scan --inventory` or `report --inventory`; nothing watches continuously and
   nothing blocks an agent whose configuration drifted.
3. **The harness hash is only as good as its source.** It comes from the tag's single `sha256:` exe
   binding or from a launch record (`--launch`), which is self-reported unless an EDR joined it
   (limit 1). A tag with several hashes, or only a path or signer binding, gives a BOM with no
   harness hash, and the BOM says so. `bom verify` does not hash the installed harness again, only
   the configuration.
4. **A signature vouches for the key, not for the content.** The owner key signs whatever
   `bom` read, including a planted hook that was there at the time. A BOM proves that the owner
   vouched for this list on this date, and that it still holds; it does not prove the list is
   safe, which is what the [allow-list](inventory.md#the-allow-list) is for.
5. **Drift is compared on the machine the BOM was made on.** A BOM of another host is not compared
   unless `--drift` is given, and project-scope components are compared only when the project
   directory is the one the BOM recorded. A BOM is not bound to a host or an account: anyone
   holding the file and a trusted key's signature can present it, and the host recorded in it is
   the owner's statement.
6. **The passport carries the digest as a tool.** Until the Agent Passport draft names a member for
   it, `agent_build.tools` holds an entry with the id `agent-tag:bom`; a relying party that does not
   know the id sees an unknown tool and cannot check it. No Agent Passport relying party has read
   it.
7. **No other implementation has read the BOM.** The CycloneDX document is validated against the
   pinned 1.6 JSON schema by a validator written for the test, not by a CycloneDX tool; the DSSE
   padding and the pre-authentication encoding are checked against the DSSE protocol's example, not
   against another implementation's signature; the in-toto statement was not read by `cosign`,
   `slsa-verifier` or a policy engine. The `predicateType` follows the in-toto predicate
   specification for CycloneDX (`https://cyclonedx.org/bom`), whose own example uses a versioned
   form, so a consumer may expect `https://cyclonedx.org/bom/v1.6`.
8. **The report lists BOMs of the machine it scans, or of the scan files it is given.** A BOM that
   is not in the state directory of the scanned machine is not checked; a fleet needs each host to
   run `scan --inventory --json`. The BOM section reads BOM files without a size limit beyond the
   configuration reader's.

## Agent activity timeline

What [the timeline of a launch](dashboard.md#agent-timeline) shows and does not show. It reads the
logs the dashboard already reads and decides nothing; these add to the limits of each log.

1. **It is only as complete and as true as its logs.** Every row is self-reported by the machine,
   as the [action log](audit.md#limits) and the launch log are: code that runs as the same account
   can add, edit or delete records, and an agent whose hooks are switched off records no tool call.
   An empty source is "not recorded", which is not the same as "did nothing". The logs carry a hash chain
   since v42, but the timeline does not check it: run `agent-tag audit verify` for that, and treat the
   page as unverified until you have.
2. **Rows are joined by the launch id, which is a claim until `reconcile` checks it.** A tool call
   or a gateway request that carries another launch's id appears under that launch; one that carries
   none appears under no launch (the action log counts those as *unattributed*, the page cannot
   show them). A launch without a tag (an untagged agent) has no launch id, so it has no timeline;
   its page is the [Agent page](dashboard.md#pages) of the running process.
3. **Configuration is not placed in time.** The inventory is read from files, not recorded by the
   agent while it runs. The baseline row is dated when the baseline was taken, which may be before
   the launch or after it (the row says so), and drift is dated when the dashboard compared the
   baseline with the files, not when a file changed. What the agent loaded is the configuration the
   inventory reads for that product ([Agent configuration](#agent-configuration)), for the account
   that runs the dashboard and without a project directory, so a project-level file does not show
   as drift. A launch whose kind the launch log does not name has no configuration rows.
4. **Gateway rows are per minute, from the first request of the minute.** A request that was refused
   is counted and its reason shown, but individual requests are not rows; the Gateway page lists them.
5. **Processes exist only while the agent runs.** They are read from the live scan, so a finished
   launch has none, and a process that started and ended between two scans is not listed.
6. **The chain is what the start record says.** The card shows the sub-agent's name and the ids of the
   delegation receipts that the launch log's start record names (root to leaf, at most 16), without
   checking them; `agent-tag verify --chain` and `reconcile` do that. Framework ids are those of the
   launch's verdict and reason (see [Threat framework mapping](#threat-framework-mapping)), not a
   claim of the tag.
7. **Cut.** A launch shows at most its newest 20,000 tool calls and 20,000 gateway minutes (the page
   says how many it cut), and reads the launch log for at most 5,000 records of the launch. A very
   long log is read through once per change, which takes as long as reading the file.
8. **Tool arguments are not in the log** unless `hook --record-args` was set; the details say so.
   The summary names the program, not its arguments, so two calls of `npm` look alike except by their
   digest.
9. **The report timeline is a span, not a list of events.** The report only has the per-launch
   totals the reconciler joined, so its SVG draws the span of the tool calls and of the gateway
   requests with their counts. The refused and failed calls are marked at the end of the bar, not at
   the time they happened.
10. **Checked in Chrome only, at 1280 and 390 pixels in light and dark, and with the keyboard.** Not
    tried in Firefox or Safari or with a screen reader; the tree roles and states were read from
    Chrome's accessibility tree. The model (windowing, grouping, keyboard moves) is tested under
    node; the row layout is not.

## Threat framework mapping

What the MITRE ATLAS and OWASP ids on verdicts, findings, rules and reports ([threat model](threat-model.md))
do not say.

1. **A mapping is a judgement, not a coverage claim.** Each entry of
   [`rules/frameworks.json`](../rules/frameworks.json) says in one line why an id applies. Two reviewers
   may choose differently, and no authority (MITRE, OWASP, a vendor) has reviewed it. The coverage
   table rates **no item as full**: `revoked` is evidence of *AML.T0012 Valid Accounts*, and agent-tag
   does not stop valid-account abuse.
2. **The ids follow the releases named in the data file, and nothing tracks newer ones.** The ATLAS ids
   are checked against a pinned copy of ATLAS v2026.11 (released 2026-11-27); OWASP publishes one page
   per list and no machine-readable id list, so the OWASP ids were typed from the 2026 Agentic, 2025
   LLM and 2025 NHI lists and their names are checked only against this repository's own data. A new
   release of any list needs a person to remap.
3. **Where the ids are not.** The osquery pack (JSON without comments) and the Sysmon configuration
   carry none: the pack is listed in the table of [the threat model](threat-model.md#mapping-of-every-rule).
   The lookup table `lookup.csv` has the ids only with `reconcile --frameworks`, because its ten
   columns are a fixed contract of the EDR joins (reading a table with an extra column in Defender's
   `externaldata` was not tested). The Wazuh file has them as one comment for the whole file, not per
   rule: its rules already carry ATT&CK ids in `<mitre>`, which Wazuh does not allow for ATLAS.
4. **Sigma `tags` use namespaces the Sigma tag appendix does not list** (`atlas.`, `owasp.agentic2026.`,
   `owasp.llm2025.`, `owasp.nhi2025.`), so `scripts/validate-sigma.sh` leaves out the one validator
   (`namespace_tag`) that rejects them; the format, ATT&CK name and duplicate checks still run. A
   SIEM that maps Sigma tags only from the standard namespaces ignores them.
5. **The Elastic `threat` member is not tested in Kibana.** Elastic documents the framework `MITRE
   ATLAS` for its own AI rules (9.6); this repository's rules were checked to parse as JSON and for
   their ids, and never imported into a tenant.
6. **A code without ids says so.** Operational denials (`no-route`, `bad-path`, `body-unreadable`,
   `upstream-error`, `verifier-unavailable`) are listed as *unmapped* with the reason: an outage is
   not a technique. A new reason code fails `go test ./internal/framework` until it has ids or an
   entry there.
7. **Checked in Chrome only, at 1280 and 390 pixels in light and dark** (the report, the dashboard
   detail view and the agent card); `top` was checked in the golden screens at 100x30 and 64x20, not
   in a terminal emulator of each family.

## SIEM event formats

What the OCSF, CEF and LEEF output ([SIEM event formats](siem-formats.md)) does not show or prove.

1. **Checked against a copy of the schema, not against a SIEM.** Every OCSF event passes
   `internal/siemfmt/ocsfschema`, which reads a trimmed copy of the OCSF 1.10 files and checks what
   a receiving pipeline relies on. No Splunk, Microsoft Sentinel, QRadar, Elastic, Amazon Security
   Lake or Tenzir ingested them. The CEF and LEEF lines follow ArcSight's and IBM's documents and
   were checked with a parser written from those documents; QRadar and ArcSight themselves did not
   parse them.
2. **The OCSF validator is this project's reading of the schema.** It is about 600 lines and checks
   attributes, profiles, requirements, types, enums and captions; it does not check constraints
   beyond `at_least_one`, observables, extensions or deprecation rules. OCSF's own tools may say
   more.
3. **The agent is in `evidences` for findings, not in the profile.** OCSF 1.10 has no `ai_operation`
   profile on Findings, so a verdict has the `ai_agent` in `evidences[0]` and a rule that looks for a
   top-level `ai_agent` sees only tool calls, approvals and gateway decisions. The owner is in
   `unmapped.agent_tag.owner`, which OCSF says consumers must not rely on.
4. **A verdict is as old as its input.** `reconcile` and `report` time an event at the moment of the
   run (a finding is created when it is found), and the process start is in `evidences[0].process.created_time`.
   An event of `audit export` has the time of its log record. The id of an event (`metadata.uid`) is
   a hash of what it is about, so a replay of the same input is the same event for a SIEM that
   deduplicates.
5. **Only what the logs hold, and less.** No prompt text and no tool arguments are in an event, even
   when the action log has them from `--record-args`: an OCSF event has the digest of the arguments
   (`unmapped.agent_tag.args_sha256`) and the summary the hook wrote (a command's first word, a
   path, a host). The launch log's `start`, `stop`, `refused` and `attach` records are not exported; an action log from before the chain (version 42) is exported
   without its sequence numbers.
6. **The ATLAS and OWASP ids are the mapping's, with its limits.** See
   [Threat framework mapping](#threat-framework-mapping); `attacks[]` carries ATLAS ids in the object
   OCSF made for ATT&CK, which names ATLAS in its description but whose consumers may not know the
   `AML.` ids.
7. **Cleaning is lossy on purpose.** A field with control characters, a line break, or more than its
   limit (1024, 256 or 128 bytes) is not what the log has; the log is.

## Event targets (forward)

What `agent-tag forward` and its four targets (`splunk-hec`, `sentinel-logs`, `syslog`, `otlp-http`,
[connectors](connectors.md#event-targets-agent-tag-forward)) do not show or prove.

1. **Contract-tested, not live-tested.** Each target runs against an `httptest` server that replays
   what the vendor documents (the pages cite their sources and the date they were read), and the
   syslog target against local TCP, UDP and TLS listeners that parse the frames. No Splunk, Sentinel
   workspace, syslog collector or OTLP backend has received an event. Not known from a live run:
   the request size a Splunk collector takes (1,000,000 bytes in the documentation of older
   releases, more in newer ones: `max_batch_bytes`), whether `doctor`'s check (the health endpoint,
   then a request with no event that a collector answers with 400 code 12 after it has checked the
   token) holds on every release, what a collector does with the `fields` and `time` of an event,
   and that the template of `agent-tag sentinel dcr` deploys: it is valid JSON with the right
   columns and was not deployed.
2. **Once, except for one batch.** The cursor moves after the target accepted a batch and is written
   atomically; a process that dies between the two sends that batch (at most `--batch` records)
   again after the restart. HEC and the Logs Ingestion API do not deduplicate. The events carry
   `event_id` for a search or a rule to deduplicate on; nothing deduplicates for you.
3. **Syslog has no acknowledgement.** What was written into a TCP or TLS connection that breaks in
   that moment, and every UDP datagram the network drops, is lost without an error, and `forward`
   moves its cursor past it. The target finds a connection the collector closed before the next batch,
   but not one that dies during a write. Use `splunk-hec`, `sentinel-logs` or `otlp-http` where a lost
   event matters. A message over `max_message_bytes` is dropped and counted (`doctor` shows the count),
   not cut. The message has no byte order mark and no structured data.
4. **The chain check sees what the forwarder reads.** It checks that every new record links to the one
   before it and that the line at the cursor is still there. It does not read a record it has sent
   again: someone who edits an old record and leaves the line at the cursor and the links after it
   alone is not noticed by `forward` (`audit verify` notices), and the SIEM keeps what it was sent.
   It does not verify the signatures of the checkpoints, and a checkpoint is not sent. A truncated
   log that the writer then extends is found (the line at the cursor is not the one the cursor
   names); a record that is deleted before the forwarder reads it is found as a missing `seq`; a
   record the forwarder never read, and that is deleted together with every record after it, is not
   missing from anything it has seen.
5. **A break stops that log, and the way out is a person.** One edited line in the launch log stops
   the launch log's events at that line; the other logs are sent first, then `forward` exits 1 (a
   following `forward` exits at that point, so a service restarts only when a person has looked).
   `--accept-break` goes on from the record after the break and discards nothing it can read, but a
   cursor whose line is gone is resumed at the first record with a higher `seq`, so records the log
   lost are lost for the SIEM too.
6. **Only what the logs hold.** The events are those of [audit export](siem-formats.md): the
   launch, action and gateway logs (a gateway has no default log), cleaned and cut. The approvals
   directory is not a chained log and is not forwarded. The first run sends the whole of every log
   it can read (`--from-now` skips them); rotated files are read only while they exist.
7. **The credential writes into your SIEM.** A HEC token, a Monitoring Metrics Publisher role or an
   OTLP header lets its holder add events that look like agent-tag's. The SIEM's trust in an event is
   the trust in the log it came from and in the machine that ran `forward`; the events are not
   signed. Keep the token apart from the ones that read, and rotate it as you would any other.
8. **The Splunk add-on and the CIM mapping are a start.** The add-on was not run through AppInspect
   and not installed in a Splunk. `src` is the agent and `user` the owner, which is one way to read
   the Alerts model, and which events are alerts (`agent_tag_alert`) is this project's choice. There
   is no ES correlation search and no dashboard.
9. **JSON only for OTLP.** The target sends the JSON encoding without compression; a backend that
   takes only Protobuf, or one with a request limit under `max_batch_bytes` (2,000,000 by default),
   needs a Collector in front. The log record's attribute names under `agent_tag.*` are this
   project's, as are the severity numbers; the `gen_ai.*` names are in
   [`Development` stability](opentelemetry.md#limits).
10. **Shown in `doctor`, `forward` and the notes of `top`.** `top` adds "forwarding: N behind (sink)" (or
    a chain break) to its notes, the `n` key and the "n: 1 note" of the status line, once a sink has
    records waiting and nothing has sent them for a minute; it is not in the header, and the
    dashboard shows nothing of it. No sink and no screen was checked in a terminal emulator.

## Flaky-test hunt

What the repeated Windows runs of [flake hunt](quality.md#flake-hunt) do not show.

1. **A pass is evidence, not proof.** 50 green repetitions on one shared GitHub runner put a ceiling
   on a flake's rate (a test that fails one run in 20 survives 50 runs about 8 % of the time), not
   zero. The weekly run (20 repetitions of the whole `e2e` package) is a net, not a guarantee.
2. **Windows only.** The flake hunt runs on `windows-latest`. The macOS and Linux jobs run each
   test once per push, as before.
3. **No history.** Nothing counts failures across weeks or opens an issue: the artifact and the job
   summary of the run are the report, and a person has to look at them.
4. **Real-time tests remain.** The end-to-end test of an approval that ends sleeps 4.2 s, and the
   gateway test of an expired approval 2.2 s, because the binaries have no clock to set (and an
   environment variable that moves the clock of a security hook would be a way to revive an expired
   approval). The end-to-end test now leaves the retry at least 3 s; a runner that stalls for
   longer than that between `approve` and the retry would still fail it. The gateway test only checks
   the refusal after the end and cannot fail early.
5. **An approval can last up to a second longer than asked.** Its end is rounded up to a whole
   second (the token has no finer unit), so `--ttl 1s` may hold for 1.9 s. A longer approval than
   the human wanted is the safe direction to be wrong in only by that second; the other signed
   lifetimes (`issue --ttl`, `publish --ttl`) still truncate.

## Tool scope

What a signed tool scope and the deny rules ([Scope and deny rules](approvals.md#scope-and-deny-rules)) do not do.

1. **It is a check of the agent's hook, not a sandbox.** The scope is enforced by `agent-tag hook` where the
   agent runs it and by the gateway for the routes that reach it. An agent started with hooks off, with its hook file
   removed, or an agent product whose hook ignores exit status 2 is not held (use `--managed`; blocking is as strong
   as the vendor's documented hook contract, and **none of it has run against a live agent**: the tests feed the
   documented PreToolUse payload of each of the 17 integrations to the real binary).
2. **Paths of a shell command are read from its text.** The hook reads arguments, redirections, option values and
   the command of `bash -c` and `eval` (three levels deep). It does not read a script file, expand a shell glob
   (`rm -rf /etc/*` is the path `/etc/*`), know what a program opens by itself (`git`, `make`, `python script.py`
   open files the line does not name), or follow a variable other than `HOME`. A line it cannot read is "cannot
   tell": judged on what could be read and, without `strict`, let through. With `strict` it is refused, and an
   agent can often do the same thing another way, so `strict` makes a scope noisier, not complete. `apply_patch` and
   other tools that carry paths inside a patch text are not read.
3. **The hook is fail-open when it cannot find or verify the tag.** The scope is read from the tag in the user's store
   (or `AGENT_TAG_TOKEN`) and its signature is checked against the trusted owner keys. A hook run without a tag id, with
   a tag that is not in the store, or with a scope that does not verify applies no tag scope (a note goes to stderr; a
   deny rule of the policy still applies). Report mode is the default, so nothing is refused until `scope_mode` is
   `enforce`.
4. **An allow list judges only the calls that have a value for it.** A `hosts` allow list does not refuse a shell command
   that names no URL; a call to a tool that reaches the network by itself is not seen by `hosts`. The gateway judges
   `hosts` as the host of the route's upstream and `mcp_servers` from the route prefix `/mcp/<server>/`, and sees no tool
   call.
5. **Narrowing by globs is conservative.** A receipt entry has to equal, or be covered by, an entry of the parent by a
   check that treats `*` as a plain character in the child; a glob that is narrower but not provably so (`/src/*.go`
   under `/src/*`) is accepted, and one the check cannot place (`/a*/b` under `/a*`) is refused as `scope-widened`.
   The owner key signs every receipt, so the check protects against a mistake and a tool, not against the key's owner.
6. **No policy language.** The matchers are the ones of the hook policy (globs, word prefixes and one JSON pointer per
   `args` entry). There is no Cedar, CEL or OPA, no condition over two members and no rate or quota.
7. **Checked in Chrome only, at 1280 and 390 pixels in light and dark** (the agent card and the timeline); `top`
   was checked in the golden screens at 100x30 and 64x20 and in ASCII.

## Honest data states

What the dashboard, `top` and the report say about missing, future, old and repeated data, and where they stop (v77).

1. **A restart is told by product and account, not by process.** Between two moments an untagged process that is gone and one that was not there are paired as "restarted" when they run the same product for the same account on the same host. Two unrelated untagged instances of one product (a person closes `cursor` and someone else starts another) look the same, so a real new untagged agent is hidden when an old one of the same product and account stopped in between. The count of restarts is shown, with up to eight names, and `restarted_untagged` holds them, so the pairing can be checked. An agent that was tagged since is never paired: it is "resolved".
2. **"Clock ahead" is judged against the clock of the machine that shows the page.** A time more than 5 minutes ahead of it is marked, and so are the requests of a gateway log that the server read as ahead when the file last changed. A clock that runs behind (a gateway whose time lags) is not flagged: its requests read as old. The tolerance is fixed (`dashboard.ClockTolerance` and `SKEW_MS` in `core.js`). Nothing is said for the fleet reports: a report more than 36 hours ahead is refused, one less ahead is shown as its time says.
3. **"As of" means "the server stopped answering".** It is set when a request fails without an answer (the server is gone, the network is cut), to the time of the last answer the browser got, not to the time inside the data. A server that answers with an error, a file that cannot be read, or a rejected token show their own message, not "as of". The page is drawn again once when the state changes, so a filter that is not in the address (an open row, a scroll position inside a table) is lost. The data is dimmed with a CSS opacity (a printout is not dimmed).
4. **Only the gateway log of `top` says how many lines were skipped.** The count is exact (the list of problems is capped at 1000), the reason is the commonest one with its value taken out (`unknown verdict`), and the message replaces the empty-log text only when no launch row could be built. A log with some valid lines and some skipped ones lists the skipped lines in the notes (`n`) and says nothing on the table itself. The same fields (`skipped`, `skipped_why` on the gateway input) are in the reconcile JSON, and are not shown by the report or the dashboard.
5. **"Nothing to look at yet" covers the Overview and the Agents page.** An account with no tags, no agents and no logs shows it there. The other pages keep their own empty states, and `top`, the report and the Markdown summary were not changed.

## Dense logs and time zones

What the compact rows, the left-out columns, the lighter polling and the time zones of v81 do and do not do
([Dashboard](dashboard.md#dense-logs)).

1. **Compact cuts, and the cut text is in the hover text.** A compact row is one line: a long agent name, path,
   reason or host name ends in an ellipsis, and what a row drops (the age under a time, the tag id, the upstream, the
   duration) is in the `title` of the cell or in the row's detail. A `title` is for a pointer: a keyboard or a
   touch screen reaches the same text through the row's detail (the arrow at its end), not through the hover. The
   column widths are fixed from 721 pixels up and were tuned at 1,280; between 721 and 1,000 pixels more is cut.
2. **The choice is stored in the browser.** One string (`comfortable` or `compact`) in local storage, under one
   key, for the three pages together. The origin includes the port, so a dashboard on another port has its own
   setting, and a browser that blocks storage starts at comfortable after a reload. This is the one thing the page
   stores; a test fails for any other use. It is a change to the earlier "no web storage" rule of the dashboard.
3. **Empty columns are judged on the loaded rows.** The Gateway page looks at the newest 1,000 requests it holds, not
   the whole log: a column that only older requests fill is left out until one of its values is among the loaded ones.
   A column with one value in a thousand rows is shown. Hosts leaves out Gateway only; the other tables keep every
   column, and `top` and the report were not changed.
4. **The requests are the last block of the Gateway page.** In compact mode 25 rows fit a 1,280x900 window once the
   page is scrolled to the table (its header at the top); the page opens on the totals, the chart and the
   breakdowns. The "Go to the requests" button of the page head and a press on a bar of the breakdowns scroll there.
5. **Polling is lighter, not minimal.** The Overview no longer reads the newest thousand requests (about 530 KB for
   1,500 requests against about 500 bytes), but it still asks for seven endpoints every 5 seconds (the launch log
   is the biggest: 110 KB for 500 records, answered with a 304 when it did not change). Fleet, Hosts and Changes
   ask every 30 seconds and Tags and the report every 15, so a report dropped in the fleet directory shows after up
   to 30 seconds (the pill says how old the data is; "Live" turns to stale after three missed refreshes of that
   page). The server reads the whole gateway log again after a change, once for each of the two answers, and does
   not tail it.
6. **A time zone is the browser's.** The zone on hover is the one of the browser, not of the machine that wrote the
   log, and the UTC time is the log's own. It is on hover only: a touch screen has no hover, and the visible text of
   a time carries no zone, except the timeline ("Times in CET") and the full time in its detail. The names of the
   zone come from the browser (`CET`, or `GMT+1` where it has no short name). Fleet and Changes count days in UTC and
   say so.
7. **Checked in Chrome only,** at 1,280x900 (light and dark) and on a phone width for the cards; the browser test
   (`TestDashboardDenseLogs`) skips on Windows like the layout test, and runs with a time zone of the machine's
   (the zone is only asserted under node, with `TZ=Europe/Prague`).

## Dashboard layout

v76 keeps the dashboard inside its window ([Dashboard](dashboard.md#look-and-accessibility)). What that does and
does not show:

1. **Three widths, one browser.** `TestDashboardLayout` loads every route at 1280x900, 390x844 and 320x640 in
   Chrome (headless, no touch, no browser zoom, the platform's default fonts). A width between them, a
   larger text size, Firefox and Safari were not measured; a page can still be wider there. The test uses
   the window's inner width, not a phone's layout viewport, so it cannot see a browser that zooms out.
2. **The data is the test's.** The check runs on a demo account (agents under tags and without, a revoked tag,
   a report, a gateway log, a fleet of 14 hosts, a launch with 43 tool calls and approvals waiting) and on an
   empty one. A tag id, a path or a host name of another shape can still have no place to break; `body` cuts
   it at the edge of its box, which keeps the page narrow and the text readable but not whole in a very
   narrow card.
3. **Windows is not covered.** Chrome's DevTools pipes are file descriptors 3 and 4 of the child, which
   Windows does not hand over; the test skips there. CI sets `AGENT_TAG_REQUIRE_CHROME` on Linux and macOS, so
   a runner image without Chrome fails the job instead of passing it silently.
4. **Sticky table headers** work from 1,100 pixels (the header sticks under the app bar). Between 721 and
   1,099 pixels a wide table scrolls inside its box and its header goes with the page.
5. **The "more below" shadow** is a CSS technique (`background-attachment: local`); a browser without it
   shows the list without the shadow, still as tall as its rows up to the limit and scrollable.

## Approvals and response (v80)

What the joined approvals and the Respond card of the dashboard do not do ([Dashboard](dashboard.md#approvals-on-the-timeline-and-the-respond-card)).

1. **The state is the directory's, now.** A call that waited an hour ago and was approved since says "Approved until ...", not
   what it said when it was refused. A request nobody answered leaves the directory after a day (`approval.RequestTTL`), and
   the call then says "Held" with that reason; an approval that ended, or one for one use that was used, says "Expired" or
   "Used" only while its request is listed. The action log keeps "granted" and the approver key for good.
2. **The join key is the request id in the record.** A log without `approval_request` (records of a version before v49, or
   another hook) has no join, and its calls look as they did. A request the dashboard cannot read (an approvals directory
   that is not the one the hook wrote to: `--approvals` or `$AGENT_TAG_APPROVALS` must name the same one) leaves every
   call "waiting" by the record, which is the safe reading.
3. **The owner and agent names are the store's.** A request whose tag is not in this machine's store (another machine's
   tag, a forged id) shows no names, only the tag id the request claims.
4. **The Respond card only shows commands.** They are for a shell on the machine; the `printf` form is for POSIX shells
   (Windows needs the same JSON line on standard input some other way). "Stop it" ends a process: `respond` checks the
   pid, start time and executable hash against the process table and the agent catalog, but the card cannot know that
   the agent is not in the middle of work a person wants. The commands are for `untagged`, `claim-invalid` and
   `other-owner` verdicts only; no card for yours and verified agents. The commands were run for real only in
   the `flag` form, against a process that had already ended (`skipped: no process`); `kill` and a live `flag` were
   not run against a live agent in this version's checks, and nothing was run against a Wazuh manager.
5. **"Revoke its tag"** is offered whenever the agent names a tag and the reason of its verdict is not `unknown-tag`,
   `bad-signature` or `revoked`, including the tag of another trusted owner; only the owner's key can sign the
   revocation, and the command fails otherwise.
6. **The link from a row is in the details.** A row of the timeline is a tree item that selects, so the link to
   Approvals is in the details beside it (one more click), not on the row.
7. **Framework links** go to the list page of the OWASP sources and the page of the ATLAS id; ATLAS ids of a release newer
   than the pinned one may have no page, and the OWASP pages may move. Nothing is fetched by the dashboard.

## Emergency halt and approved calls

1. **A halt in your own store is only as strong as your account.** An agent that runs as you can delete
   `halt.jws` there, or take the owner key and sign its own clearing. `halt --machine` puts the order in the
   machine policy directory, which must be owned by an administrator and writable by nobody else, so an
   agent that runs as you cannot remove it; that protects against the agent, not against the administrator.
2. **The hook stops what the agent's hook contract lets it stop.** The hook refuses with exit status 2 where
   the agent product documents that as a block; an agent started with hooks off, with its hook file removed, or
   one whose hook ignores exit status 2, is not stopped. The post hook still records what finished. As in
   [Tool scope](#tool-scope), **nothing here has run against a live agent product**: the tests run the real
   binary as the hook and feed it the documented payload.
3. **`run`, `wrap` and the gateway stop only what goes through them.** An agent that is already running keeps
   running; only `watch --enforce=stop` (or `enforce --stop`), opt-in and running, ends its processes, and only
   the tagged ones it can verify. An agent that does not use the gateway reaches the model API directly.
   `attach` and `integrate` are not refused by a halt; their hooks are.
4. **A halt has no expiry and no history.** It holds until someone runs `halt --clear`; the order is deleted,
   not archived, and the action, launch and gateway logs are the record that it was in force. One order stands in
   each place at a time, so two people halting different owners must clear and halt again.
5. **A file that cannot be verified halts everyone.** A halt can only refuse, so an order whose signature fails,
   whose signer is not trusted or whose machine file is not administrator-owned counts against every agent
   rather than for none. Anyone who can write into your store can therefore stop your own agents with a junk
   `halt.jws`; clearing it is `halt --clear`. The gateway verifies with the trust of the machine policy or of the
   account it runs as, not with its `--pub` keys, and reads the orders once a second.
6. **"Approved, not run" is a statement about the action log.** `approve --list` says an approved call ran when the
   action log holds a post record of the same tag, tool and arguments digest from the second the approval was
   signed. It says `not run` when no such record is there, which is also what a missing after-tool hook, a log
   that was rotated twice (only the current and the `.1` file are read), a hook run without the tag id that
   the request had, or an agent product that does not run its post hook for a failed call looks like. Without
   a readable log it says `unknown`. It does not follow a call across a crash of the agent or tell whether the
   effect of a call that exited 0 happened, and it does not read the gateway log, so a gateway request shows
   `unknown`.
7. **Not checked in a browser.** The halt and the outcome are text in the CLI and `doctor`; the dashboard and `top`
   do not show a halt or an outcome yet, and no page was checked at 1280 or 390 pixels.


## Foreign identity tokens

What `agent-tag token verify`, `--identity-token`, `identity: required` and `gateway --require-identity-token`
(v58) do not do.

1. **Keys are never fetched.** The verifier reads a JWKS or SPIFFE bundle file you give it and nothing else:
   no `jwks_uri`, no OpenID discovery, no SPIFFE federation endpoint, no `x5c`. A rotated key means a new
   file (the gateway reads the file again when it changes). A token verified against a stale file is
   refused or, if the old key is still in the file, accepted.
2. **A launch record is the launcher's own word.** `link: verified` in the launch log, in `scan`,
   `reconcile`, the dashboard and `top` says the launcher found the token valid at launch. `reconcile`
   does not see the token and cannot check it; code that writes the launch log can write the word.
   Treat it like the other launch log fields (limit 1).
3. **The token is checked once, at launch.** A token that expires or whose key is withdrawn later does not
   end the agent. The gateway checks the token it is sent on every request, but only the one the agent
   chooses to present.
4. **`identity: required` is enforced by the launcher.** A launcher from before v58 does not read the
   binding and starts the agent without a token, and `reconcile` does not mark a launch of a tag
   with the binding as a violation when the launch log has no `link: verified`. The gateway does not
   read the binding either: it requires a token for every request when it is started with
   `--require-identity-token`, and for none otherwise.
5. **A subject match is the whole link check.** A verified token proves the issuer's key signed a token
   naming the SPIFFE ID or Entra agent id; it does not prove that the process holding it is the agent
   (the token is a bearer credential, and a copy is as good as the original within its lifetime).
   Nothing binds the token to the launch key (no DPoP or `cnf` check).
6. **Profiles follow documents, not live issuers.** The fixtures follow the SPIFFE JWT-SVID
   specification, the Microsoft Entra Agent ID documentation, the AWS outbound identity federation
   documentation, the Identity Assertion JWT Authorization Grant draft and the Transaction Tokens draft.
   Nothing ran against SPIRE, Entra, AWS STS or an IdP. The two drafts change: transaction tokens
   renamed `purp` to `scope` between drafts (both are shown when present), and a later draft may
   change a `typ`.
7. **EdDSA is not in the `jwt-svid` profile.** The SPIFFE specification lists RS, ES and PS algorithms;
   an EdDSA SVID is refused as `alg-not-allowed` there, while `id-jag` allows it.
8. **Not covered:** Google Cloud identity tokens, SAML, X.509 SVIDs, JWE, nested JWTs, JWS JSON
   serialization, opaque tokens and token introspection.
9. **The gateway takes `Authorization` as an identity token only when it is a bearer JWS** (three
   dot-separated parts). An API key there is not mistaken for one, so an agent that sends its API key in
   `Authorization` has to send the token in `Agent-Tag-Identity-Token`, or the request is refused as
   `identity-token-missing`. `Authorization` passes upstream as the agent sent it, so the upstream also
   sees an identity token that is carried there; `Agent-Tag-Identity-Token` is removed.
10. **Checked in Chrome only, at 1280 and 390 pixels in light and dark, and with the keyboard.** Not
    tried in Firefox or Safari or with a screen reader; the tree roles and states were read from
    Chrome's accessibility tree. The model (windowing, grouping, keyboard moves) is tested under
    node; the row layout is not.

## Cloud agents

v61 judges the agents that run on a vendor's servers from a GitHub audit log export and from the commits
of a repository ([cloud-agents.md](cloud-agents.md)). These are its limits.

1. **The export is only as complete as you made it.** A session is what the file shows. Events that
   `gh api` did not return (a page that failed, a retention window that passed, a filter), or that were cut
   from the file, are sessions that never happened as far as the report goes. A quiet audit log and an
   incomplete one look the same.
2. **A commit's author and trailers are claims.** Git authenticates nothing. A commit authored under an
   agent's documented address is evidence only as far as that address is hard to forge in the repository
   (signed commits from the platform, a rule that only the platform may push them). A trailer under a human
   author is reported as a claim (`trailer-only`) and never `verified`. agent-tag does not verify commit
   signatures.
3. **The audit log is GitHub's account, not a proof.** `actor_is_agent`, `agent_session_id` and `user` are
   the platform's. An agent acting through a person's own token appears as that person; a session the
   platform did not tag has no session id and is grouped by actor, repository and requester, which can
   merge two sessions or split one.
4. **Vendors change what they document.** The actor, address and trailer shapes of the catalog were read
   from vendor pages and a changelog on 2026-12-06 (`catalog/agents.json` has each source). A vendor that
   changes a shape makes its sessions `untagged`, never `verified`. Devin, Jules and Codex cloud document
   no identity and are listed as such.
5. **GitHub only.** No GitLab, Bitbucket, Azure DevOps or vendor-side logs, and no connector: the export is a
   file you fetch. The SIEM formats and the CSV carry no cloud session.
6. **A tag is a policy.** A tag that names `github-actor-agent:Copilot` with `repos: acme/*` says the owner
   accepts that agent in those repositories; it does not make the agent safe, and a `verified` session is a
   session that stayed inside the policy. The `cloud-agent-workflow-write` finding reads the token scopes
   of the events and cannot see permissions the platform does not write there.
7. **Nothing was run against a live organisation.** The readers follow GitHub's documented event shapes
   and are tested with synthetic exports and a generated repository, like the telemetry adapters (limit 6).
8. **The dashboard shows it and does nothing about it.** Enforcement of a cloud agent's access (disabling an
   App, removing a repository) is the organisation's, not agent-tag's.

## Managed settings

`agent-tag managed generate` and `managed verify` ([Managed settings](managed.md)) write and check the vendors'
administrator-owned files. What they do not do:

1. **The files follow the vendors' documentation and no live agent has read them.** The formats come from Claude Code's
   managed settings pages and from Codex's `requirements.toml` source and documentation, read on 2026-12-06; the generated
   files are checked against the documented keys and a TOML reader, never against a running `claude` or `codex`. What
   Codex does with a sandbox mode that `allowed_sandbox_modes` refuses (fall back to an allowed one, or stop) follows its own
   constraint code and is not tested here. The macOS profile (a `Configuration` profile whose payload type is the
   `com.openai.codex` domain) has not been installed by an MDM, and `/Library/Managed Preferences/com.openai.codex.plist` as the place where
   macOS keeps an installed profile is the standard managed-preferences location, not something the vendor page says.
2. **Only Claude Code and Codex.** The other agents have no documented system file that both holds hooks and can be
   forbidden from bypass (some have one, such as Gemini CLI's system settings, Cursor's `hooks.json` and Copilot CLI's
   `policy.d`): `integrate <agent> --managed` still prints their hook files, and `managed` does not generate or verify them.
3. **`verify` reads files, not what the agent loaded.** A file that is right on disk and not read (an older Claude Code, a
   Codex that does not know a key, a Windows path with a different `%ProgramData%`, a symbolic link the vendor refuses) is `ok`. The
   `managed-weaker` checks look for the entries `generate` writes: a hook that runs another program with the word
   `attach` after it would pass, and a hook command that is wrapped in a shell script is not found. A binary property list
   (an MDM payload as macOS stores it) cannot be read: convert it with `plutil -convert xml1`.
4. **A signed digest vouches for the file you generated, as of your last `managed generate`.** It cannot see a change that is
   made, signed and published by the owner key's holder, and a machine that has not pulled the newest allow-list compares with
   the older one (a rollback below a seq it has seen is refused). The digest lives in the allow-list, so removing it
   from the list (`allow --remove`) makes `verify` stop reporting drift.
5. **The check is a point in time and runs where you run it.** Nothing watches the file between two `verify` or `doctor` runs, and
   `watch` says once per agent when a running agent has no hook and no managed file; it does not alert on a managed file that
   became weaker, does not reach `--alert-exec` or `--notify` (those carry enforcement records), and sees only the agents
   in the catalog that are running.
6. **Deployment, permissions and merging are yours.** agent-tag writes files, never installs them, never checks that only
   an administrator can write them (a managed file a user can edit holds nobody back), and does not merge with an existing
   managed file.
7. **The statuses are not reconcile findings.** `managed-missing`, `managed-weaker` and `managed-drift` come from
   `managed verify`, `doctor` and `scan --inventory`, and carry no ids in `rules/frameworks.json`; the `--json` output has them as `status`.
8. **Auto-approve modes are not forbidden.** Only the catalog's `bypass` modes are: `acceptEdits`, `auto` and
   `approval_policy = "never"` still work, and the tag's `modes` binding and the `auto-approve` finding are what judge them.
9. **An older agent-tag refuses an allow-list that holds a digest.** The digest is an entry of kind `managed` in the owner's
   allow-list (spec section 16), and a verifier from before version 65 refuses a list with an unknown kind, as the
   specification says it must: on such a machine every artifact then counts as not allow-listed, and the registry that carries the list
   reports a problem. Upgrade the machines that pull your registry before the first `managed generate` (or use `--no-sign`).

## AI egress

`reconcile`'s network inputs ([AI egress attribution](reconcile.md#ai-egress-attribution)) join Sysmon events 3 and 22,
Defender `DeviceNetworkEvents`, ECS network and DNS events, Zeek logs and a proxy CSV with the verdicts and the
[endpoint catalog](../catalog/README.md#the-endpoint-catalog). What they do not do:

1. **The endpoint catalog is a snapshot, mostly of other people's work.** About 20 entries come from provider
   documentation (confidence `high`); the rest from the vendor sources of the agents and from the Agent Detector
   paper's catalog (arXiv 2611.12377, version 2026.11.09), and nobody here checked them against the providers
   or against live traffic. A provider that is not in it, or a new hostname of one that is, is invisible: no
   finding is made for traffic to it (only `relay-candidate` can notice, by a base-URL variable or a model API path).
   Providers move hosts and ranges; Anthropic's documented ranges changed between the paper and 2026-12-06.
2. **A device or an account stands in for a process where the log has none.** Zeek and a proxy see addresses and
   accounts. A verified agent on a device makes every unattributed process on that device invisible to them, and an
   account that runs a verified agent on any device does the same for its other traffic; those logs also cannot
   make `egress-outside-scope`. Only Sysmon, Defender and Elastic (and normalized events) name the process.
3. **A name is a DNS answer, a hint or an address range, in that order of strength.** A connection with no host name
   is named by the DNS answers of the same client in the `--dns-window` (5 minutes by default; a longer-lived
   connection, a name resolved on another host, DNS over HTTPS, a hosts file and a resolver cache that outlives the
   window are not seen), or by the documented address ranges, which only Anthropic has. Two hosts behind one CDN
   address in the same window can take each other's name. Sysmon's `DestinationHostname` is a reverse lookup hint.
4. **The join by process id and start time inherits the telemetry's gaps.** Defender's `DeviceNetworkEvents` names
   the initiating process by id and creation time, and the reconciler joins only processes it has events for: a
   connection of a process that the process telemetry never recorded is `egress-unattributed` with the reason
   `process-not-in-telemetry`, which can be a telemetry gap and not an agent. A log without start times is joined to
   the latest process with that id that started before the event.
5. **Browsers and editors are left alone, by their names.** As the LLM-egress rules do: an agent that renames its
   binary to a browser's name, or that runs inside an editor's process, is not reported. Web assistants (claude.ai,
   chatgpt.com's chat) are in the catalog, so a script or desktop app that visits them is reported; a person in a browser is not.
6. **`egress-outside-scope` is only as good as the tag's scope.** A tag with no `hosts` scope (most tags today) has no host
   to break, and an `allow` list of wildcards allows what it matches. The scope is the owner's signed list; the finding
   says the agent went elsewhere, not that it did anything wrong there. Agents that reach a model through a gateway on
   another host look outside it if the scope names the model provider and not the gateway.
7. **`relay-candidate` reads command lines and paths, not environments.** A variable set in a shell profile, a `.env` file or
   a settings file leaves nothing on a command line, and a request path needs a log that has the URL (a proxy log
   or Defender's `RemoteUrl`, which often holds only a name). Loopback relays (a local LiteLLM) and the launch's own
   gateway are left alone on purpose, so a local relay that forwards to anywhere is not reported here.
8. **Findings are per host and subject, not per request.** The events are counted, not listed; a process that talked to
   a host once and a thousand times is one finding with a count. Nothing here blocks the traffic: it reports.
9. **The readers were written from documentation and tested on synthetic exports.** Sysmon event 3 and 22 fields,
   the `DeviceNetworkEvents` columns (the `AdditionalFields` keys of the inspection action types are read as
   practitioners show them, not as Microsoft documents them), the ECS fields and Zeek's log formats were read on 2026-12-06;
   none has been run against a live Sysmon, a live tenant, an Elastic cluster or a Zeek sensor.

## Secret access and agent configuration writes

The classifier (`catalog/sensitive-paths.json`), the `secret-access` finding of the hook and the file inputs of `reconcile`
([reconcile.md](reconcile.md#secret-access-and-agent-configuration-writes)). What they do not do:

1. **The hook finding is what a command line names, not what happened.** `cat ~/.ssh/id_rsa` and `bash -c 'tar cz ~/.config/gcloud'` are found because v57's
   extraction reads their paths; a path built by a variable, a script, a glob the shell expands or a command the extraction cannot read is not
   (with `strict` in a policy rule an unreadable command counts as a match for `sensitive`). The finding says the call named a credential path, not that
   the file was opened, and an allowed read of the agent's own login is a match too.
2. **Sysmon cannot see reads.** Event 11 is logged when a file is created or overwritten, not when it is opened or appended to: a worm that edits
   an existing `settings.json` in place gives no event. Reads need Defender (`SensitiveFileRead`, which Microsoft does not document: the portal calls it
   a DLP or sensitive-file read and its coverage was not verified), osquery's `process_file_events` (needs audit flags and a file-integrity
   rule for each path, and records no start time) or `eslogger` (needs root and the Endpoint Security entitlement).
3. **The writer is judged by its image name.** An agent that runs under `node` (Claude Code installed with npm) writes as `node` and is reported when it
   writes its own settings, unless its command line is in the telemetry. git, agent-tag and the editors of the catalog are left alone by name: a
   program with one of those names is too. A git checkout that brings in a planted `.claude/settings.json` is written by git, so it is not flagged.
4. **Ancestry is only as deep as the process telemetry.** `lifecycle-ancestor` needs the package manager among the ancestors the telemetry recorded; Defender's
   table names one parent, so an install script that npm starts through a shell does not show it in the KQL rule (reconcile joins the full tree).
   A reader that is not in the process telemetry is counted as `unjoined` and makes no finding.
5. **A name says what a file is for, not what it holds.** A write to `.claude/settings.json` is reported whether it adds a hook or a comment; a credential
   class is a path pattern, and a copy of a key under another name is not one.
6. **No connector pulls file tables, OTel-imported records are not classified, the SIEM formats of action records carry no finding, and the classifier
   cannot be replaced by a flag.** Edit the JSON and rebuild.
7. **The readers were written from documentation and tested on synthetic exports** (Sysmon event 11, `DeviceFileEvents`, osquery, eslogger JSON; read on
   2026-12-06). None has run against a live Sysmon, tenant, osquery audit setup or `eslogger`, and the Sigma, KQL, EQL and osquery rules are checked
   against the catalog, the Kusto emulator and (Windows only) Sysmon with Chainsaw, not against a SIEM.

## Runners, listeners and detached daemons

v62 reads the listening sockets of agent processes, reports `exposed-listener`, `runner-untagged` and `detached-agent`, and
joins a daemon that left its launcher to its launch ([Runners](runners.md)). What it does not do:

1. **The catalog facts were read from vendor pages on 2026-12-06 and none of the runners was run.** The ports, variables,
   flags and model directories each cite their page. llama.cpp's README names port 9931 and older releases and examples use
   8080, so both are listed; the process name `gpt4all` is derived from the product name and was not observed; Jan's
   process is the desktop application's, not a server it starts. A vendor that changes a default makes the catalog wrong
   until it is updated. The tests start Go listeners under renamed test binaries, not the real runners.
2. **Sockets are a snapshot of TCP listeners.** A listener that opens and closes between two scans is missed, UDP and
   Unix sockets are not read, and a runner in a container shows as the container's port proxy on the host, not as the
   runner (the socket is in another network namespace). `watch` reads them again on every scan.
3. **Linux reads `/proc/net/tcp{,6}` and `/proc/<pid>/fd`; another account's descriptors need root.** Without root, a
   runner of another account is listed without its sockets and the scan does not say which processes it could not read; run it as root to see them all.
4. **Windows uses `GetExtendedTcpTable`; macOS uses `lsof`, not `proc_pidfdinfo`.** `lsof` ships with macOS but is a
   second program to start (20 seconds at most), shows other accounts' sockets only to root, and has a text output that
   the reader parses. If it is missing or fails the scan goes on without sockets and says so. The Windows and macOS readers
   were cross-compiled and are tested by the CI runners; they were not run on a machine with a real runner.
5. **Exposed is not reachable.** The finding says the process listens on an address that is not loopback. A host firewall,
   a private network or a bind to a link-local address can still keep every other machine out, and a runner on loopback
   behind a reverse proxy or an SSH forward is reachable and is not reported. An address that does not parse counts as
   exposed.
6. **The join of a detached daemon is attribution, not verification.** The launch id is an environment variable that
   anyone who can start a process can set, the launch log is the launcher's own record, and the launcher has exited, so
   nothing can be checked against it. The row says which launch the process is attributed to; its verdict is not
   changed by it (a daemon of a launch is `untagged` unless its own chain verifies). The join also needs the environment of the
   process: Linux reads `/proc/<pid>/environ` (the environment at its start, not later changes), macOS the arguments area
   of `sysctl kern.procargs2`, Windows the process environment block; another account's process is unreadable without
   root or administrator, and is not joined. A daemon that scrubs its environment loses its join. A daemon that
   re-execs without the variable loses it too.
7. **`detached-agent` needs a catalogued shape.** Only `codex app-server`, the Cline hub and `vibe-app-server` are known;
   another daemon is found only when its binary is in the catalog. A process counts as reparented when its parent is gone,
   is PID 1, or is a known service manager (`init`, `systemd`, `launchd`, `upstart`, `services.exe`, `wininit.exe`); an unusual
   supervisor (`supervisord`, `s6`, a container init) is not in the list, and its children keep their real parent.
8. **The `listen` binding is not checked at launch.** The socket does not exist when `run` starts the agent, so a tag with
   `listen: loopback` is checked afterwards by `scan`, `watch` and `reconcile`, and `watch --enforce=stop` acts on it only
   after the process listens. A tag without `listen` makes no claim.
9. **The rules cannot see a bind a command line does not say.** Sysmon event 3 records connections, so the Sigma rule sees only
   a wildcard address on a command line (`OLLAMA_HOST` from a unit file, `launchctl setenv` or the Windows registry shows
   nowhere); the KQL rule and the osquery query read listening sockets and match a default port of any process (reported
   with `Match` `port` or by the query: filter the ones you expect). They were not run on a live Defender tenant or osquery
   fleet; CI runs the KQL rule in the Kusto emulator on synthetic rows and the query's text against the catalog.
10. **Model directories are counted, not judged.** The inventory counts files, bytes and model files (by extension, and
    Ollama's manifests) and reports where they are; it hashes nothing, reads no file and cannot tell a model from another file
    that has its extension. A variable that moves a store (`OLLAMA_MODELS`) is read from the environment of the process that runs
    `inventory`, not from the runner's service unit, so a store that only the service knows is not found. The walk stops at
    500,000 entries.
11. **The findings are in `scan`, `watch`, `top`, the dashboard and the JSON.** The SIEM formats, the CSV and the
    fleet report carry the counts in `reconcile.json` and nothing more; there is no `listen` column in the Agents table of
    the dashboard (the agent page has it).

## AuthZEN

`authzen` in the hook and gateway policy and `agent-tag pdp serve` ([AuthZEN](authzen.md)) speak the AuthZEN Authorization API 1.0.
What they do not do:

1. **Nothing here ran against a PDP product.** The client and the server are tested against the examples of the specification
   (`api/authorization-api-1_0.md` of `openid/authzen`, read on 2026-12-06 through the GitHub API; the file last changed
   2026-09-10) and against each other. No Cedar, OPA, Topaz, Cerbos or other PDP, and no LiteLLM or Envoy as a PEP of
   `pdp serve`, was run; a PDP that reads `subject.properties` or `context` in another shape than the one on that page will
   need a policy written for it. The date of AuthZEN 1.0 Final (2026-01-11) comes from the research report, not from the OpenID
   Foundation's announcement.
2. **A subset of the API.** The evaluation endpoints and the metadata document only. No search endpoints, no signed metadata
   (`signed_metadata`), no capabilities. The PEP does not fetch the PDP's metadata: `url` is the base URL, and a PDP that serves its
   endpoints elsewhere cannot be named. A PDP is reached over TLS with an optional bearer token; there is no client certificate.
3. **The arguments of a tool call do not go to the PDP**, only the tool, its class, the MCP server and tool, and the `summary` (the
   command's first word, the file path, the web host). A PDP cannot judge `git push --force` or the second path of `cp`; the deny
   rules and the scope read the whole command locally, before the PDP is asked.
4. **The answer is as late as the PDP.** Each PreToolUse event of a hook with `cache_ttl: 0` waits for a round trip, up to `timeout`
   (2 s by default) before `on_error` decides. A cache entry is keyed on the whole request, which holds the launch id and the host:
   a cache never carries a decision across launches, and a decision outlives a revocation at the PDP by up to `cache_ttl`.
5. **The decision is the PDP's, the enforcement is the agent's hook.** The hook is a hook: an agent that can edit its own hook
   configuration, or that runs without one, is not asked about at all ([Limits](#limits), [managed settings](managed.md)). `on_error:
   allow` is a fail-open choice for the case where the PDP is down.
6. **`run` records only a refusal** (in the launch log, as for any refusal); an allowed launch, and a denial in report mode (a note on
   stderr), leave no record. The gateway does not ask about a request without a valid proof, and its ext_authz endpoint does not know
   the upstream, so it sends no `host`.
7. **`pdp serve` answers from what this account holds.** It reads the store of the account that runs it (or a token in the
   request), so a tag issued on another machine is unknown to it until its token or its registry is there; a revocation reaches it
   within `--reload` (10 s). The PEP's claims in the request (`owner`, `kind`, `purpose`) are read from the verified tag, not from the
   request, but the **resource** (the tool, the route, the host) is taken as the PEP sent it, which is the trust model of the
   specification. Anybody who can reach the listener and knows a tag id can ask what its scope allows, so a listener that is not
   loopback needs the bearer token and should have TLS.
8. **`require_approval` rules, quotas and the gateway's identity checks are not evaluated by the PDP**, and `pdp serve` keeps no
   chained log: `--log` is plain JSON lines.
9. **The Access Request and Approval Profile (Draft 1)** is not implemented; mapping it to `agent-tag approve` is the next step.

## Shared Signals

What `agent-tag ssf`, and the events `revoke` and `watch --enforce` send (v59), do not do.

1. **No stream management.** There is no SSF stream configuration API (`/ssf/streams`, status, verification
   events). Receivers are listed in `ssf.json` by hand, and a transmitter that insists on creating a stream
   through the API cannot push to agent-tag. `publish` writes the metadata file only.
2. **Poll answers at once.** `ssf serve` ignores `returnImmediately`: there is no long poll. A poller that
   waits on the connection gets an empty answer and asks again.
3. **One event per SET.** A SET that carries two events is refused (`events`), although SSF allows it, and a
   transmitter that batches events into one SET cannot be received.
4. **Keys are never fetched.** A receiver reads the key file of each transmitter you configure; there is no
   `jwks_uri` fetch. A rotated key is a new file, and a SET signed with a key that is not in the file is
   refused. `ssf serve` and `publish` serve and write the transmitter's own keys; they are not signed
   metadata (`signed_metadata` is not supported).
5. **Not run against a live provider.** The tests run the real binary and the transport with keys of the test.
   Nothing was exchanged with Microsoft Entra, Okta, Google, SailPoint or any other transmitter or
   receiver, so the claims they put in a real SET (an `iss_sub` of their own, a subject `format` agent-tag does
   not know, an `aud` array) are read from the specifications, not from observed traffic. A subject that is not
   understood matches nothing.
6. **WISE is a draft.** `credential-revoked` and `workload-disabled` follow draft 04 and may not survive it.
   They are off unless `wise` is set. `credential_type: agent-tag` is not a registered value; a receiver that
   enumerates credential types may ignore the event.
7. **A received revocation stays until you clear it.** There is no expiry: a credential revocation holds for as
   long as the file does, and `ssf clear` is a person's command. A session revocation covers only the sessions
   that started at or before the event (one second of slack), so a clock that is wrong on the transmitter, in
   either direction, covers too few or too many.
8. **A planted file is ignored, a deleted file is not noticed.** A received SET is verified again on every read,
   so an agent that writes into your store cannot make one. It can delete one, which lifts the revocation; as
   with a halt in your store ([limit 1](#emergency-halt-and-approved-calls)), only the machine policy
   directory protects against an agent that runs as you, and the SET directory is not in it.
9. **Receiving is a process you run.** `ssf receive` takes SETs in only while it runs (or in `--once` from
   cron). A SET that arrives while it does not run is lost unless the transmitter retries.
10. **The receiver's push endpoint is loopback, plain HTTP.** Terminate TLS and authenticate the transmitter in
    front of it. A push needs `--bearer` to be accepted from anything but the same machine.
11. **The browser views were checked at two widths only** (1280 and 390 pixels, light and dark); no other
    browser than Chrome was used.

## Executable docs

What the test of the quick start pages and of the CLI reference (v67, [Development](development.md#executable-docs)) does not do.

1. **Four pages, and parts of one.** Only "Try it in 60 seconds" and "Quick start" of the README,
   `getting-started.md`, `onboarding.md` and `quickstart.md` are run. The other pages
   with commands (`install.md`, `doctor.md`, `scan.md`, `report.md`, the integration pages) are not, and
   a block there can drift unnoticed.
2. **Skipped blocks are skipped.** `go install`, the `install.sh` download, `docker compose`, `agent-tag top`,
   the interactive `agent-tag init` and the installation of the completion scripts need the network, Docker,
   a terminal or the shell's own directories. A reason stands in front of each, and CI covers some of them
   elsewhere (the installer jobs, the demo lab, `TestCompletionScriptsParse`); the commands are not run as
   the page shows them.
3. **Shown output is a subsequence.** A line that the page shows and the command does not print fails; a
   line that the command prints and the page does not show does not. A page that drops a warning, or
   forgets a new output line, stays green. Placeholders hide the value of an id, a time and a path, so a
   wrong format of a time that still looks like one passes.
4. **A terminal transcript is checked by its non-interactive twin.** The step-by-step `init` in the
   onboarding page is compared with `init --yes` and the same answers; the prompts and what was typed are
   not compared.
5. **The commands run against the binary with one account.** The state is a fresh directory, nothing is
   pulled from a registry, no gateway, EDR or agent product is involved, and the stand-in for the agent
   is the test binary under the name `claude` or `sh -c "echo hello"`. A page that works only with a real agent
   is not caught.
6. **The reverse check of the CLI reference has a baseline.** The page says it lists the main flags, so the
   flags it leaves out are `e2e/testdata/cli-flags-undocumented.txt` (about a hundred). The test makes the
   list shrink or stay, never grow unnoticed; it does not say which of them a reader needs. Flags named in
   a description, and the flags of a `[scan options]` or `[run options]` row, count as documented. A
   flag that the page names in prose outside the table is not seen.
7. **A flag on the right row is not a flag with the right meaning.** The check finds a renamed or removed
   flag and a new one that is not listed, not a description that no longer matches what the flag does.
8. **The `init` transcript is not compared on Windows.** Its output names Unix paths, a file mode and the hook
   files of Linux and macOS, and Windows prints other ones (`%USERPROFILE%\.claude\settings.json`, "readable by your
   account"). The command runs there and must succeed; the shown text is compared on Linux and macOS only. Elsewhere
   the test maps the Windows profile directory and macOS's `~/Library/Application Support` to the `~/.config` the
   pages show, so the shown paths are true on Linux only, and the other two are the same page read through a
   mapping.

## Code scanning and the Best Practices evidence (v70)

What the fixes of the first CodeQL findings (v70, [Code quality](quality.md#codeql)) and the evidence page ([OpenSSF Best Practices](openssf-best-practices.md)) do not do.

1. **An alert closes when CodeQL says so.** On the pull request's ref CodeQL reported no alert at all after
   the fixes (the code scanning API, 2026-12-06); the alerts of `main` close with the first CodeQL run on
   `main` after the merge, which was not seen when this was written. The three `go/clear-text-logging`
   alerts are closed by what CodeQL's model accepts today: a read of a request field it cannot tie to a
   constant name is a source, and the encoder is a barrier. A later query pack may model it differently;
   the gate then goes red, and a finding that is a false positive is dismissed in the GitHub UI by the
   owner, with a reason. This repository cannot do that.
2. **The gate is a red job, not a merge block.** The `analyze` job of `codeql.yml` fails on an open high or
   critical CodeQL alert of the analyzed ref. Nothing stops a merge on a red job until a branch ruleset
   requires the check or the `code_scanning` rule (a repository setting that only the owner sets). The
   step is skipped on a pull request from a fork (no upload, a read-only token), reads only CodeQL alerts
   (not Scorecard's, not the medium and low ones), and counts only alerts that have a security severity.
   A new CodeQL query can turn `main` red without a commit.
3. **The session id is escaped, and a few ids change.** The gateway logs `%XX` for a space, a control
   character, a byte outside printable ASCII and `%`, so the `session_id` of a request whose id has such
   a byte no longer equals the raw id that another source (an OpenTelemetry event, the action log of the
   hook) reports, and the reconciler's join on it does not match. A UUID, a ULID and the like (letters,
   digits, `-`, `_`, `.`, `:`) are unchanged. A session field whose name contains `token`, `secret`,
   `password`, `credential`, `signature`, `cookie`, `api-key` or `agent-tag` is refused at start, even
   when the field holds no credential (a name such as `x-token-count` cannot be used). The `detail` of a
   verification, which can quote what the client sent, is logged cut at 1024 bytes, with a control
   character or a byte that is not UTF-8 written as `%XX`; the refusal message the client gets keeps the
   whole detail. The same alerts reached the log through it.
4. **A process id above 2^31-1 is refused.** The Defender reader errors on a `ProcessId` outside 0 to
   2147483647 and names the column. Windows process ids are 32-bit unsigned numbers in principle; none that
   large has been seen, and the other readers are not changed by v70 (only the one CodeQL flagged).
5. **The evidence page is a self-assessment.** The project is not registered for the badge, and registering
   is the owner's act. The page was written against the criteria as read on 2026-12-06 and says which
   answers a person must give (`know_secure_design`, `know_common_errors`) and which hold only today
   (`report_responses`: no report has been filed). The test of the page checks that every criterion has a
   row with a link, and the link check that the links resolve; neither checks that the page is true.
6. **`SECURITY-INSIGHTS.yml` was validated by hand.** `cue vet` against the 2.2.0 schema passed on the day
   it was written (and failed on a copy with a required member removed); CI checks the shape of the file
   with a test, not the schema, because the module has no YAML parser and CI does not run `cue`. The tools'
   `results` are empty: there is no attestation of a scan to point at. Nothing reads the file yet.
7. **The pinned Python tool is installed on Linux only.** `scripts/validate-integrations.sh` runs in the
   Linux job. Its `scripts/requirements/check-jsonschema.txt` was resolved for Python 3.11 and later on
   all platforms (`uv pip compile --universal`), and installs through `uv` or `python3 -m venv`; where
   neither works the script skips the schema check, and in CI it fails. A `check-jsonschema` already on
   the `PATH` is used as it is, unpinned.

## Fuzzing

What the fuzz targets of v71 ([Code quality](quality.md#fuzzing)) do not do.

1. **Minutes, not days.** Each target ran 60 seconds locally and runs 15 seconds on a pull request and 5 minutes
   a week in CI. That finds the shallow defects (three, in the first minutes); a parser with deeper state may need
   hours, and no corpus is kept between runs, so each run starts from the seeds.
2. **No continuous fuzzing service.** OSS-Fuzz and ClusterFuzzLite are not enrolled (a repository decision for
   the owner). Nobody is told of a crash except through the failed `fuzz` run and its `fuzz-crashers` artifact.
3. **The Go API, not the program.** A target calls the reader or verifier, not the `agent-tag` binary, so the
   flag parsing, file opening and exit codes around it are not fuzzed. A reader that takes an `io.Reader` is
   not tested for "never writes" at all (it cannot, by construction); the targets that take a directory check
   that its tree is the same afterwards, which does not see a write somewhere else.
4. **"Never verified" is checked against what the fuzzer can make.** The fuzzer holds no private key, so it
   cannot produce a signature a trusted key made; it cannot show that a verifier is right about one, only that
   it never says yes to one that is not. The second implementation of the rule in a target is written by the
   same people as the first.
5. **Some inputs are skipped on purpose.** `FuzzCollect` skips configuration files that name `/proc`, `/sys` or
   `/dev`, because the reader hashes the regular files a command names and hashing a pseudo file is not what is
   under test. `FuzzReconcile` and the inventory targets bound their input (64 KiB to 256 KiB), so a pathological
   input that needs more is not tried.
6. **Not fuzzed:** the gateway's request path and the dashboard handlers (v71 covers its log summary), `git.Read`
   (it runs `git`; its parser is fuzzed instead), the skills directory walk beyond one `SKILL.md`, the CLI argument
   parsers and the managed-settings files of `managed`.
7. **`approval.Lookup` with an empty token and a digest shorter than 16 characters panics** in `tag.RequestID`.
   Every caller passes a 64-character digest the program computed, so the target asks for no other; the function
   still trusts its caller.

## Examples and the quickstart (v72)

1. **Stand-ins, not the products.** The examples run a small program called `claude` or `codex` (`examples/sample-agent`) and call the
   hooks of example 6 by hand with a tool call in the JSON shape the vendor documents. A real Claude Code was not driven through them: whether
   it runs the hooks `integrate --audit` writes, passes the input as shown and honours exit status 2 is what [Attach](attach.md) and the
   [limits above](#emergency-halt-and-approved-calls) say, and has not been tested live.
2. **POSIX only.** The scripts need `sh`, `ps` and `kill`; on Windows use WSL. Example 5 reads the process table with `ps -o pid= -o ppid= -A`,
   which Linux and macOS accept. `TestExamples` skips on Windows.
3. **Time, not a measurement.** "Under 90 seconds" is a limit that the test enforces on a loaded CI runner; the scripts take five to ten
   seconds on a laptop, most of it building the helpers. The enforcement examples wait for a one-second watch interval and a two-second
   grace period.
4. **Example 5 is the single-machine path.** The owner and the watcher share one store, so the revocation reaches the watcher at once. On
   separate machines `publish` and `pull` carry it, and the watcher acts at its next scan after the pull ([Registry](registry.md)).
5. **Example 6 keeps the approver key in the agent's reach.** One account holds the owner key, the approver key and the agent, so the example
   shows the flow and not the separation that makes it a control: [Approvals](approvals.md#what-it-is-not) says where the key has to live.
6. **Example 7's "attack" is files.** The planted hook and server are shell scripts that nothing runs. The inventory hashes what the files
   say; it does not show what a program does, and a server that is only reachable by URL is not covered by a hash of its content.
7. **The quickstart's output is matched, not byte-compared.** Ids, times, process ids and the host are placeholders and extra lines are
   allowed ([Executable docs](development.md#executable-docs)); the page is as good as that comparison. It needs Go to install, or a release
   installer, and neither is run by the test (the network).
## CI speed and hygiene

What the CI changes of v68 ([Development](development.md#ci)) do not do. Numbers are medians of ten
runs of the whole workflow, December 2026, measured in the same hours (the runners are 10-15 % slower
or faster from one hour to the next, so a run of last week is not a baseline).

1. **The runner-seconds target was missed.** Before: 2207 runner-seconds and 324 s of wall time (six
   re-runs of a run of `main`); after: 1816 and 300 s (ten runs of the pull request): 18 % fewer
   runner-seconds, 7 % less wall time. The aim was 30 %. What is left is mostly the test jobs: the `e2e`
   package runs its 133 tests one after the other and takes 150 s on Linux, 150 s on Windows and 240 s
   on macOS, about 30 % of all runner-seconds. Running them in parallel is a change of the tests, not
   of CI, and was not made here.
2. **A documentation-only change skips the matrix, so it trusts the file list.** Only Markdown (not
   `CHANGELOG.md`, not under `testdata/`), screenshots in `docs/img` and `docs/assets`, `LICENSE` and the
   issue forms count. The tests that read Markdown are found by a search for `.md` in the test sources
   (`git grep`); a test that finds its page some other way (a glob, a variable) is not run for such a
   change until a code change runs everything.
3. **Windows and macOS do not run for a documentation change.** A page that reads differently there
   (the executable docs run on Windows too) is caught by the next change of code, not by that one.
4. **Jobs with a matrix still start a runner** (a Linux one, a few seconds) when they skip, because
   a job-level skip would leave the names of the required checks unsatisfiable. The skipped steps
   show as green.
5. **A merge queue is not exercised.** `merge_group` is a trigger of `ci.yml` and `lint.yml` and the
   `changes` job has a branch for it, but no merge queue exists, so that path has never run. Required
   checks and the queue are the owner's call.
6. **The race detector covers unit tests only.** The end-to-end tests drive a binary built without
   `-race`. The job found no race in the code of this version.
7. **The release candidate is a single point.** If it fails, `install.ps1`, the Linux packages and
   the gateway image do not run (their checks show as skipped, which counts as success); the red check
   is the candidate's. `reproducible` builds A and B itself, on a runner of its own, so that it does
   not wait for the candidate, and `same-bytes` compares A with the candidate by their hashes: if
   either build fails, that comparison is skipped and the red check is the build's.
8. **Timeouts come from ten runs.** Two to three times the slowest of them, at least five minutes. A
   slow day or a new job that takes longer fails a job that is healthy; the number is in the workflow,
   one line to change.
9. **Cancelling superseded runs cancels a run you may have wanted.** Push again or re-run it.
10. **Measured and not changed:** the cost of Windows and macOS minutes on a private repository (they
    bill at a multiple; the repository is public). The installer test for Windows had a wait of two
    minutes in each of its two jobs (the server of the test was stopped with `Stop-Job`, which waits
    for a blocked listener); that is fixed. Queue time and the build cache were changed later (a cache
    per job, the tests in slices, fewer jobs; [Development](development.md#ci)).
11. **A pull request may not run the macOS tests.** It runs them only when a changed file can behave
    differently on macOS (`scripts/ci-changes.sh`, a generous list of paths and Go files that mention
    darwin or unix). A change outside that list that still breaks macOS, through a shared package that
    reads the platform some other way, passes its pull request and fails on `main` in the run of the
    merge, or in the weekly run. GitHub's shortage of macOS runners (a five-minute wait for one in
    December 2026, and a job cancelled after fifteen minutes when none came) is why.

## EDR detection lab (v73)

What the [EDR lab](demo-lab.md#edr-detection-lab-elastic) (`deploy/demo/compose.edr.yaml`) does not show.

1. **The sensor is a shell script, not an EDR.** `deploy/demo/edr/endpoint.sh` reads `/proc` and writes
   documents that have the field names of Elastic Defend's process events. Elastic Defend, the Elastic Agent and
   Fleet are not in the lab, so nothing of how Defend records a process (its timing, its event ordering, a
   process that exits before its start event is written, hashes it does not compute) is exercised. The
   [Elastic connector](connectors/elastic.md#limits) is the same code as in a deployment.
2. **The DNS events are made up.** The script writes one `lookup_requested` event per agent for the model API
   host of its catalog entry; no name is resolved and the container has no route out. Elastic Defend records
   DNS events with a process on Linux only from 9.3 ([install notes](../rules/elastic/install.txt)), which the
   lab does not test.
3. **No Kibana, so no alert.** The rule `agent-tag-llm-egress-verdicts` is not imported or scheduled: its ES|QL text
   is read out of `rules/elastic/llm-egress.ndjson` and run once, over every DNS event, with two columns
   added. The Kibana import of that file is still not tested against a live tenant.
4. **Plain indices, not data streams.** Elastic Defend writes data streams (`logs-endpoint.events.process-default`);
   the lab writes `logs-endpoint.events.process-lab` through a priority 500 index template, because an index
   cannot take a name that the built-in `logs-*-*` data stream template claims otherwise. Mappings are the ECS
   fields the reader uses, not the full Defend mapping.
5. **One forgery, one host.** The impostor is the plainest one: a launcher whose image is not a build the owner
   vouches for (`launcher-not-genuine`, attack A of [Reconcile](reconcile.md#verdicts)). A copy of the genuine
   launcher with a stolen tag id and a wrong binding, a revoked or expired tag, another owner's tag and a
   receipt chain are not in it; the tests of `reconcile` cover them on fixtures. The host name, the account
   and the process ids are those of one container.
6. **Throwaway and not hardened as a deployment.** Security is on and the password is in
   `compose.edr.yaml` (`agent-tag-lab-password`), TLS is off, the one node has a 768 MB heap and a 2 GB limit,
   and the lab joins Elasticsearch's network namespace so that the connector's plain-http-on-loopback rule
   holds. A deployment uses TLS and an API key per [Elastic connectors](connectors/elastic.md#configuration).
7. **Built from the network.** The lab image installs `curl` and `jq` from Alpine's package repository when it
   is built, and pulls Elasticsearch 9.5.7 by tag and digest; with no network the lab does not start. It was
   run with Compose v2 on Linux in CI and not on macOS or Windows (Docker Desktop), and the Elastic image
   needs 2 GB of memory the Docker Desktop VM may not give.


## Documentation site (v74)

What the site built from these pages ([Development](development.md#documentation-site)) does not do.

1. **Not published.** CI builds it and uploads a folder (the `documentation-site` artifact of the `docs` workflow,
   kept 14 days); there is no address, no GitHub Pages and no repository homepage. That is the owner's decision.
2. **GitHub is the reference, the site is a reading copy.** The pages are written for GitHub's Markdown and the
   generator reads Python-Markdown. The stage adjusts what differs today (nested lists, a list after a paragraph, a
   `\|` in a code span of a table); a page that uses a GitHub feature the generator does not have (alerts such as
   `> [!NOTE]`, task lists, footnotes, `<details>` with Markdown inside) would render differently, and only the
   link, anchor and search checks would notice a broken one, not a changed look. The README is not in the site:
   its HTML and badges load from the network.
3. **A young generator.** Zensical is 0.1.5 and marked Beta on PyPI; it has no hooks and its configuration may
   change before 1.0. The version is pinned by hash, so a change comes as a pull request and not by surprise.
   Replacing it touches `scripts/docsite/config.go` and `scripts/requirements/`, not the pages.
4. **Search is the generator's.** It is a client-side index of the headings and text of every page (2 MB), without
   typo tolerance or tuning. From a folder it needs a 1.4 KB shim, vendored in `scripts/docsite/` because the
   generator would fetch it from unpkg.com; its version and hash are in `stage.go` and only a reader of that file
   would notice it going stale. It was tried in headless Chrome only, not Firefox or Safari.
5. **Some links leave the site.** A link to a source file, a directory, the README, test data or an asciinema
   recording goes to GitHub on `main` (not to the commit that was built), so it needs the network and may show a
   newer file than the page was written for. A page outside `docs/` is in the site only when a page of `docs/` links
   to it, and its own links to other such pages go to GitHub. Images are copied only when a page shows them.
6. **The check reads HTML with regular expressions and runs no JavaScript.** It proves that a link, anchor, image,
   script and search entry resolve and that nothing is loaded from the network; it does not prove that the search
   returns the right page, that the layout is right, or that a web link is alive. The layout was looked at by hand
   at 1280 and 390 pixels in light and dark.
7. **Manual pages are a conversion.** The converter knows the dozen roff macros `agent-tag man` writes and fails on
   any other, so a new macro stops the build. The result is not what `man` shows: no pager, no `SEE ALSO`
   cross-references beyond links to the pages of this program, and flags in a definition list.
8. **No versions.** The site is the checked-out commit. A reader of a site built from `main` sees commands that
   `v0.35.0` does not have, the same as on GitHub; there is no version switcher.
9. **The look is the generator's own.** No logo, favicon, custom colours or CSS; the navigation shows the sections of
   `docs/README.md` and nothing else, so a page missing from that index shows up under "Also in the repository".

## Linux packages and archives (v75)

What the archives and the `.deb` and `.rpm` packages of a release ([Install](install.md#linux-packages-and-archives)) do not do.

1. **No release has carried them yet.** The workflow builds, verifies and rehearses them in a dry run, and CI installs them in containers,
   but the newest release (`v0.35.0`) has none, and the first release that publishes them is cut by the owner. The `Since` column says `main`.
2. **They are files to download, not a repository.** No apt or yum repository exists, so `apt upgrade` and `dnf upgrade` never find a new
   version, and `apt install agent-tag` does not work. A repository would need a hosting place and a signing key kept by a person; both are
   the owner's decision.
3. **No GPG signature.** The packages are unsigned in the sense of the package managers, which therefore check nothing (`dnf` does not check a
   local file by default; `apt` installs a local `.deb` without any signature). Their integrity rests on `SHA256SUMS`, its Sigstore signature
   and the build provenance ([Releasing](releasing.md#verify-a-release)), which the package managers do not read.
4. **Built by nfpm, not by the distributions' tools.** The packages are not run through `lintian` or `rpmlint`, they have no Debian
   changelog (`/usr/share/doc/agent-tag/changelog.gz`) and no source package or spec file, so they could not enter Debian or Fedora as
   they are; the man pages of the RPM are not marked as documentation. They are as good as the install tests show: files in the right
   places, a clean removal, the package manager's own verification.
5. **Four distributions are tested.** Debian 13, Ubuntu 24.04, Fedora 45 and Rocky Linux 9 (amd64; Debian and Fedora also on arm64), the
   images pinned by digest. Debian 12, Ubuntu 22.04, RHEL 8, openSUSE, Arch and Alpine are not: the binary is static and the payload is
   gzip, which old `dpkg` and `rpm` read, but that is expected and not tested. There is no `.apk`, no `.pkg.tar.zst`, and no 32-bit or
   other architecture than amd64 and arm64.
6. **Building needs the network once.** `--packages` installs nfpm at a pinned version with `go install`; a machine without a route to the
   module proxy sets `NFPM` to a binary of that version. Reproducibility is promised for that nfpm, that Go toolchain and Linux build
   machines; a new nfpm may change the bytes, which is why the version is pinned and bumped in a pull request of its own.
7. **The completions are written by the build machine's own build of the sources**, not by the binary of each target (it may be another
   architecture and cannot run there). The text does not depend on the architecture, and the install test compares the installed completions
   with what the installed binary writes, but only on the architectures CI runs.
8. **The macOS archives hold an unsigned, not notarized binary.** Gatekeeper may quarantine a browser download; `install.sh` and `tar`
   from a terminal do not set that flag. The Windows `.zip` has no installer and no Authenticode signature.
9. **Removing a package keeps the user's data.** Keys, tags, registries and logs are in the user's own state directory and are not the
   package's: `apt purge` and `dnf remove` leave them, as they should.
10. **The `.rpm` names a build host that is not the build machine.** nfpm writes the machine's host name into the package unless it
    is told one, which made two builds on two CI runners differ (found in v80's pull request, which the reproducible-build job
    refused). `packaging/nfpm/nfpm.yaml.in` now says `agent-tag-release`, so `rpm -qi` shows that and not where it was built.

## One verdict language (v78)

What the shared table of colours and glyphs ([the dashboard](dashboard.md#the-verdict-language)) does not do.

1. **The report has four verdict groups, the others five.** The report groups agents by the reconciler's verdict word, so an agent of your own key
   is a *Verified* agent with a green `✓ mine` chip; the dashboard and `top` show it as its own class. Splitting the report's totals, bars and JSON
   would change its schema and is not done.
2. **The glyph of the report comes from CSS.** `content: "×" / ""` is the CSS Generated Content syntax with alternative text: Chrome 77, Firefox
   128 and Safari 17.4 support it (MDN baseline "newly available", 2024-07; checked 2026-12-06). A browser that does not understand the slash drops
   that line and keeps the plain `content: "×"` before it; screen readers differ in whether they announce either, which is why the word always stands
   beside the glyph and the glyph is never the only signal. A report opened as text, or converted to Markdown or JSON, has no glyphs.
3. **The dashboard's glyphs are drawn, not generated.** They are SVG line icons (`x`, `bang`, `diamond`, `ring`, `check` in `core.js`); a test
   compares their names and the labels to the table, so a change of a glyph in the table fails until the icon is changed by hand.
4. **`top` draws `▚` for invalid claims in the fleet bar**, a character of the Unicode "Block Elements" range that most terminal fonts have and some
   (a few bitmap and CJK fonts) draw as a box or at double width. `--charset ascii` uses `x`. The fleet bar was not looked at in the Windows console
   host or in macOS Terminal.
5. **Three colours of `top` are not the web's.** In the 16-colour `ansi` theme other owner is magenta and verified cyan, because the palette has no
   violet or teal; the terminal's own palette decides the exact shade. The 256-colour themes use the closest cube colours (checked by eye in the
   dark and light themes, not by a contrast calculation, which the terminal's own background makes impossible for `ansi`).
6. **The state and severity tokens have no page yet.** `--state-*` and `--sev-*` are generated into the dashboard's CSS (and `--sev-*` into the
   report's), and nothing reads them: the Approvals page, the timeline and the finding rows keep their own colours until v80.
7. **Old screenshots.** `docs/img/top/*.png`, `docs/assets` and the report screenshots in `docs/img` were taken before this change; the text
   screens of `top.md` and `top-demo.cast` were regenerated and a test keeps them equal to the golden files, the images were not.
8. **Print preview.** The report's print scheme reuses the light tokens; v83 checked it with Chrome's `--print-to-pdf` (see [Report polish](#report-polish-v83)).

## Plain words and components (v79)

What the shared vocabulary and the filter bar do not do.

1. **A code you type is still a code.** Search boxes match the code as well as the words (`launcher-not-genuine` finds the row), the JSON,
   the JSON of every command, the notes under `top --once` and the logs keep the codes. Only the screens (dashboard, report, `top`) say words.
2. **The test looks for codes with a hyphen or a colon.** A one-word code (`expired`, `revoked`, `untagged`) is an ordinary word and may stand in
   a page; `auto-approve` is a finding code and also a flag a sentence names, and is left out of the scan. A code that is a plain word on a
   page where the word is wrong would not be found.
3. **A code not in the table is humanised.** `device-not-listed` reads "Device not listed" until someone adds a row; the test for the table catches
   codes in the code, not codes in data written by a newer version.
4. **The filter bar's selects have no type-ahead list.** A select with hundreds of owners is a long native list; the search box is the way to find one.
5. **Chart bins come from the data you have loaded.** The Launch log and Overview charts choose their bin from the span of the loaded
   records: a log with one record a month ago and a burst now has thin bars at the burst and a lot of empty space before it. The checks ran on
   data of minutes and a few days; the choice for a span of months is a table of sizes (1 s to 1 day), not looked at in a browser.
6. **The Overview's approvals card is a summary.** It shows three requests and a count of the rest; the Approvals page has the commands and
   the history. A request that was approved is on the Approvals page only.
7. **`top` at 64 columns.** With the longer tab names the header drops the device name at 100 columns and the posture words at 64 (a
   v82 item); the tab labels fall back to "Log" and "Activity" first.
8. **Old addresses are aliases, not redirects.** `#/log` opens the Launch log and keeps `#/log` in the address bar.

## `top` on small terminals (v82)

What the reworked small-terminal layout of [`top`](top.md#small-terminals) does not do.

1. **Only the Agents tab chooses columns by what matters.** The Log, Activity, Pending and gateway tables use the older rule (every column has a
   minimum and a few go in a fixed order); at 60 columns they may still cut a name that the Agents tab would keep. The gateway finding rows are
   lined up under the headers; their text is cut at the edge as before.
2. **The help is ranked by hand.** The rank of each key is a number in `view_detail.go`; a new key needs one.
   On a very short screen (6 to 9 rows) the box lists only the keys that move, open, filter and search, and `q`, and counts the rest.
3. **The tabs lose their names below about 90 columns.** The active tab keeps its name, the others show their digit (and the Approvals count). The names
   are in the help and in the footer's `Tab` hint; a person who has not read them has to press `?` once.
4. **The device name goes first.** At 100 columns the title bar shows no device name when the posture and the long tab names take the room; the
   machine's name is in the plain table and the detail pane's `process` line, not in a narrow title bar.
5. **A name of 14 columns is the limit.** A longer agent name is cut with `…` at 80 columns, as before; widening the column would push out the
   owner. The full name is in the detail pane and `/` still searches it.
6. **Selection on a terminal with no reverse video.** `TERM=dumb` and `NO_COLOR` use the `mono` theme, where the selected row is reverse video as
   it was; only terminals that ignore SGR 7 would show no highlight (the `▶` marker still shows).
7. **Not checked outside Linux.** The pseudo-terminal test runs on Linux; the Windows console host and macOS Terminal were not looked at for the
   new layouts (the golden files are the same on all three systems in CI, which checks the layout, not how a console draws it).

## Report polish (v83)

What the dark, phone, privacy and print changes of [the report](report.md) do not do.

1. **Two drawings per timeline.** The wide and the narrow drawing are both in the file (about 2.5 KB more per agent, at most six agents); the style
   sheet shows one. A tablet between 391 and 720 pixels gets the narrow drawing at up to 340 pixels wide, not the wide one at a scale where its
   text would be under 10 px. The text size was measured in Chrome at 320, 390 and 1,280 pixels (10.4 px at 320 before the drawing was cut to 250 units, 11.2 px after),
   not in Safari or Firefox.
2. **A label that fits nowhere is the count alone.** `123 calls, 5 refused, 4 failed` becomes `123 calls` with the whole text as its tooltip; the
   refused and the failed are still the hatched block at the end of the bar and the sentence under the drawing. The width of a label is an
   estimate (7 units a character for 12 px text), a little more than the real width, not a measurement of the font the reader has.
3. **Two bars have black label text in the light scheme.** White on the light untagged and let-through fills reaches 3.99:1 and 4.40:1, under 4.5:1,
   so the summary bar's untagged count, the gateway bar's label and the untagged legend swatch use `--on-bar-dk` (black). The fills themselves are
   the shared tokens of v78 and are not changed here; a person who wants white on every bar needs a darker fill in `internal/ui/tokens.go`.
4. **File names, not paths, are hidden; nothing else is.** The HTML and Markdown reports show an input by its base name and rewrite any absolute
   path in an input problem (`hidePaths`). A path inside the telemetry itself (the executable path of a process, a file a tool call touched) is
   data of the report, not the name of an input, and is shown as it was recorded. Two inputs of the same name in different directories look the same in
   the Inputs table; the JSON has both paths.
5. **The JSON still has the paths.** `sources[].name`, `compared` and the input problems of the JSON report are as given, so that a pipeline can tell
   two files of one name apart. Do not send the JSON where the HTML would do.
6. **The refusal entry does not say who.** "N model API requests refused by the gateway" is one entry in What to do for all refusals; it points to the
   Model API traffic section (owner and verdict counts) and does not name the owner in its title. The gateway's reason for each refusal is in the gateway
   log and the dashboard, not in the report.
7. **Print was checked in Chrome only.** `--print-to-pdf` of the report of a synthetic fleet and of the golden report (A4/Letter default page, 72
   blocks, 0 cut); a marker at the start and end of each block showed on which page it landed. Firefox and Safari were not tried, and a very tall block
   (one card taller than a page) is cut wherever it must be.
8. **Host names stay whole only on a window of 721 pixels or more.** On a phone a long host name may still break at a hyphen, because a line of 300
   pixels cannot hold it.

## Quick wins (QW1-QW3)

What the log chain check of `doctor`, the gzip input and the circuit breaker of `--enforce=stop` do not do.

1. **`doctor` does not find a gateway log.** The gateway writes where `--log` says, so a gateway log is checked only when it is named with
   `doctor --gateway-log <file>`. A gateway that logs to standard output has no chain file to check. The check reads the whole log (every rotated
   file) on every run, which on a log of a few hundred megabytes takes seconds; it is not run by `top` or the dashboard.
2. **A checkpoint's age is a fact, not a verdict.** `doctor` says how old the last checkpoint is and warns only when records come after it. A
   gateway that was stopped a week ago has an old checkpoint that covers everything, and passes. Whoever holds the signing key can rewrite the log
   and sign it again; the check says what `audit verify` says about the chain and no more ([Tamper-evident logs](audit.md#tamper-evident-logs)).
3. **A log written before the chain is a pass.** Records without `seq` and `prev` are "unchained", as in `audit verify`, which is not an error.
4. **gzip only.** `.zst`, `.br`, `.bz2`, `.xz` and `.zip` are not read. Gzip is told by its first two bytes, not by the name: a plain text file
   that happens to start with them is read as gzip and fails. The fleet directory takes `.gz` files whose name before it is `.json`, `.jsonl`,
   `.ndjson` or `.log`, up to 64 MiB once decompressed; `report`, `scan`, `top --action-log`, `dashboard --report` and `--gateway-log` read plain files
   only, as before.
5. **Several gzip members are one file, a cut-off stream is an error.** A truncated `.json.gz` in a fleet directory is named in the problems of the
   Fleet page and skipped; `reconcile` stops with the error for that input.
6. **The gateway still asks the upstream for an uncompressed body.** It removes `Accept-Encoding` on requests a token budget applies to, so only an
   upstream that compresses anyway (a proxy in front of it) sends gzip or deflate. A response in `br` or `zstd`, or a list of encodings, is counted
   `unknown` as before. A JSON body that decompresses to more than 8 MiB, and a stream to more than 64 MiB, are counted `unknown`; the gateway passes the
   compressed bytes on in every case and spends the CPU of decoding a copy.
7. **The breaker counts agents, not minutes.** `--max-stops` is a limit per pass, so a watch with `--interval 10s` and the default of 10 ends at most
   60 agents a minute, not 10 in all: it slows a mass stop down enough to read the `enforce-suspended` record, it does not end it. The clock guard
   needs three agents and more than half of the verified agents to expire in one pass: two agents whose tags were issued together and expire together
   are stopped (that is the enforcer working), and so are agents when the clock jumped and fewer than half of the tags are past their expiry. Seven of
   ten agents on a real, simultaneous expiry are held until their tags are renewed or `--no-clock-guard` is given. Neither check compares the clock with
   a time source: `doctor` still only checks it against what the machine recorded.
8. **Findings of a halt are exempt, others are not.** The breaker also holds back revoked agents and the agents an SSF event revokes; it never holds
   back an emergency halt. A real, large revocation (50 agents of a retired project) needs `--max-stops 0` or a few passes.
9. **The `enforce-suspended` record is in the launch log, the alerts and the output of `watch` and `enforce` only.** It is not an event of the SIEM
   formats (`audit export`, `forward`), a row of `top` or the dashboard, and `rules/` has no rule for it. A person who reads those sees the agents
   that were not stopped as agents on a lapsed tag that nobody acted on.
