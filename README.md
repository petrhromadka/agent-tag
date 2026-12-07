<h1 align="center">agent-tag</h1>

<p align="center"><b>Mark the AI agents you run with a signed owner tag that your EDR can see,<br>and make the agents that run without one stand out.</b></p>

<p align="center">
  <a href="https://github.com/petrhromadka/agent-tag/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/petrhromadka/agent-tag/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://pkg.go.dev/github.com/petrhromadka/agent-tag"><img alt="Go reference" src="https://pkg.go.dev/badge/github.com/petrhromadka/agent-tag.svg"></a>
  <a href="https://goreportcard.com/report/github.com/petrhromadka/agent-tag"><img alt="Go Report Card" src="https://goreportcard.com/badge/github.com/petrhromadka/agent-tag"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/petrhromadka/agent-tag"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/petrhromadka/agent-tag/badge"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/github/license/petrhromadka/agent-tag"></a>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/petrhromadka/agent-tag"></a>
  <img alt="Platforms: Linux, macOS, Windows" src="https://img.shields.io/badge/platforms-linux%20%7C%20macos%20%7C%20windows-blue">
  <a href="docs/README.md"><img alt="Documentation" src="https://img.shields.io/badge/docs-index-informational"></a>
</p>

<p align="center">
  <img src="docs/assets/top.gif" alt="agent-tag top: six agents on a machine and their verdicts: two under the owner's tags, one under another trusted owner's tag, one claiming a tag from a launcher that is not an agent-tag build, two that nobody launched" width="860">
  <br><sub><code>agent-tag top</code> on a sample fleet. <a href="docs/recordings.md">How the recordings are made</a>, <a href="#see-it">more of them</a>.</sub>
</p>

An agent tag is a small Ed25519-signed statement: *this agent belongs to this owner, for this
purpose, until this date*, and optionally *only on these hosts, as these accounts, from this
executable*. The `agent-tag` CLI issues tags, launches any agent command under one in a way endpoint
tools record, and later checks what the EDR recorded against the tags. It is a single static Go
binary for Linux, macOS and Windows that depends only on the standard library,
`golang.org/x/sys` and `golang.org/x/term`.

## Try it in 60 seconds

You need [Go 1.26 or newer](https://go.dev/dl/) to build from source, as below; the
[v0.35.0 release](https://github.com/petrhromadka/agent-tag/releases/tag/v0.35.0) has binaries and
installers that need no Go (see [Install, verify and rebuild](docs/install.md)). The same commands
work on Linux, macOS and Windows.

<!-- doctest: run fresh skip=go,top -->
```sh
go install github.com/petrhromadka/agent-tag/cmd/agent-tag@latest
agent-tag init --owner "Platform team" --yes     # an owner key, trust and a first tag, in one command
agent-tag run --tag <the id init printed> -- claude    # any agent command works
agent-tag top                                    # from another terminal: every agent and its verdict
```

`go install` puts the binary in `$(go env GOPATH)/bin`; add that directory to your `PATH` if
`agent-tag` is not found. Without an agent installed, `-- sh -c "echo hello"` (Linux and macOS) or
`-- cmd /c echo hello` (Windows) works as the command. [Quick start](#quick-start) below does the
same step by step.

`@latest` installs the latest release, `v0.35.0`. Most of what the [capability
table](#what-agent-tag-can-do) lists after it (the **Since** column says which) is on `main` only
until the next release; to try it, install `main` instead:

<!-- doctest: skip builds main from the Go module proxy, needs the network -->
```sh
go install github.com/petrhromadka/agent-tag/cmd/agent-tag@main
```

Prefer to look first? The [five-minute quickstart](docs/quickstart.md) shows every command with its
output. From a checkout, [`examples/`](examples/README.md) has seven scenarios that run in a minute
each (tag a session, verify and scan, reconcile sample EDR telemetry, the gateway with a fake model
API, a revocation that ends a running agent, a human approval of a held tool call, drift of an
agent's configuration), and the [demo lab](docs/demo-lab.md) starts the gateway, a fake model endpoint and a
sample agent in containers with one command:

<!-- doctest: skip needs Docker; CI builds and runs the demo lab in its own job -->
```sh
docker compose -f deploy/demo/compose.yaml up --build
```

## The problem

AI coding agents (Claude Code, Codex, Gemini CLI, Copilot CLI, Cursor, your own) run on endpoints as
ordinary processes with your account's rights. An EDR sees a `node` or `python` process, not whose
agent it is or what it is for, and an agent nobody sanctioned looks just like one you did. A label
you can read on a command line does not help much either: an EDR cannot check a signature, so
anyone can type a tag id.

agent-tag closes that gap in two steps. The **launcher** checks the signed tag *before* it starts the
agent and leaves traces every EDR records. The **verifier** later joins what the EDR recorded with the
signed tags, offline, and says per agent process whether it is verifiably yours.

## How it works

```mermaid
flowchart TB
    K["<b>1. Issue</b><br/>keygen, issue: a signed tag"]
    R[("registry<br/>tags + revocations")]
    L["<b>2. Launch</b><br/>run, wrap, attach<br/>verify the tag, then<br/>start or tag the agent"]
    A["AI agent"]
    EDR[("EDR telemetry")]
    GW["sidecar, then gateway<br/>(run --proxy)"]
    RC["<b>3. Verify</b><br/>reconcile, offline"]
    S["scan, watch<br/>(no EDR needed)"]
    V["verified, other-owner,<br/>claim-invalid, untagged<br/>for your EDR, SIEM, reports"]

    K -- publish --> R
    K --> L
    R -- pull --> L
    L --> A
    L -. "command line, parent process,<br/>marker file, launch log" .-> EDR
    A -- "model API requests,<br/>signed (RFC 9421)" --> GW
    GW -- "gateway log" --> RC
    EDR -- "export or connector" --> RC
    R --> RC
    RC --> V
    S -- "same verdicts" --> V
```

1. **Issue.** You create an owner key and sign a tag for each agent, with optional bindings.
2. **Launch.** `run`, `wrap` or `attach` verify the tag, then start (or tag) the agent. The tag id
   lands on the launcher's command line, the launcher is the agent's parent, and a marker file and a
   launch log record the launch.
3. **Verify.** `reconcile` reads the EDR's process telemetry and gives every agent process one
   verdict. `scan` and `watch` reach the same verdicts from the process table where there is no EDR.
4. **Enforce on the network.** The sidecar of `run --proxy` signs every model API request, and the
   gateway ties each request to one tag, one owner and one launch.

## Quick start

The 60 seconds above, one command at a time (two minutes), with what each one prints. The same
commands work on Linux, macOS and Windows (PowerShell or cmd), and you need the same
[Go 1.26 or newer](https://go.dev/dl/).

<!-- doctest: run fresh skip=go -->
```sh
go install github.com/petrhromadka/agent-tag/cmd/agent-tag@latest
agent-tag keygen
agent-tag issue --owner "Platform team" --agent release-bot --kind claude-code --purpose "release automation" --ttl 90d
```

`go install` puts the binary in `$(go env GOPATH)/bin` (on Windows `%USERPROFILE%\go\bin`); add that
directory to your `PATH` if `agent-tag` is not found. `go install ...@latest` is the latest release
(`v0.35.0`); use `@main` for the commands the capability table marks as `main`.

`issue` prints the tag id; use it below. The line after it is the signed token, which is a
replayable credential (see below): keep it out of logs and chat.

<!-- doctest: output -->
```text
issued agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 (expires 2027-03-04T14:58:44Z)
eyJhbGciOiJFZERTQSIs...
```

To install the release binary instead of building from source, the installer checks it against the
release's `SHA256SUMS` and refuses on a mismatch (Windows, Homebrew, Scoop and the gateway image are
in the [install guide](docs/install.md)):

<!-- doctest: skip downloads the release installer, needs the network; CI tests install.sh in its own jobs -->
```sh
curl -fsSLO https://github.com/petrhromadka/agent-tag/releases/latest/download/install.sh && sh install.sh
```

Launch an agent under the tag, with your own tag id. Without an agent installed, any command works
(`-- sh -c "echo hello"` on Linux and macOS, `-- cmd /c echo hello` on Windows):

<!-- doctest: run -->
```sh
agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
```

While the agent runs, from another terminal:

<!-- doctest: run agent -->
```sh
agent-tag list      # running tagged agents, each launcher process checked
```

<!-- doctest: output -->
```text
TAG ID                                                  OWNER          AGENT        COMMAND  LAUNCH  PID    STARTED               STATE
agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815  Platform team  release-bot  claude   run     41234  2026-12-05T17:38:45Z  running
```

Revoke the tag and `run` refuses it from then on, on every machine that has your new list:

<!-- doctest: run exit=125 -->
```sh
agent-tag revoke agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --reason "agent retired"
agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
# agent-tag: refusing to run: tag revoked: agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815
#   fix: a revoked tag stays revoked: ask the owner for a new one ('agent-tag issue'); ...
```

`run` checks signature, expiry, host, revocation and bindings **before** it starts the agent and
exits 125 otherwise. Pass the tag **id**, not the signed token: the id shows on the launcher's
command line, which every EDR records, and the token is a replayable credential.
[Getting started](docs/getting-started.md) continues from here: bindings, other machines, and what
the EDR sees.

## See it

The real commands on a sample fleet, in a sandbox that shows no real machine
([how the recordings are made](docs/recordings.md)).

**One command sets up an account**, then the tag is verified and an agent runs under it
(`agent-tag init`, [Onboarding](docs/onboarding.md)):

<p align="center"><img src="docs/assets/init.gif" alt="agent-tag init creates an owner key, trusts it and issues a first tag; agent-tag verify checks the tag; agent-tag run starts a command under it" width="760"></p>

**Telemetry in, verdicts out**: `agent-tag reconcile` joins sample EDR process events with the signed
tags, and `agent-tag report` writes the [fleet report](docs/report.md):

<p align="center"><img src="docs/assets/report.gif" alt="agent-tag reconcile finds 1 verified agent, 2 claims that do not hold and 1 untagged agent; agent-tag report writes report.html, report.md and report.json" width="760"></p>

**The same verdicts in a browser**: `agent-tag dashboard`, read-only and on loopback
([Dashboard](docs/dashboard.md)), in light and dark:

<table>
  <tr>
    <td><img src="docs/assets/dashboard-light.png" alt="The dashboard overview in the light theme: one tag claim does not hold, two agents are untagged, one belongs to another owner, two are yours" width="440"></td>
    <td><img src="docs/assets/dashboard-dark.png" alt="The same overview in the dark theme" width="440"></td>
  </tr>
</table>

## What agent-tag can do

**Since** says where you get a row: `v0.35.0` is in the latest release (what `go install ...@latest`
and `install.sh` give you); `main` is in the repository only and arrives with the next release,
so build it with `go install github.com/petrhromadka/agent-tag/cmd/agent-tag@main`. The `(vNN)`
numbers are steps of the [roadmap](docs/roadmap.md), not versions you can install.

| Capability | Since | What it does | Docs |
| --- | --- | --- | --- |
| Signed tags | `v0.35.0` | Issue, verify and revoke Ed25519 tags (JWS), with 128-bit key ids and an open format. | [Getting started](docs/getting-started.md), [spec](docs/spec.md) |
| Bindings | `v0.35.0` | Limit a tag to accounts, an exact executable or code signer, hosts and launch modes. | [Bindings](docs/reference/bindings.md) |
| Launch traces | `v0.35.0` | `run` and `wrap` start any agent as a child of the launcher, with a marker file, a launch log and OpenTelemetry attributes. | [What EDR sees](docs/edr-traces.md) |
| Attach (v6) | `v0.35.0` | Tag agents that an IDE, a desktop app or a shell starts, from their own session-start hook; hook configuration for 17 agents (v24). | [Attach](docs/attach.md) |
| Action audit (v38) | `main` | `agent-tag hook` records every tool call of an agent's own hooks (17 agents) in an action log joined to the tag and launch; `reconcile` and `report` count the calls and list the tools. | [Action audit](docs/audit.md) |
| OpenTelemetry in and out (v53) | `main` | `reconcile --input otel:` and `audit import` read the OTLP tool events of Claude Code and Codex as action records (no prompts or arguments), `unaudited-session` finds verified agents with no audit trail, `--format otlp` and `report --otlp` write verdicts as OTLP logs, and `top` has an Activity tab. | [OpenTelemetry](docs/opentelemetry.md) |
| Tamper-evident logs (v42) | `main` | The launch, action and gateway logs are hash chains with signed checkpoints; `agent-tag audit verify` finds an edited, deleted, reordered or cut-off record, and `evidence export` writes a signed bundle that `evidence verify` checks offline. | [Tamper-evident logs](docs/audit.md#tamper-evident-logs) |
| Human approvals (v49) | `main` | A `require_approval` rule holds a risky tool call or gateway route until a person signs a short-lived approval for that exact call with `agent-tag approve`; `top` and the dashboard list what waits. | [Human approvals](docs/approvals.md) |
| Tool scope (v57) | `main` | A tag signs what its agent may do (tools, commands, paths, MCP servers, hosts); `agent-tag hook` refuses a call outside it, and `deny` rules cover paths a shell command touches. | [Scope and deny rules](docs/approvals.md#scope-and-deny-rules) |
| AuthZEN (v60) | `main` | The hook, the gateway and `run` can ask any AuthZEN 1.0 policy decision point whether an agent may act (`authzen` in the hook and gateway policy: timeout, `on_error`, decision cache); `agent-tag pdp serve` answers the same API from the tag's scope, the deny rules and the gateway policy, for LiteLLM, Envoy or an MCP gateway. | [AuthZEN](docs/authzen.md) |
| Shared Signals (v59) | `main` | `agent-tag ssf` sends CAEP and RISC events when a tag is revoked or an agent is stopped, and a received `session-revoked` or credential revocation stops a running agent through `watch --enforce` and the gateway. | [Shared Signals](docs/shared-signals.md) |
| Emergency halt | `main` | `agent-tag halt` signs one order that the hook, `run`, the gateway (503) and `watch --enforce=stop` obey until `halt --clear`; `approve --list` also says whether an approved call ran. | [Emergency halt](docs/halt.md) |
| Cloud and background agents (v61) | `main` | `reconcile --input github-audit:<export>` and `--input git:<repository>` give the sessions and commits of Copilot's coding agent, GitHub Apps and bots, and Cursor's Cloud Agents the verdicts a process gets, against a tag with `identities`, `repos` and `requesters`; a trailer under a human author is a claim, never `verified`. | [Cloud agents](docs/cloud-agents.md) |
| AI egress attribution (v63) | `main` | `reconcile --input sysmon-net:`, `defender-net:`, `elastic-net:`, `zeek:` and `proxy:` join network telemetry with the verdicts and an endpoint catalog of about 200 model API and AI service hosts: `egress-unattributed` (AI traffic with no valid verdict behind it), `egress-outside-scope` (a verified agent outside its tag's `hosts` scope) and `relay-candidate`; shared hosts make no finding. | [Reconcile](docs/reconcile.md#ai-egress-attribution) |
| Secret access and agent-config writes (v64) | `main` | A classifier of sensitive paths (`catalog/sensitive-paths.json`) puts `secret-access` on action records, and `reconcile --input sysmon-file:`, `defender-file:`, `osquery-file:`, `eslogger:` and `files:` join file events with the process tree: `agent-config-written` (a writer below `npm install`, the Tensorlake shape) and `secret-access`; generated Sigma, KQL, EQL and osquery rules. | [Reconcile](docs/reconcile.md#secret-access-and-agent-configuration-writes) |
| Runners and daemons (v62) | `main` | `scan` and `watch` read the listening sockets of local model runners (Ollama, LM Studio, llama-server, vLLM) and agent daemons, report `exposed-listener`, `runner-untagged` and `detached-agent`, join a detached daemon to its launch, and a tag can bind `--listen loopback`. | [Runners](docs/runners.md) |
| Managed settings (v65) | `main` | `agent-tag managed generate` writes the administrator-owned file of Claude Code or Codex (hooks, no bypass mode, no user hooks) and `managed verify` reports `managed-missing`, `managed-weaker` and `managed-drift` against a signed digest. | [Managed settings](docs/managed.md) |
| Quick wins (QW1-QW3) | `main` | `doctor` checks the hash chains of the launch, action and gateway logs; gzip files are read by `dashboard --fleet`, `reconcile --input`, `audit import` and the gateway's token count; `enforce --stop` and `watch --enforce=stop` end at most `--max-stops` agents a pass and none when most tags turn expired at once (a clock jump). | [Doctor](docs/doctor.md), [Enforce](docs/scan.md#enforce-revocation-that-reaches-running-agents) |
| Registry (v4) | `v0.35.0` | Publish tags and revocations as static signed files, pull them elsewhere, trust an org through a signed bundle. | [Registry](docs/registry.md) |
| Machine policy | `v0.35.0` | Let an administrator fix whose tags a machine trusts and how fresh revocations must be. | [Machine policy](docs/reference/policy.md) |
| Reconcile (v5) | `v0.35.0` | Verify launches in exported EDR telemetry (Defender, Sysmon, Falcon, osquery, Elastic) and emit verdicts as JSON, CSV and Markdown. | [Reconcile](docs/reconcile.md) |
| Scan and watch (v7) | `v0.35.0` | The same verdicts from the local process table, without an EDR; an osquery pack and Wazuh rules. | [Scan and watch](docs/scan.md) |
| Detection content (v8) | `v0.35.0` | KQL, Sigma and Sysmon, Falcon, Elastic, osquery and Wazuh rules for untagged agents, foreign and revoked tags, and LLM egress. | [Detection](docs/detection.md), [rules](rules/README.md) |
| Connectors (v9) | `v0.35.0` | Pull telemetry from Defender, Elastic, Wazuh, Falcon or osquery logs and push verdicts back, on a schedule. | [Connectors](docs/connectors.md) |
| Wazuh (v31-v32) | `main` | Alerts with MITRE ATT&CK ids, shared agent configuration, a dashboard and an opt-in active response, tested against a real manager. | [Wazuh](docs/connectors/wazuh.md) |
| Gateway (v10) | `v0.35.0` | `run --proxy` signs model API requests (RFC 9421); `agent-tag gateway` verifies them, with Envoy and LiteLLM hooks. | [Gateway](docs/gateway.md) |
| Gateway operations (v27, v28) | `v0.35.0` | `/healthz`, `/readyz` and Prometheus `/metrics`, reload on SIGHUP, graceful shutdown, per-owner and per-purpose policy in `require` mode, log rotation. | [Gateway operations](docs/gateway.md#operations) |
| Gateway quotas and identity (v48) | `main` | Requests-per-minute and tokens-per-day quotas per tag, owner or purpose (429 with `Retry-After`), structured refusals with a reason, rule and fix, and the verified tag passed upstream for spend tracking. | [Quotas](docs/gateway.md#quotas) |
| CLI output (v13) | `v0.35.0` | Aligned tables, colour only on a terminal, `--json` on every command that prints data, errors that end with a `fix:` line, documented exit codes. | [Output and exit codes](docs/reference/output.md) |
| Doctor (v14) | `v0.35.0` | `agent-tag doctor` checks keys, trust, registry and revocation freshness, attach hooks, the launch log and the clock, with a fix for each problem. | [Doctor](docs/doctor.md) |
| Token Status List (v44) | `main` | Every tag gets a bit in a signed Token Status List (RFC-to-be 10100) that `revoke` flips next to the revocation list; `verify`, `run`, the gateway and passports read it. | [Standards interop](docs/standards.md#token-status-list-revocation-rfc-to-be-10100) |
| SIEM event formats (v54) | `main` | `reconcile`, `scan`, `audit export`, `report` and `evidence export` write verdicts, findings, enforcement records, tool calls, approvals and gateway decisions as OCSF 1.10 (checked against a vendored copy of the schema), CEF or LEEF 2.0 events with the tag id, owner, verdict and MITRE ATLAS and OWASP ids. | [SIEM event formats](docs/siem-formats.md) |
| Event push targets (v55) | `main` | `agent-tag forward --to <target>` sends the launch, action and gateway logs as events to Splunk HEC, the Sentinel Logs Ingestion API, syslog (UDP, TCP, TLS) or OTLP/HTTP from a cursor that survives a kill, checks the hash chain on the way and stops at a break; `doctor` shows each sink. | [Connectors](docs/connectors.md#event-targets-agent-tag-forward), [Splunk](docs/connectors/splunk.md) |
| Passport and ids (v25) | `v0.35.0` | `export passport` renders a tag and a launch as an Agent Passport claim set and verifies one back; SPIFFE and Entra Agent ID links show in `verify`, `scan` and `reconcile`; `gen_ai.agent.id` in OpenTelemetry. | [Standards interop](docs/standards.md) |
| Foreign identity tokens (v58) | `main` | `agent-tag token verify` checks a JWT-SVID, an Entra agent token, an AWS STS token, an ID-JAG or a transaction token offline against a key file; `run --identity-token` records `link: verified`, `identity: required` refuses a launch without one, and the gateway can require one beside the proof. | [Standards interop](docs/standards.md#verify-a-foreign-identity-token) |
| Agent Card (v51) | `main` | `card sign` adds the owner key's detached JWS to an A2A Agent Card and `card verify` checks it offline against this machine's trust, never fetching a `jku`; `export sig-agent-card` writes a Signature Agent Card that is also an MCP Client ID Metadata Document, and `publish --sig-agent-card` places it beside the key directory. | [Standards interop](docs/standards.md#sign-an-a2a-agent-card) |
| Agent BOM (v52) | `main` | `agent-tag bom` writes a CycloneDX 1.6 bill of materials of a tagged agent (harness hash, model, MCP servers, skills, hooks, rules files) in an in-toto Statement and a DSSE envelope signed by the owner key; `bom verify` names what changed since, the passport lists its digest and the fleet report lists the agents that drifted. | [Agent BOM](docs/bom.md) |
| Key directory (v26) | `v0.35.0` | `publish` also writes a Web Bot Auth style key directory of the keys that certify launches, optionally signed for its host, with spec text and test vectors. | [Standards interop](docs/standards.md#publish-a-key-directory), [spec 15](docs/spec.md#15-standards-interop) |
| Onboarding (v19) | `v0.35.0` | `agent-tag init` sets up an account in one command: owner, key with safe permissions, trust, a first tag and agent hooks; also for scripts and CI. | [Onboarding](docs/onboarding.md) |
| Completion and man pages (v20) | `v0.35.0` | Shell completion for bash, zsh, fish and PowerShell, help with an example for every command, and man pages. | [Onboarding](docs/onboarding.md#shell-completion) |
| Agent catalog (v23) | `v0.35.0` | 20 coding agents (and VS Code's agent mode, for its configuration files) with process names, install paths and model hosts, each sourced from the project's own docs; `agent-tag catalog` lists and searches them and says per agent whether its hook can be enforced or bypassed. Detection rules are generated from it. | [Agent catalog](docs/catalog.md) |
| Fleet report (v29) | `v0.35.0` | `agent-tag report` turns scan, reconcile and gateway output into one offline HTML page (print-friendly, light and dark) and a Markdown file: totals, untagged and foreign agents first, owners, hosts, timeline, what to do. | [Fleet report](docs/report.md) |
| Revocation that reaches running agents (v40) | `main` | `agent-tag watch --enforce` re-checks every running agent against the current revocations and expiry and, with `--enforce=stop`, ends the process tree of an agent whose tag was revoked (report only by default; alerts, `top` and dashboard state). | [Enforce](docs/scan.md#enforce-revocation-that-reaches-running-agents) |
| Unsafe launch modes (v41) | `main` | A tag can allow `--mode auto-approve` or `bypass`; `run` refuses `--dangerously-skip-permissions`, `--yolo` and the other flags of the [catalog](catalog/README.md#unsafe-modes) when the tag does not, reconcile and scan report the finding (and an untagged agent below an `npm install`, the s1ngularity shape), and the open Sigma, KQL, Elastic and osquery rules are generated from the same flag lists. | [Bindings](docs/reference/bindings.md#permission-modes) |
| Defender inventory (v46) | `main` | `reconcile --input agentsinfo:<file>` (or the `defender-agentsinfo` connector) joins Defender's inventory of local AI agents with the verdicts: agents Defender lists but nobody tagged, tagged agents it does not know, auto-approve under a tag that does not allow it. | [Reconcile](docs/reconcile.md#defenders-inventory-of-local-agents-agentsinfo) |
| Agent configuration (v39) | `main` | `agent-tag inventory` lists the MCP servers, skills, hooks and rules files of Claude Code, Codex, Cursor, Gemini CLI and VS Code with hashes of the artifacts themselves and drift against a baseline; a signed allow-list travels in your registry, and `scan --inventory` and `report` flag what it does not approve, a planted project hook first. | [Inventory](docs/inventory.md) |
| Launch gate (v56) | `main` | `run --config-gate refuse`, `wrap` and `attach` check the agent's hooks, MCP servers, skills and rules files against the signed allow-list before the agent starts: exit 125 with the `agent-tag allow` command that fixes it, or, by default, a `config-findings` record; a tag with `--config approved` or the machine policy's `config_gate` makes it mandatory. | [Launch gate](docs/inventory.md#the-launch-gate) |
| Release automation (v35) | `v0.35.0` | A tag-triggered workflow builds the six binaries reproducibly, adds an SBOM, Sigstore signatures and SLSA build provenance, pushes a signed gateway image to ghcr.io and publishes after verifying its own draft; a dry run rehearses it. Pre-1.0, the minor version is the roadmap step. | [Releasing](docs/releasing.md) |
| Code quality (v34) | `v0.35.0` | golangci-lint, govulncheck, CodeQL, fuzzing of the tag and signature parsers, coverage in the job summary, pinned actions, Dependabot and the OpenSSF Scorecard, all in free CI. | [Code quality](docs/quality.md) |
| Code scanning clean, Best Practices evidence (v70) | `main` | The CodeQL findings of the first scan are fixed in the code, the CodeQL job fails on an open high or critical alert, and [every criterion](docs/openssf-best-practices.md) of the OpenSSF Best Practices passing level has its evidence and a [Security Insights](SECURITY-INSIGHTS.yml) file; the project is not registered for the badge. | [Best Practices evidence](docs/openssf-best-practices.md) |
| Fuzzed parsers (v71) | `main` | Native fuzz targets for the telemetry exports `reconcile` reads, the launch, action, gateway and chain logs, receipts, BOMs, status lists, approval records and agent configuration files: never a panic, never a write, never `verified` without a trusted signature; three defects found and fixed. | [Fuzzing](docs/quality.md#fuzzing) |
| Examples and demo lab (v36) | `main` | Seven runnable scenarios in [`examples/`](examples/README.md) and a [five-minute quickstart](docs/quickstart.md), a one-command Docker Compose lab (gateway, fake model API, sample agent) checked in CI, and the recordings and screenshots above. | [Demo lab](docs/demo-lab.md), [Recordings](docs/recordings.md) |
| EDR detection lab (v73) | `main` | One `docker compose` command starts Elasticsearch, a sample endpoint that runs a tagged agent, an impostor with a copied tag id and an untagged agent, `reconcile --from es --push es-lookup`, and prints one `verified`, one `claim-invalid` and one `untagged` with the hits of the shipped Elastic rule; checked in CI. | [Demo lab](docs/demo-lab.md#edr-detection-lab-elastic) |
| Docs overhaul (v11, v12) | `v0.35.0` | This landing page, the docs index and reorganised pages, and a CI link check. | [Docs index](docs/README.md) |
| Terminal UI (v15, v16) | `v0.35.0` | `agent-tag top`: a live full-screen view of the running agents and their verdicts, with the launch log and gateway on a second tab and `NO_COLOR`-aware themes. | [Top](docs/top.md) |
| Web dashboard (v17, v18, v37) | `v0.35.0`; redesign on `main` | `agent-tag dashboard`: a read-only local web page on 127.0.0.1 with a token, in light and dark and on a phone: an overview with a map of every running agent, a page per agent, Ctrl+K search, tags, launch log, reconcile report, gateway log. | [Dashboard](docs/dashboard.md) |
| Delegation receipts (v43) | `main` | `agent-tag receipt issue` signs a receipt that hands a sub-agent a narrower part of a tag or another receipt; `verify --chain`, `run --receipt`, the gateway (which refuses routes outside the leaf) and `export passport --receipt` read the chain. | [Delegation receipts](docs/receipts.md) |
| Agent activity timeline (v50) | `main` | The dashboard page `#/agent/<launch id>` puts one launch on a timeline: the launch, `watch` verdicts, every tool call, configuration drift, gateway requests per minute, processes and enforcement, with the command to record each source that is missing; the report draws the same for its top agents. | [Dashboard](docs/dashboard.md#agent-timeline) |
| Approvals joined to the timeline (v80) | `main` | A tool call held by a `require_approval` rule shows "Waiting for a person", "Approved until ..." or "Expired" on the dashboard timeline (never "Denied") and links to its request on the Approvals page, which links back; the page of an agent that is not yours has copyable `respond` and `revoke` commands. | [Dashboard](docs/dashboard.md#approvals-on-the-timeline-and-the-respond-card) |
| Dashboard layout (v76) | `main` | Every dashboard page fits its window from 1280 down to 320 pixels: one wrapping command block, headings and badges that wrap, and a headless Chrome check of every route in `go test ./e2e`. | [Dashboard](docs/dashboard.md#look-and-accessibility) |
| Dense logs (v81) | `main` | A Comfortable and Compact switch for the Gateway log, the Launch log and Hosts (25 requests in a 1,280x900 window), headers that stay, columns with nothing in them left out, a 500-byte `/api/gateway?summary=1` for the Overview, and the time zone on hover of every time. | [Dashboard](docs/dashboard.md#dense-logs) |
| Threat framework mapping (v45) | `main` | Every verdict, reason, finding and rule carries MITRE ATLAS (v2026.11) and OWASP Agentic, LLM and NHI Top 10 ids from one data file: in `reconcile`, the report, the dashboard, `top` and the generated Sigma, Elastic and KQL rules, with an honest table of what agent-tag does not cover. | [Threat model](docs/threat-model.md) |
| Fleet view with history (v47) | `main` | `agent-tag snapshot` from every host and `agent-tag dashboard --fleet <dir>`: one page for the fleet, one per host, verdicts per day, what changed between two moments. | [Fleet view](docs/fleet.md) |
| Linux packages and archives (v75) | `main` | Every release carries a `.tar.gz` or `.zip` per target and a `.deb` and `.rpm` per Linux target, with the license, man pages and shell completions, reproducible, in `SHA256SUMS` and covered by the signature and provenance; installed and removed in Debian, Ubuntu, Fedora and Rocky containers in CI. Not in an apt or dnf repository, and no release has carried them yet. | [Install](docs/install.md#linux-packages-and-archives) |
| Install and reproducible builds (v21, v22) | `v0.35.0` | Release binaries rebuild byte for byte (CI builds twice and compares); `install.sh` and `install.ps1` verify the download against `SHA256SUMS`; Homebrew and Scoop templates; a distroless gateway image. | [Install](docs/install.md) |
| Community files (v33) | `v0.35.0` | Contributing guide, security policy, code of conduct, support and governance notes, issue forms, a pull request template and a changelog. | [Contributing](CONTRIBUTING.md), [Security](SECURITY.md), [Changelog](CHANGELOG.md) |
| Executable docs (v67) | `main` | The commands and shown output of this page's quick start, [Getting started](docs/getting-started.md) and [Onboarding](docs/onboarding.md), and the flags of the CLI reference, are run and compared against the binary by a test in CI. | [Development](docs/development.md#executable-docs) |
| One verdict language (v78) | `main` | The dashboard, the report and `agent-tag top` draw a verdict with the same glyph, word and hue (`×` `!` `◇` `○` `✓`), from one table that generates the three renderers and a colour table in each of their docs; `top` has a fifth class (verified) and a fleet bar that reads without colour. | [Dashboard](docs/dashboard.md#the-verdict-language) |
| `top` on small terminals (v82) | `main` | `agent-tag top` keeps the posture of the machine on the first row at 80, 60 and even 40 columns, the whole name of an agent, a help that always lists `q quit` and a notes box that counts what it cannot show. | [Top](docs/top.md#small-terminals) |
| Detection quick wins (QW4 QW5 QW6 QW9) | `main` | Agent Cards with non-integer numbers are signed (RFC 8785 number format), the OWASP ids are checked against pinned lists and sit in the osquery pack, stopped agents have a Wazuh rule and an osquery query, and the generated rules match `--flag "value"` in quotes. | [Roadmap](docs/roadmap.md#quick-wins-qw4-qw5-qw6-and-qw9) |
| Report polish (v83) | `main` | The fleet report reads in dark mode and on a 390 pixel phone (timeline text above 11 px, labels that never run off a bar), names its inputs by file name and not by path, says "1 launch", lists refused gateway requests in What to do, and prints without cutting a finding in two. | [Report](docs/report.md#agent-timelines) |
| Plain words and components (v79) | `main` | A reason code is words on the dashboard, in the report and in `agent-tag top` (the code is a tooltip or a detail), from one table; one filter bar on five pages; the same names on `top`'s tabs and the dashboard's navigation; charts that choose their bin from the data. | [Dashboard](docs/dashboard.md#words-and-components) |
| Documentation site (v74) | `main` | `scripts/build-docs.sh` builds these docs into a static site with a sidebar, search that works from a folder, light and dark colours, the CLI reference and every man page; CI checks every link and uploads it as an artifact. It is not published. | [Development](docs/development.md#documentation-site) |

Every command and flag is in the [CLI reference](docs/reference/cli.md). The whole documentation is
indexed in [docs/README.md](docs/README.md).

## What it does not do

agent-tag is attribution and inventory, not authentication. Read these before you rely on it; the
[full text](docs/limits.md#limits) numbers them.

- **An EDR cannot verify signatures.** A tag id on a command line is a claim. Verified ownership comes
  only from `reconcile` (afterwards, off the endpoint) or from `scan` on a machine you trust.
- **Code running as you looks like you.** Bindings and a machine policy narrow what a tag allows;
  nothing stops code that already runs as the bound account from using it.
- **Coverage is partial.** A tag reaches only agents that `run` or `wrap` starts, or whose hook runs
  `attach`; users can remove most hooks that are not managed. Cloud and SaaS agents never appear in
  endpoint telemetry.
- **Revocation is checked at launch**, on machines that pulled your current list. A running agent
  keeps running unless `agent-tag watch --enforce=stop` runs on that machine (on `main` only, not in
  `v0.35.0`; it reports by default, polls, and stops processes, not effects); the
  [full text](docs/limits.md#limits) is limit 7.
- **Tags are readable.** EDR administrators, registry readers and every endpoint you send a tag to see
  owner and purpose.
- **Not tested against live tenants.** The rules, readers, connectors, hooks and gateway are tested
  against synthetic and documented data, emulators and local fakes only ([test status](docs/limits.md#test-status)).
- **One release so far, and `main` is ahead of it.**
  [v0.35.0](https://github.com/petrhromadka/agent-tag/releases/tag/v0.35.0) is the only release; a
  workflow made and signed it ([Releasing](docs/releasing.md)). Rows marked `main` in the
  capability table are not in it.

## Documentation

- [Documentation index](docs/README.md): every page, by what you want to do.
- [Getting started](docs/getting-started.md), [What EDR sees](docs/edr-traces.md) and
  [Limits](docs/limits.md): the three pages to read first.
- [Roadmap](docs/roadmap.md): the steps so far and what is planned. [Development](docs/development.md):
  the code map and CI.
- [How this relates to Defender and Entra Agent ID](docs/comparison.md).

## Contributing and community

Bug reports, detection rules, agents for the [catalog](docs/catalog.md) and pull requests are welcome.
[CONTRIBUTING.md](CONTRIBUTING.md) covers setup, the checks and conventions, [SUPPORT.md](SUPPORT.md)
where to ask, and the [issue forms](https://github.com/petrhromadka/agent-tag/issues/new/choose) the
shape of a good report. Report a vulnerability privately as [SECURITY.md](SECURITY.md) describes, not in
a public issue. Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md); who decides
what is in [GOVERNANCE.md](GOVERNANCE.md), and what changed is in the [changelog](CHANGELOG.md).

## Development

```sh
scripts/check.sh   # gofmt, go vet, the documentation link check and all tests; CI runs them on Linux, macOS and Windows
scripts/lint.sh    # golangci-lint on three platforms, govulncheck, pinned workflow actions ([quality checks](docs/quality.md))
```

## License

Apache-2.0, see [LICENSE](LICENSE).
