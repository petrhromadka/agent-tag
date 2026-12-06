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

An agent tag is a small Ed25519-signed statement: *this agent belongs to this owner, for this
purpose, until this date*, and optionally *only on these hosts, as these accounts, from this
executable*. The `agent-tag` CLI issues tags, launches any agent command under one in a way endpoint
tools record, and later checks what the EDR recorded against the tags. It is a single static Go
binary for Linux, macOS and Windows that depends only on the standard library,
`golang.org/x/sys` and `golang.org/x/term`.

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

Two minutes, the same commands on Linux, macOS and Windows (PowerShell or cmd). You need
[Go 1.26 or newer](https://go.dev/dl/); no releases are published yet, so agent-tag is built from
source.

```sh
go install github.com/petrhromadka/agent-tag/cmd/agent-tag@latest
agent-tag keygen
agent-tag issue --owner "Platform team" --agent release-bot --kind claude-code --purpose "release automation" --ttl 90d
```

`go install` puts the binary in `$(go env GOPATH)/bin` (on Windows `%USERPROFILE%\go\bin`); add that
directory to your `PATH` if `agent-tag` is not found. `issue` prints the tag id; use it below.

Once a release exists you can install its binary instead, and the installer checks it against the
release's `SHA256SUMS` and refuses on a mismatch (Windows, Homebrew, Scoop and the gateway image are
in the [install guide](docs/install.md)):

```sh
curl -fsSLO https://github.com/petrhromadka/agent-tag/releases/latest/download/install.sh && sh install.sh
```

```text
issued agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 (expires 2027-03-04T14:58:44Z)
```

Launch an agent under the tag, with your own tag id. Without an agent installed, any command works
(`-- sh -c "echo hello"` on Linux and macOS, `-- cmd /c echo hello` on Windows):

```sh
agent-tag run --tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 -- claude
```

While the agent runs, from another terminal:

```sh
agent-tag list      # running tagged agents, each launcher process checked
```

```text
TAG ID                                                  OWNER          AGENT        COMMAND  LAUNCH  PID    STARTED               STATE
agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815  Platform team  release-bot  claude   run     41234  2026-12-05T17:38:45Z  running
```

Revoke the tag and `run` refuses it from then on, on every machine that has your new list:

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

## What agent-tag can do

| Capability | What it does | Docs |
| --- | --- | --- |
| Signed tags | Issue, verify and revoke Ed25519 tags (JWS), with 128-bit key ids and an open format. | [Getting started](docs/getting-started.md), [spec](docs/spec.md) |
| Bindings | Limit a tag to accounts, an exact executable or code signer, hosts and launch modes. | [Bindings](docs/reference/bindings.md) |
| Launch traces | `run` and `wrap` start any agent as a child of the launcher, with a marker file, a launch log and OpenTelemetry attributes. | [What EDR sees](docs/edr-traces.md) |
| Attach (v6) | Tag agents that an IDE, a desktop app or a shell starts, from their own session-start hook; hook configuration for 17 agents (v24). | [Attach](docs/attach.md) |
| Registry (v4) | Publish tags and revocations as static signed files, pull them elsewhere, trust an org through a signed bundle. | [Registry](docs/registry.md) |
| Machine policy | Let an administrator fix whose tags a machine trusts and how fresh revocations must be. | [Machine policy](docs/reference/policy.md) |
| Reconcile (v5) | Verify launches in exported EDR telemetry (Defender, Sysmon, Falcon, osquery, Elastic) and emit verdicts as JSON, CSV and Markdown. | [Reconcile](docs/reconcile.md) |
| Scan and watch (v7) | The same verdicts from the local process table, without an EDR; an osquery pack and Wazuh rules. | [Scan and watch](docs/scan.md) |
| Detection content (v8) | KQL, Sigma and Sysmon, Falcon, Elastic, osquery and Wazuh rules for untagged agents, foreign and revoked tags, and LLM egress. | [Detection](docs/detection.md), [rules](rules/README.md) |
| Connectors (v9) | Pull telemetry from Defender, Elastic, Wazuh, Falcon or osquery logs and push verdicts back, on a schedule. | [Connectors](docs/connectors.md) |
| Gateway (v10) | `run --proxy` signs model API requests (RFC 9421); `agent-tag gateway` verifies them, with Envoy and LiteLLM hooks. | [Gateway](docs/gateway.md) |
| Gateway operations (v27, v28) | `/healthz`, `/readyz` and Prometheus `/metrics`, reload on SIGHUP, graceful shutdown, per-owner and per-purpose policy in `require` mode, log rotation. | [Gateway operations](docs/gateway.md#operations) |
| CLI output (v13) | Aligned tables, colour only on a terminal, `--json` on every command that prints data, errors that end with a `fix:` line, documented exit codes. | [Output and exit codes](docs/reference/output.md) |
| Doctor (v14) | `agent-tag doctor` checks keys, trust, registry and revocation freshness, attach hooks, the launch log and the clock, with a fix for each problem. | [Doctor](docs/doctor.md) |
| Passport and ids (v25) | `export passport` renders a tag and a launch as an Agent Passport claim set and verifies one back; SPIFFE and Entra Agent ID links show in `verify`, `scan` and `reconcile`; `gen_ai.agent.id` in OpenTelemetry. | [Standards interop](docs/standards.md) |
| Key directory (v26) | `publish` also writes a Web Bot Auth style key directory of the keys that certify launches, optionally signed for its host, with spec text and test vectors. | [Standards interop](docs/standards.md#publish-a-key-directory), [spec 15](docs/spec.md#15-standards-interop) |
| Onboarding (v19) | `agent-tag init` sets up an account in one command: owner, key with safe permissions, trust, a first tag and agent hooks; also for scripts and CI. | [Onboarding](docs/onboarding.md) |
| Completion and man pages (v20) | Shell completion for bash, zsh, fish and PowerShell, help with an example for every command, and man pages. | [Onboarding](docs/onboarding.md#shell-completion) |
| Agent catalog (v23) | 20 coding agents with process names, install paths and model hosts, each sourced from the project's own docs; `agent-tag catalog` lists and searches them and says per agent whether its hook can be enforced or bypassed. Detection rules are generated from it. | [Agent catalog](docs/catalog.md) |
| Fleet report (v29) | `agent-tag report` turns scan, reconcile and gateway output into one offline HTML page (print-friendly, light and dark) and a Markdown file: totals, untagged and foreign agents first, owners, hosts, timeline, what to do. | [Fleet report](docs/report.md) |
| Release automation (v35) | A tag-triggered workflow builds the six binaries reproducibly, adds an SBOM, Sigstore signatures and SLSA build provenance, pushes a signed gateway image to ghcr.io and publishes after verifying its own draft; a dry run rehearses it. Pre-1.0, the minor version is the roadmap step. | [Releasing](docs/releasing.md) |
| Code quality (v34) | golangci-lint, govulncheck, CodeQL, fuzzing of the tag and signature parsers, coverage in the job summary, pinned actions, Dependabot and the OpenSSF Scorecard, all in free CI. | [Code quality](docs/quality.md) |
| Docs overhaul (v11, v12) | This landing page, the docs index and reorganised pages, and a CI link check. | [Docs index](docs/README.md) |
| Terminal UI (v15, v16) | `agent-tag top`: a live full-screen view of the running agents and their verdicts, with the launch log and gateway on a second tab and `NO_COLOR`-aware themes. | [Top](docs/top.md) |
| Web dashboard (v17, v18) | `agent-tag dashboard`: a read-only local web page on 127.0.0.1 with a token, in light and dark and on a phone: agents, tags, launch log, reconcile report, gateway log. | [Dashboard](docs/dashboard.md) |
| Install and reproducible builds (v21, v22) | Release binaries rebuild byte for byte (CI builds twice and compares); `install.sh` and `install.ps1` verify the download against `SHA256SUMS`; Homebrew and Scoop templates; a distroless gateway image. | [Install](docs/install.md) |
| Community files (v33) | Contributing guide, security policy, code of conduct, support and governance notes, issue forms, a pull request template and a changelog. | [Contributing](CONTRIBUTING.md), [Security](SECURITY.md), [Changelog](CHANGELOG.md) |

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
- **Revocation is checked at launch**, on machines that pulled your current list. A running agent is
  not stopped.
- **Tags are readable.** EDR administrators, registry readers and every endpoint you send a tag to see
  owner and purpose.
- **Not tested against live tenants.** The rules, readers, connectors, hooks and gateway are tested
  against synthetic and documented data, emulators and local fakes only ([test status](docs/limits.md#test-status)).
- **No releases yet.** Nothing is published or signed; build from source. The first release will be
  made and signed by a workflow ([Releasing](docs/releasing.md)).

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
