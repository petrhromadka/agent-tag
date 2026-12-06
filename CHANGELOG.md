# Changelog

All notable changes to agent-tag are documented in this file. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). This file is written by hand for
readers; it is not generated from commit messages ([how to update it](CONTRIBUTING.md#versions-and-the-roadmap)).

**Versions are roadmap steps, not releases.** `v1`, `v2`, ... are the numbered steps of the
[roadmap](docs/roadmap.md), each merged to `main` through a pull request (linked below). No release,
Git tag or package has been published yet, and `agent-tag version` prints `dev` for a build from
source, so there is no semantic version to compare. A few steps were merged together and have
the same pull request. The roadmap says, per step, what was decided differently from the plan and
what was **not** validated (nothing here has run against a live EDR, SIEM or agent tenant); this
file lists what changed for users.

## [Unreleased]

## [v35] - 2026-12-06

[Pull request #22](https://github.com/petrhromadka/agent-tag/pull/22).

### Added

- A release workflow ([`release.yml`](.github/workflows/release.yml)) that runs when a maintainer
  pushes a `vX.Y.Z` tag, and as a dry run from the Actions tab that publishes nothing. It builds
  the six binaries twice and requires identical bytes, writes `SHA256SUMS`, an SPDX SBOM and the
  Homebrew and Scoop files, signs them with Sigstore (keyless), attests the build provenance of
  the binaries, builds and signs the gateway image for `linux/amd64` and `linux/arm64`, and
  publishes the release only after it has downloaded and verified its own draft.
- `scripts/verify-release.sh` checks a downloaded release: hashes, signatures against the
  identity of the release workflow at that tag, build provenance and the version the binary
  reports. `scripts/release-notes.sh` writes the release notes from this changelog.
- A version scheme: before 1.0 the minor version is the highest [roadmap](docs/roadmap.md) step a
  release includes, so `v0.35.0` is the tree after step v35. `agent-tag version` prints the
  roadmap step of a release, and `version --json` has `roadmap_step`. See
  [Releasing](docs/releasing.md).

## [v34] - 2026-12-06

[Pull request #23](https://github.com/petrhromadka/agent-tag/pull/23).

### Added

- Code quality and supply-chain checks in CI, with how to run each one in
  [Code quality and supply-chain checks](docs/quality.md): golangci-lint v2 for Linux, Windows and
  macOS, govulncheck (also weekly), CodeQL for Go, OpenSSF Scorecard, and Dependabot for Go
  modules, GitHub Actions and the gateway image.
- Native fuzz targets for the tag parser and verifier, the other signed documents and the RFC 9421
  signature parsers, run briefly on every pull request and longer weekly.
- Coverage of the unit tests and the end-to-end binary in the job summary, and README badges.

### Changed

- Every action in every workflow is pinned to a commit and every workflow declares its
  `permissions`.
- The pinned toolchain, the gateway image and the install documentation moved to Go 1.27.4.

### Fixed

- govulncheck found GO-2026-6859 (`net/http`) in Go 1.27.3; Go 1.27.4 fixes it.
- The 523 findings of the first lint run: among them error wrapping that lost the cause in over
  forty places, a typo in a Defender error message, and a dashboard cookie that now carries
  `Secure` when the request came over TLS.

## [v33] - 2026-12-06

[Pull request #21](https://github.com/petrhromadka/agent-tag/pull/21).

### Added

- [v33](docs/roadmap.md#v33-community-and-project-health-files): community and project health
  files. `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1),
  `SUPPORT.md`, `GOVERNANCE.md`, issue forms for a bug, a feature, a detection rule and a new
  catalog agent, a pull request template, `CODEOWNERS`, `.editorconfig` and this changelog.

## [v30] - 2026-12-05

[Pull request #17](https://github.com/petrhromadka/agent-tag/pull/17).

### Added

- An end-to-end scenario through the real binary on Linux, macOS and Windows: issue a bound tag,
  publish and pull a registry, run a genuine launch beside a fake launcher and an untagged agent,
  scan, reconcile the scan with the launch log and build the report.
- A test that walks every command `agent-tag help` lists and requires usage for `-h`, exit status 2
  for an unknown flag and a row in the CLI reference.

### Fixed

- Three tests that assumed a few seconds of wall clock between two commands now retry on the
  exact staleness failure and nothing else; the attach time budget is one second (the documented
  target stays 100 ms); the e2e tests build the binary once per run instead of about 35 times.

## [v29] - 2026-12-05

[Pull request #17](https://github.com/petrhromadka/agent-tag/pull/17).

### Added

- `agent-tag report`: one self-contained HTML page (inline CSS and SVG, no script, light and dark,
  print stylesheet), a Markdown file and `--json` from `scan --json`, `reconcile --format json`
  and gateway logs. Totals, untagged and foreign agents first, a "what to do" list, owners, hosts,
  a launch timeline, model API traffic and the verified agents. `--fail` exits 1 when any agent is
  untagged, foreign or invalid. See [Fleet report](docs/report.md).

## [v28] - 2026-12-05

[Pull request #16](https://github.com/petrhromadka/agent-tag/pull/16).

### Added

- Gateway `--policy FILE`: deny and allow rules over owner, owner key, agent, kind, purpose and
  route for `require` mode, with a 403 `agent_tag_policy_denied` and the rule in the log. Observe
  mode logs the outcome without enforcing, to try a policy first.
- Gateway `--log-max-size` and `--log-keep` rotate the log by size; SIGHUP reopens it.
- An operations and a policy section in [Gateway](docs/gateway.md), with an example dashboard.

## [v27] - 2026-12-05

[Pull request #16](https://github.com/petrhromadka/agent-tag/pull/16).

### Added

- Gateway `/healthz` and `/readyz` probes, Prometheus `/metrics` (standard library only), and
  `--ops-listen` for a listener of their own.
- Reload on SIGHUP, on a flag file (Windows) and on `POST /reload` of a loopback listener; `--check`
  loads everything and exits.
- Graceful shutdown with `--drain-delay` and `--shutdown-timeout`.
- A systemd unit for the gateway.

## [v26] - 2026-12-05

[Pull request #15](https://github.com/petrhromadka/agent-tag/pull/15).

### Added

- `publish` also writes a Web Bot Auth style key directory
  (`.well-known/http-message-signatures-directory`: a JWK Set of the owner key and the device keys
  of valid delegations, with RFC 7638 thumbprints), and `publish --authority <host>` signs it for a
  host. Specification sections 15.5 and 15.6 with a checked worked example.

## [v25] - 2026-12-05

[Pull request #15](https://github.com/petrhromadka/agent-tag/pull/15).

### Added

- `agent-tag export passport` renders a tag and a launch as an Agent Passport claim set (optionally
  signed) and `export verify` checks one offline, as a table of `ok`, `fail` and `skip` checks.
- `issue --spiffe-id` and `--entra-agent-id` link a tag to SPIFFE and Microsoft Entra Agent ID;
  `verify`, `scan` and the reconcile Markdown show the links.
- `gen_ai.agent.id` joins `gen_ai.agent.name` in the OpenTelemetry attributes of `run`, `wrap`
  and `integrate`. Specification section 15. See [Standards interop](docs/standards.md).

## [v24] - 2026-12-05

[Pull request #18](https://github.com/petrhromadka/agent-tag/pull/18).

### Added

- `agent-tag integrate` generates hooks or plugins for 11 more agents, 17 in all, with one table of
  what each supports: whether an administrator can enforce it, how a user gets around it and
  whether `--fail-closed` blocks anything.
- `go run ./cmd/rulegen` writes the agent lists of the KQL, Sigma, Sysmon, CrowdStrike, osquery and
  Elastic content from the catalog; `go test ./rules` fails on drift. The Windows Sysmon job starts
  an untagged fake of every catalog agent.

### Changed

- OpenCode's managed attach plan is marked enforced, as its documentation says.

## [v23] - 2026-12-05

[Pull request #18](https://github.com/petrhromadka/agent-tag/pull/18).

### Added

- The agent catalog (`catalog/agents.json`, format 2) grew from 7 to 20 agents, each with process
  names, install paths per OS and model hosts sourced from the project's own documentation.
- `agent-tag catalog [list|search|show]` with `--attach`, `--class` and `--json`.

## [v22] - 2026-12-05

[Pull request #14](https://github.com/petrhromadka/agent-tag/pull/14).

### Added

- `install.sh` (Linux, macOS) and `install.ps1` (Windows PowerShell 5.1 and 7) install a release
  binary only when its SHA-256 equals the release's `SHA256SUMS`, and refuse plain `http://`
  except to loopback.
- Homebrew and Scoop templates rendered by `scripts/render-packaging.sh`, and a distroless,
  non-root gateway image (`packaging/docker/Dockerfile`) whose binary equals the release binary.
- CI jobs for both installers and the image. Nothing is published. See [Install](docs/install.md).

## [v21] - 2026-12-05

[Pull request #14](https://github.com/petrhromadka/agent-tag/pull/14).

### Added

- `scripts/build-release.sh`: static binaries for Linux, macOS and Windows on amd64 and arm64,
  `SHA256SUMS` and `BUILD-INFO`; the version, commit and build date are stamped into the binary
  and printed by `agent-tag version`.
- `go.mod` pins the toolchain (`go1.27.3`), and `scripts/check-reproducible.sh` builds every
  target twice, from another directory, time zone and locale, and requires identical bytes.

## [v20] - 2026-12-05

[Pull request #12](https://github.com/petrhromadka/agent-tag/pull/12).

### Added

- `agent-tag completion bash|zsh|fish|powershell`, including tag ids and key ids from the store.
- `agent-tag help [command]` and `-h` with one usage, description, flag table and example per
  command, and `agent-tag man --out <dir>` with generated man pages in `docs/man/`.

## [v19] - 2026-12-05

[Pull request #12](https://github.com/petrhromadka/agent-tag/pull/12).

### Added

- `agent-tag init`: the first run in one command (owner, key with safe permissions, trust, a first
  tag bound to this account and host, hook files for the agents it finds). Interactive in a
  terminal, scriptable with `--yes`, idempotent. See [Onboarding](docs/onboarding.md).

## [v18] - 2026-12-05

[Pull request #20](https://github.com/petrhromadka/agent-tag/pull/20).

### Added

- Dashboard pages for a reconcile report (`--report`) and a gateway log (`--gateway-log`), with
  findings grouped by reason, a per-device breakdown and requests over time.
- Light and dark themes, a layout that works from 320 pixels, 4.5:1 contrast checked by a script,
  keyboard navigation, reduced motion, forced colours and print styles.

## [v17] - 2026-12-05

[Pull request #20](https://github.com/petrhromadka/agent-tag/pull/20).

### Added

- `agent-tag dashboard`: a read-only web page on `127.0.0.1` with agents and their verdicts, tags
  and revocations, and the launch log. A random token, a Host check against DNS rebinding, GET and
  HEAD only, a `default-src 'none'` content security policy, and no external resource. Embedded
  in the binary, no build step. See [Dashboard](docs/dashboard.md).

## [v16] - 2026-12-05

[Pull request #19](https://github.com/petrhromadka/agent-tag/pull/19).

### Added

- A launch log tab in `top` and, with `--gateway-log`, a gateway view of the reconcile join.
- Color themes `ansi`, `dark`, `light`, `contrast` and `mono` (`--theme`, `AGENT_TAG_THEME`, `t`);
  `NO_COLOR` and `TERM=dumb` select `mono`. Every verdict has a symbol and a word.

## [v15] - 2026-12-05

[Pull request #19](https://github.com/petrhromadka/agent-tag/pull/19).

### Added

- `agent-tag top`: a live full-screen view of the agents on the machine with the same verdicts as
  `scan`, with sort, filter, search, a detail pane and process tree, and a plain table with
  `--once` or without a terminal. Adds the dependency `golang.org/x/term`. See [Top](docs/top.md).

## [v14] - 2026-12-05

[Pull request #13](https://github.com/petrhromadka/agent-tag/pull/13).

### Added

- `agent-tag doctor`: a checklist of keys and permissions, machine policy and trust, registry and
  revocation freshness, attach hooks, the launch log and marker directory, and the clock, with a
  fix for every warning and failure. `--json` and `--strict`. See [Doctor](docs/doctor.md).

## [v13] - 2026-12-05

[Pull request #13](https://github.com/petrhromadka/agent-tag/pull/13).

### Added

- Aligned tables and colour only on a terminal (`NO_COLOR`, `AGENT_TAG_COLOR`), `--json` on every
  command that prints data, and `agent-tag help exit-codes`.

### Changed

- Every error is the problem on one line and `fix: ...` on the next. With `--json` errors are
  `{"error", "fix"}` on standard error. Golden tests pin the human output.

## [v12] - 2026-12-05

[Pull request #11](https://github.com/petrhromadka/agent-tag/pull/11).

### Added

- `scripts/linkcheck`, a check of every relative Markdown link and anchor, in `scripts/check.sh`
  and CI.

### Changed

- The long README sections became pages under `docs/`: getting started, the CLI reference,
  bindings, machine policy, registry, what EDR sees, limits, the Defender and Entra Agent ID
  comparison and development.

### Fixed

- A broken link in the Wazuh connector page.

## [v11] - 2026-12-05

[Pull request #11](https://github.com/petrhromadka/agent-tag/pull/11).

### Changed

- The README is a landing page of about 180 lines (pitch, problem, diagram, quick start,
  capability table, honest limits); the documentation index in `docs/README.md` groups every page
  by what the reader wants to do.

## [v10] - 2026-12-05

[Pull request #10](https://github.com/petrhromadka/agent-tag/pull/10).

### Added

- Device delegations (`device init`, `delegate`, `device install`), per-launch keys and launch
  certificates, and revocation of delegations (`revoke agd_...`).
- `run --proxy` and `wrap --proxy`: a loopback sidecar that signs every model API request with
  RFC 9421 (method, target URI and content digest, with `created` and `nonce`).
- `agent-tag gateway`: a reverse proxy, and the public Go package `gateway`, that verifies the
  chain in `observe` or `require` mode, strips the proof and logs one JSON line per request; `--authz`
  turns it into an authorization endpoint (Envoy `ext_authz` and LiteLLM examples).
- `reconcile --gateway-log` joins gateway logs on the launch id and reports `unknown-launch`,
  `host-mismatch` and `no-gateway-traffic`.
- Specification section 14 (launch proof) with a worked test vector, and a CI job that verifies
  the sidecar's signatures with an independent Python RFC 9421 library.

## [v9] - 2026-12-05

[Pull request #9](https://github.com/petrhromadka/agent-tag/pull/9).

### Added

- `reconcile --from <source> --push <target>`, once or on an interval: pull adapters for
  Microsoft Defender (Graph advanced hunting), Elastic (ES|QL), the Wazuh indexer, CrowdStrike
  Falcon Next-Gen SIEM and LogScale, and osquery results logs, with paging, checkpoints and
  429 back-off.
- Push targets that replace their content with the run's verdicts: a Sentinel watchlist, an HTTPS
  CSV for `externaldata`, an Elastic lookup index, a Wazuh CDB list (rules 100830-100833), a Falcon
  lookup file, and the Defender verdict rules as custom detections.
- Secrets only from the environment or files, redacted from all output; HTTPS only, with no
  option to skip certificate verification.
- Deployment recipes: a scheduled GitHub Actions workflow, an Azure Function and a systemd timer.

## [v8] - 2026-12-04

[Pull request #8](https://github.com/petrhromadka/agent-tag/pull/8).

### Added

- Defender rules that read reconcile's lookup table (`claim-invalid`, `agent-not-verified`,
  `inventory-owners`, `agentsinfo-owners`) in `externaldata` and Sentinel watchlist variants, and
  near-real-time rules for launcher hashes and unsigned launchers.
- `agent-tag list --revoked --format csv|falcon|elastic|cdb` and the revoked-id content for
  Defender, Falcon, Elastic, Wazuh and Sigma.
- An LLM-egress heuristic for custom and unknown agents (Defender, Sysmon DNS, Falcon, Elastic).
- Sigma as the canonical form, with a minimal Sysmon configuration.
- CI that runs every KQL rule in the Kusto emulator on synthetic tables, runs the scenarios on a
  Windows runner with Sysmon and hunts with Chainsaw, and converts every Sigma rule with pinned
  pySigma backends.

### Fixed

- The v1 rules found launches with a bare `run` term and missed `wrap`, so an agent started by
  `agent-tag wrap` was reported untagged; they now use the claim-shape pattern reconcile uses.
- KQL rules missed agents run by `node` on Windows through their package path (backslashes).

## [v7] - 2026-12-04

[Pull request #7](https://github.com/petrhromadka/agent-tag/pull/7).

### Added

- `agent-tag scan`: verdicts from the operating system's own process table (`/proc`, `sysctl` and
  `codesign`, Toolhelp32 and WinVerifyTrust), without an EDR. `--json` and `--events`.
- `agent-tag watch`: scans on an interval and appends `agent-start`, `agent-change` and
  `agent-stop` records to the launch log.
- `agent-tag list --revoked [--cdb]`.
- An osquery pack and the Wazuh rules for the launch log with a CDB list of revoked tags.
- CI that runs four stub agents at once, every osquery query with `osqueryi`, and the Wazuh rules
  with `wazuh-logtest` in a `wazuh-manager` container.

## [v6] - 2026-12-04

[Pull request #6](https://github.com/petrhromadka/agent-tag/pull/6).

### Added

- `agent-tag attach`: tag agents that were not started through `run`, from the agent's own hook,
  for Claude Code, Codex, Gemini CLI, Copilot CLI, Cursor and OpenCode. Silent, fail-open unless
  `--fail-closed`.
- `agent-tag wrap` for IDE wrapper settings, `agent-tag integrate <agent>` for per-user or managed
  configuration, and OpenTelemetry resource attributes in `run` and `wrap`.
- The reconciler treats an attach as a launcher of the agent above it.

## [v5] - 2026-12-04

[Pull request #5](https://github.com/petrhromadka/agent-tag/pull/5).

### Added

- `agent-tag reconcile`: verifies launches offline in exported telemetry from Microsoft Defender,
  Sysmon, osquery, Elastic and CrowdStrike Falcon, with the launch log, and gives every agent
  process one verdict: `verified`, `other-owner`, `claim-invalid` with a reason, or `untagged`.
- Outputs: JSON (schema version 1), a CSV lookup table for EDRs and a Markdown summary, byte for
  byte deterministic. Export queries for Defender and Falcon.
- The agent catalog v2 (`catalog/agents.json`).

## [v4] - 2026-12-04

[Pull request #4](https://github.com/petrhromadka/agent-tag/pull/4).

### Added

- Registry: `publish` writes a static signed registry (owner key, tags, revocation list, launcher
  hashes, a signed index with sequence number and expiry) and `pull` fetches, verifies and caches
  it, rejecting tampered, older and expired data. `verify` and `run` resolve a tag by id.
- Org trust bundles (`bundle`, `trust --org`) and registries in the machine policy.

## [v3] - 2026-12-04

[Pull request #3](https://github.com/petrhromadka/agent-tag/pull/3).

### Added

- Tag format 2: compact JWS (EdDSA) with a 128-bit key fingerprint and ids of the form
  `agt2_<fingerprint>_<random>`; revocation lists as JWS.
- Bindings checked at launch and by the reconciler: accounts, executables (hash, Authenticode or
  macOS signer, team id), hosts and launch modes, and links to other identity systems.
- A machine policy in an administrator-owned directory: a trust bundle, fail-closed revocation
  freshness, a minimum format version and extra launcher hashes.

### Security

- A stolen tag can be limited to one binary, account and trust store, and key ids can no longer be
  ground to collide (the 48-bit ids of format 1 could).

## [v2] - 2026-12-04

[Pull request #2](https://github.com/petrhromadka/agent-tag/pull/2).

### Added

- A launch log (`launches.jsonl`) with `start`, `stop` and `refused` records and process ids and
  creation times that join with EDR process events.

### Changed

- The marker file carries launch metadata (launch id, launcher creation time, executable path and
  SHA-256, account) in mode `0600`. `list` shows a marker as `running` only when its process is
  alive, started when the marker says and runs this binary.
- Each machine remembers the newest revocation list per key and refuses older ones.
- The README and specification state what each EDR records and what agent-tag does not prove.

### Security

- The signed tag no longer appears in the marker; it reaches the agent's environment only with
  `--export-token`.
- `list` no longer trusts a forged marker, and a revocation list can no longer be rolled back.

## [v1] - 2026-12-04

[Pull request #1](https://github.com/petrhromadka/agent-tag/pull/1).

### Added

- The first working version: a signed tag (Ed25519: owner, agent, purpose, expiry, optional host)
  and a signed revocation list per owner key, specified in `docs/spec.md`.
- The `agent-tag` CLI: `keygen`, `issue`, `verify`, `revoke`, `run`, `list` and `trust`. `run`
  checks the tag, refuses expired, revoked, untrusted and wrong-host tags, and leaves traces an EDR
  records: the launcher's command line, a marker file in a well-known per-OS directory and
  environment variables.
- Detection rules for Microsoft Defender (KQL), Sigma and CrowdStrike Falcon: untagged agents,
  foreign tags and inventory.
- CI on Linux, Windows and macOS; Apache License 2.0.

[Unreleased]: https://github.com/petrhromadka/agent-tag/compare/a8d9c79...main
[v35]: https://github.com/petrhromadka/agent-tag/pull/22
[v34]: https://github.com/petrhromadka/agent-tag/pull/23
[v33]: https://github.com/petrhromadka/agent-tag/pull/21
[v30]: https://github.com/petrhromadka/agent-tag/pull/17
[v29]: https://github.com/petrhromadka/agent-tag/pull/17
[v28]: https://github.com/petrhromadka/agent-tag/pull/16
[v27]: https://github.com/petrhromadka/agent-tag/pull/16
[v26]: https://github.com/petrhromadka/agent-tag/pull/15
[v25]: https://github.com/petrhromadka/agent-tag/pull/15
[v24]: https://github.com/petrhromadka/agent-tag/pull/18
[v23]: https://github.com/petrhromadka/agent-tag/pull/18
[v22]: https://github.com/petrhromadka/agent-tag/pull/14
[v21]: https://github.com/petrhromadka/agent-tag/pull/14
[v20]: https://github.com/petrhromadka/agent-tag/pull/12
[v19]: https://github.com/petrhromadka/agent-tag/pull/12
[v18]: https://github.com/petrhromadka/agent-tag/pull/20
[v17]: https://github.com/petrhromadka/agent-tag/pull/20
[v16]: https://github.com/petrhromadka/agent-tag/pull/19
[v15]: https://github.com/petrhromadka/agent-tag/pull/19
[v14]: https://github.com/petrhromadka/agent-tag/pull/13
[v13]: https://github.com/petrhromadka/agent-tag/pull/13
[v12]: https://github.com/petrhromadka/agent-tag/pull/11
[v11]: https://github.com/petrhromadka/agent-tag/pull/11
[v10]: https://github.com/petrhromadka/agent-tag/pull/10
[v9]: https://github.com/petrhromadka/agent-tag/pull/9
[v8]: https://github.com/petrhromadka/agent-tag/pull/8
[v7]: https://github.com/petrhromadka/agent-tag/pull/7
[v6]: https://github.com/petrhromadka/agent-tag/pull/6
[v5]: https://github.com/petrhromadka/agent-tag/pull/5
[v4]: https://github.com/petrhromadka/agent-tag/pull/4
[v3]: https://github.com/petrhromadka/agent-tag/pull/3
[v2]: https://github.com/petrhromadka/agent-tag/pull/2
[v1]: https://github.com/petrhromadka/agent-tag/pull/1
