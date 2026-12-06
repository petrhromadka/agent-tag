# Development

## Design constraints

- Single static Go binary for Linux, Windows and macOS. It depends only on the Go standard library,
  `golang.org/x/sys` and `golang.org/x/term`.
- No telemetry, and no server software unless you want the gateway. Only `agent-tag pull` and
  `reconcile --registry` use the network to GET static registry files, and `reconcile --from` and
  `--push` talk to the EDR and SIEM APIs you configure, with credentials read from the
  environment or files. `run --proxy` sends the agent's model API requests to the gateway you
  name, and `agent-tag gateway` (optional) forwards them to the model provider. Keys, tags,
  revocation lists and registries are files.
- It works with any agent, including ones you built yourself, because it wraps the process rather
  than integrating with the agent. For Claude Code, Codex, Gemini CLI, Copilot CLI, Cursor and
  OpenCode it can also attach from the agent's hooks ([Attach](attach.md)).
- The format is open and versioned: [the specification](spec.md).

## Checks

```sh
scripts/check.sh      # gofmt, go vet, the documentation link check and all tests; CI runs the same on Linux, Windows and macOS
scripts/lint.sh       # golangci-lint on three platforms, govulncheck and the workflow checks, with pinned tool versions
scripts/fuzz.sh       # every fuzz target for 20 s each (--time to change, --shard K/N, --check-docs); `go test` already runs their seeds
scripts/coverage.sh   # the tests with coverage, merged with the end-to-end binary's, as coverage/cover.html
```

`scripts/check.sh` is the quick pre-push check; the other three are what CI adds, and
[Code quality and supply-chain checks](quality.md) says what each finds and how a failure is
answered. The `lint`, `govulncheck`, `codeql`, `fuzz` and `scorecard` workflows run them (and the
coverage table lands in the job summary of `ci`); `.github/dependabot.yml` keeps the Go modules,
the actions and the base images current.

`go run ./scripts/linkcheck` checks every relative link and anchor in the Markdown files of the
repository (see [Documentation](#documentation) below).

## Code map

- `internal/tag`: the formats, signing, verification and revocation lists (the spec).
- `internal/binding`, `internal/codesign`: binding checks, and code signatures as Windows
  (WinVerifyTrust) and macOS (`codesign`) verify them.
- `internal/policy`: the machine policy and its administrator-ownership checks.
- `internal/card`: A2A Agent Card signing and offline verification (`card.go`, the reference
  library's payload and JWS rules, checked against a recorded vector in `testdata/`) and the
  Signature Agent Card (`sigagent.go`: build and validate against the registry and CIMD drafts).
  The canonical form comes from `internal/passport`.
- `internal/registry`: the publish layout, fetching from URLs and paths, and the pull cache.
- `internal/httpsig`: RFC 9421 signing and verification with the Ed25519 profile of spec section
  14.4, and the spec's worked example as a test vector.
- `internal/sidecar`: the loopback signing proxy of `run --proxy`. `gateway`: the public Go
  package of the gateway (verifier, reverse proxy, authorization endpoint, log); `docs/integrations/`
  has the Envoy `ext_authz` configuration and the LiteLLM auth hook.
- `internal/store`, `internal/marker`, `internal/launchlog`, `internal/cli`: state directory,
  marker files, launch log, commands.
- `internal/proc`: process facts (creation time, executable and its hash, script interpreter,
  liveness, account) and the process table, read from the operating system.
- `internal/report`: `agent-tag report`. `Build` merges reconcile reports and gateway logs into one
  model (totals, agents worst first, owners, hosts, timeline, traffic, actions); `html.go`,
  `svg.go` and `css.go` write the self-contained page, `markdown.go` the Markdown. It decides no
  verdicts.
- `internal/scan`: the process snapshot of `scan` and `watch` as normalized process events, the
  image hash cache, and the incremental launch log reader.
- `internal/dashboard`: the web dashboard of `agent-tag dashboard`: the guard (`guard.go`: loopback listen and
  token), the handlers and caching (`server.go`), the file readers (`data.go`) and the embedded UI in `web/` (one
  script and one stylesheet per page, the shell in `shell.css`, the search palette and shortcuts in `palette.js`,
  no build step). Its tests include the guard matrix and checks that the
  embedded files stay free of inline code and external URLs; [Dashboard](dashboard.md) has the design.
- `internal/tui`: the terminal interface of `top`: the model (rows, selection, sort, filter, tabs),
  the view that draws it onto a canvas of styled cells, themes, the key parser and the terminal layer
  (`golang.org/x/term`). `tuitest` is a fake terminal; `testdata/` holds the golden screens that
  [Top](top.md) shows (`go test ./internal/tui -update` rewrites them).
- `catalog`: the agent catalog (`agents.json`, embedded in the binary) and its matcher.
- `internal/telemetry`: the normalized process event, and one reader per input format in
  `internal/telemetry/<format>`, each with synthetic exports and golden outputs in `testdata/`
  (run a package's tests with `-update` to rewrite them, then review the diff).
- `internal/reconcile`: process trees, launch claims and verdicts. `scenario/` holds the shared
  keys, tags and expected verdicts that every reader's fixtures describe. A benchmark
  reconciles a million events (CI fails it above a minute).
- `internal/connector`: the connectors of `reconcile --from` and `--push`. The package holds what
  they share (configuration, secrets and redaction, the HTTP client with back-off and token
  refresh, checkpoints and spools, the runner); `internal/connector/<product>` holds one package
  per product, each with contract tests against `httptest` servers that replay the documented
  responses (`connectortest` has the shared fakes). `deploy/` has the scheduling recipes and an
  example configuration that `internal/connector/all` checks builds every connector.
- `e2e/`: drives the real binary through keygen, issue, run (marker and launch log visible),
  verify, revoke, refused runs, forged and stale markers, revocation rollback, executable,
  account and signer bindings, and machine policies (built with a test-only policy directory).
  Registry coverage: publish, serve over HTTP, pull into a second home, verify and run by id,
  a revocation reaching the second home, tampered, older and expired indexes rejected, trust
  bundles, and a machine policy with `registries`. Reconcile coverage: a real launch reconciled
  from a second home through `--registry`, with a forged launcher, an untagged agent and a later
  revocation. Scan coverage: four stub agents at once (genuine, fake launcher, stolen tag with the
  wrong binary, untagged), `watch` records across a registry pull and restarts, and the osquery
  pack run with `osqueryi` where it is installed. Revoked-id coverage: every
  `list --revoked --format` output from a real revocation. Connector coverage: no secret reaches
  any output when the APIs echo credentials in their errors (`connectors_test.go`), and, with
  `AGENT_TAG_ELASTIC_URL` set, a pull, reconcile and push against a real Elasticsearch ending in
  a `LOOKUP JOIN` (`elastic_test.go`; CI runs it through `scripts/validate-elastic.sh`).
  Fleet coverage (`fleet_test.go`): issue, publish, pull, run, scan, reconcile and report in one
  scenario, and the report's escaping of hostile telemetry; `surface_test.go` walks every command
  (usage, unknown flag, documented). CI runs both as a named step on three operating systems.
  Dashboard layout (`dashboard_layout_test.go`, `chrome_test.go`): every page in a headless Chrome at three
  window widths, with data and without; it needs a Chrome (`AGENT_TAG_CHROME`, or one on `PATH`), skips
  without one and fails instead when `AGENT_TAG_REQUIRE_CHROME` is set (CI, Linux and macOS).
- `rules/`: `go test ./rules` checks every rule against the catalog, the Wazuh samples against
  the launch log format, the JSON content, and that the two variants of each verdict rule differ
  only in their source. In CI (Linux):
  - `scripts/validate-kql.sh` runs every KQL rule in the Azure Data Explorer (Kusto) emulator on
    the synthetic Defender tables of `rules/kql/testdata` and compares the full result with
    `rules/kql/testdata/expected` (`-update-kql` rewrites them; review the diff);
  - `scripts/validate-sigma.sh` runs `sigma check` and converts every Sigma rule to Kusto, Splunk
    and ES|QL with pinned pySigma backends;
  - `scripts/validate-wazuh.sh` starts a `wazuh-manager` container and checks the rules on sample and
    recorded events (logtest and the log collector), `verify-agent-conf`, the `wazuh-cdb` push
    through the real API and the active response; `go test ./internal/wazuhdash` keeps the dashboard
    file equal to its generator (`WAZUHDASH_UPDATE=1` rewrites it);
  - `scripts/validate-elastic.sh` starts a single-node Elasticsearch container and runs
    `e2e/elastic_test.go` against it;
  - `scripts/validate-httpsig.sh` is the RFC 9421 interop job: it verifies the signed requests
    that the sidecar sent to the gateway in an e2e run, and the spec's test vector, with the
    Python library `http-message-signatures` (`scripts/httpsig_verify.py`), independently of the
    Go implementation.

  On Windows, `e2e/sysmon_test.go` runs the scan scenarios under Sysmon with
  `rules/sysmon/agent-tag-sysmon.xml` and hunts through the exported log with Chainsaw and the
  Sigma rules (`AGENT_TAG_SYSMON=1`; CI installs Sysmon and Chainsaw).
- Onboarding and help (v19, v20): `internal/cli/help.go` holds one table with the summary, example
  and description of every command; help, shell completion (`completion.go`) and man pages
  (`man.go`, committed in `docs/man/`) are generated from it and from the commands' own flag
  sets. Tests keep the command list, the table, the examples and `docs/man` in step
  (`scripts/gen-man.sh` regenerates the pages). CI runs `scripts/validate-init.sh` (a scripted
  first run of `agent-tag init`) on all three operating systems, and loads the completion scripts
  into zsh, fish and PowerShell. See [Onboarding](onboarding.md#adding-a-command).
- Examples, demo lab and recordings (v36): `examples/` holds four POSIX shell scenarios and the two
  small programs they use (`fake-model-api`, `sample-agent`); `e2e/examples_test.go` runs them on
  Linux and macOS. `deploy/demo/` is the Docker Compose lab, and the `demo-lab` job of CI runs
  `scripts/validate-demo.sh` against it ([Demo lab](demo-lab.md#ci)). The README recordings are VHS
  tapes in `docs/assets/tapes/`, rendered in a sandbox by `scripts/render-demo.sh`
  ([Recordings](recordings.md)); they are committed, and nothing in CI renders them.
- EDR detection lab (v73): `deploy/demo/compose.edr.yaml` and its scripts in `deploy/demo/edr`
  (the image is the `edr` stage of `deploy/demo/Dockerfile`); the `edr-lab` job of CI shellchecks
  them and runs `scripts/validate-edr-lab.sh`, which runs the one documented command against a real
  Elasticsearch ([Demo lab](demo-lab.md#edr-detection-lab-elastic)). Its sensor is a shell script that
  writes ECS events from `/proc`; the lab checks the verdicts, not an EDR.
- CI builds the release for all six targets once (the `release-candidate` job) and checks the release
  machinery of [Install](install.md) against that build: the `reproducible` job builds every
  target a second time (`scripts/check-reproducible.sh --use-a`) and requires the same bytes,
  `install-sh` runs `scripts/test-install.sh` against a release built from the tree, `install-ps1`
  runs `scripts/test-install.ps1` against the Windows binary of the candidate, and `gateway-image`
  builds `packaging/docker/Dockerfile` and compares its binary with the candidate's. The
  `release-scripts` job lints the workflows with actionlint and
  runs `scripts/test-release.sh` (the version a release reports, the release notes taken from a
  changelog, and `scripts/verify-release.sh` on a release signed with a throwaway key); the release
  workflow itself runs for a tag or by hand, see [Releasing](releasing.md). How the jobs fit
  together, which ones a documentation change skips and what the timeouts are is under [CI](#ci).

## CI

`.github/workflows/ci.yml` (and `lint.yml`) run on a pull request, on a push to `main` and on a merge
group, so a merge queue can be switched on later without a change to the workflows. The settings of
the repository (required checks, a merge queue) are not part of the workflow; they are the owner's call.

| Job | What it runs | Runs when |
| --- | --- | --- |
| `changes` | `scripts/ci-changes.sh`: is every changed file documentation | always (about 10 s) |
| `documentation links` | `go run ./scripts/linkcheck` | always |
| `tests that read the Markdown` | the packages whose tests name a `.md` file, and the end-to-end tests of the pages and of the CLI reference | only for a documentation-only change |
| `test (ubuntu-latest, windows-latest, macos-latest)` | gofmt, vet, build, the unit and end-to-end tests (coverage on Linux), the scripted `init`, the fleet scenario | code changed |
| `race detector (unit packages, linux)` | `go test -race -count=1` over every package except `e2e` | code changed |
| `release candidate (six targets, built once)` | `scripts/build-release.sh` for all six targets, the packaging templates; uploads the `release-candidate` artifact (`dist/` and `packaging/`) | code changed |
| `reproducible release build` | `scripts/check-reproducible.sh --use-a`: build B in a copy of the tree with an empty cache, compare every byte with the candidate, then the control build | after the candidate |
| `install.ps1 (powershell, pwsh)` | `scripts/test-install.ps1 -ReleaseDir`: the candidate's Windows binary, installed and refused | after the candidate |
| `gateway image (distroless)` | the image is built from the candidate's `BUILD-INFO` and its binary is compared with the candidate's | after the candidate |
| `install.sh`, `wazuh`, `KQL`, `Elastic`, `Sigma`, `RFC 9421`, `Sysmon`, `release scripts`, `demo lab` | as before | code changed |

- **A documentation-only change** is one whose files are all Markdown (other than `CHANGELOG.md`
  and anything under `testdata/`), screenshots under `docs/img` and `docs/assets`, `LICENSE` or an
  issue form. Everything else, `docs/schema`, `docs/man` and `docs/top-demo.cast` included, is read by
  a test or generated from the code, so it counts as code. It runs the link check, the
  `lint` workflow and the tests that read the Markdown, about a minute of Linux time. If the
  `changes` job cannot work out what changed (a new branch, a commit it does not have), it says code
  and everything runs; if the job itself fails, the jobs behind it run as well.
- **Names do not change.** A job that is skipped reports success under its own name, so a check that
  is required later can still be satisfied by a documentation change. A job with a matrix cannot be
  skipped by a job-level `if` (GitHub reports one check under the unexpanded name, `test (${{ matrix.os }})`,
  and the real names are never created), so `test`, `install-sh` and `install-ps1` always run, on a
  Linux runner, and skip their steps.
- **Concurrency.** A newer push to a pull request cancels the run in progress; a run of `main` and of
  a merge group is never cancelled. The workflow `lint` cancels superseded runs as it did before.
- **Timeouts.** Every job has `timeout-minutes`, two to three times the slowest of the last ten runs
  on `main` (December 2026) and at least five minutes: 15 for `test`, 12 for `reproducible`, 10 for
  `install-ps1` and `race`, 8 for the container and Windows jobs, 5 for the quick ones. A hung test
  costs that, not the six hours of GitHub's default.
- **The race detector** covers the unit tests of every package (the gateway, the sidecar, `watch`
  and the dashboard are concurrent). The end-to-end tests drive a separate binary built without
  `-race`, so they are not part of it.
- **The release candidate** is the output of `scripts/build-release.sh`, built once per run, so a
  target that does not compile fails there. Run `scripts/check-reproducible.sh --use-a DIR` to
  check a build you already have; without the flag it builds A itself, as the release workflow does.
  `scripts/test-install.ps1 -ReleaseDir DIR` installs the Windows binary from such a directory
  instead of building one.

## Documentation

The [documentation index](README.md) lists every page. The README is a landing page of at most
about 250 lines: it links to the pages under `docs/` and holds no reference tables of its own, so
add new material to a page in `docs/` (see [the layout](README.md#how-the-docs-are-organized)) and
link it from the index.

`scripts/linkcheck` (standard library only, no network) reads every Markdown file of the
repository and fails when a relative link points at a file that does not exist, with the wrong
case (GitHub is case-sensitive), or at a `#fragment` that is not a heading of the target page
(GitHub's anchor rules, including `-1` suffixes for repeated headings). Links to `http(s)` pages
are not checked, so that CI does not depend on other sites.

```sh
go run ./scripts/linkcheck          # run from anywhere in the repository
```

`scripts/check.sh` runs it, and so does the `docs` job of CI.

### Executable docs

The commands that the README ("Try it in 60 seconds" and "Quick start"), `docs/getting-started.md`
and `docs/onboarding.md` tell a reader to type are run by `go test ./e2e -run TestDocsExecutable`,
against the binary the test builds, and the output the pages show is compared with what the commands
print. `docs/quickstart.md` is picked up as soon as it exists. A page that drifts from the binary
fails with the file and line of the page. `-run TestCLIReferenceMatchesHelp` does the same for
[`docs/reference/cli.md`](reference/cli.md): every command, subcommand and flag it names exists, and
every command and flag the binary has is on the page or on a short list of flags left out on purpose.
Both take about two seconds and run in the `test` job on Linux, macOS and Windows.

A page opts in with one marker comment in front of each fenced block (GitHub does not show it):

````markdown
<!-- doctest: run -->
```sh
agent-tag keygen
# created owner key 56475aa75463      <- a comment under a command is the output the page shows
```
````

| Marker | Block | Meaning |
| --- | --- | --- |
| `<!-- doctest: run [fresh] [agent] [exit=N] [skip=WORD,...] -->` | `sh` | Run the commands in order. `fresh` starts with a new account; the state otherwise carries over from block to block of a page. `agent` keeps an agent under the current tag running (a copy of the test binary named `claude`) while the block runs, for `agent-tag list`. `exit=N` is the exit status of the last command (125 for a refused `run`); the others must exit 0. `skip=` lists commands not to run, by first word (`go`) or subcommand (`top`). |
| `<!-- doctest: output [unix] [cmd: COMMAND] -->` | `text` | The shown text is the output of the last command that ran; `cmd:` runs that command first (`<!-- doctest: output cmd: agent-tag help verify -->`). `unix` compares it on Linux and macOS only: the output names Unix paths, modes and files that Windows prints differently, and the command still runs there. |
| `<!-- doctest: skip REASON -->` | any | Not tested, and why (it needs the network, Docker, a terminal or the shell's own directories). |

Every `sh` and `text` block of the pages in scope needs one of the three, so that a new block cannot
go untested unnoticed, and the test fails on a marker that is followed by no block.

What the test does:

- **A sandbox account.** `HOME`, `USERPROFILE`, the XDG directories and `%APPDATA%` are empty temporary
  directories, with an empty `.claude/` in the home so that `init` finds an agent; `AGENT_TAG_*` is not
  inherited. Nothing of the account that runs the test is read or written.
- **No agent installed.** After `--`, `claude` becomes `sh -c "echo hello"` (`cmd /c echo hello` on
  Windows), as the pages themselves suggest. The id that a page shows is replaced with the id the
  sandbox issued.
- **Tolerant output.** Every line the page shows must be a line of the real output, in order; the real
  output may have more. Ids, key ids, fingerprints, signed tokens, times, dates, process ids, the host,
  the account and the home directory are placeholders (the platform's state directory, `~/Library/Application Support` or `%APPDATA%`, is `~/.config`), white space is one space, a shown line with `...`
  has to match only up to the `...`, a line that is only `...` matches anything, and the prompt lines of a
  terminal transcript and `$ command` lines are not compared (the transcript in
  [Onboarding](onboarding.md#agent-tag-init) is compared with the output of `init --yes` with the same
  answers).

To change what a page shows, change the page; to change a command's output, run the test and fix the
page lines it names. The CLI reference check has one more file,
`e2e/testdata/cli-flags-undocumented.txt`: the flags the page leaves out (it says "main flags").
A new flag has to be on its row or on that list, and a line goes when the page documents the flag
(`AGENT_TAG_UPDATE_CLI_BASELINE=1 go test ./e2e -run TestCLIReference` rewrites it). `--json` and
`--home` are described once, in the introduction of the page.
