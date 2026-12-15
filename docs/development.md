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
scripts/fuzz.sh       # every fuzz target for 20 s each (--time to change, --shard K/N, --since BASE, --check-docs); `go test` already runs their seeds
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
  target twice on another runner (`scripts/check-reproducible.sh --packages`) and requires the same
  bytes, between its two builds and with the candidate (`same-bytes`), the last `test` slice on Linux
  and macOS runs `scripts/test-install.sh` against a release built from the tree, `install-ps1` runs
  `scripts/test-install.ps1` against the Windows binary of the candidate, and `gateway-image`
  builds `packaging/docker/Dockerfile` and compares its binary with the candidate's, and the
  `linux packages` jobs install the candidate's `.deb` and `.rpm` in Debian, Ubuntu, Fedora and
  Rocky Linux containers ([Install](install.md#linux-packages-and-archives)). The
  `release-scripts` job lints the workflows with actionlint and
  runs `scripts/test-release.sh` (the version a release reports, the release notes taken from a
  changelog, and `scripts/verify-release.sh` on a release signed with a throwaway key); the release
  workflow itself runs for a tag or by hand, see [Releasing](releasing.md). How the jobs fit
  together, which ones a documentation change skips and what the timeouts are is under [CI](#ci).

## CI

`.github/workflows/ci.yml` (and `lint.yml`) run on a pull request, on a push to `main` and on a merge
group, so a merge queue can be switched on later without a change to the workflows; `ci.yml` also
runs once a week on `main`. The settings of
the repository (required checks, a merge queue) are not part of the workflow; they are the owner's call.

| Job | What it runs | Runs when |
| --- | --- | --- |
| `changes` | `scripts/ci-changes.sh`: is every changed file documentation (`code`), can a changed file behave differently on macOS (`macos`) | always (about 10 s) |
| `documentation links` | `go run ./scripts/linkcheck` | always |
| `tests that read the Markdown` | the packages whose tests name a `.md` file, and the end-to-end tests of the pages and of the CLI reference | only for a documentation-only change |
| `test (ubuntu-latest, 1/3 to 3/3)`, `test (windows-latest, 1/3 to 3/3)`, `test (macos-latest, 1/1)` | `scripts/test-shard.sh K/N`: a slice of the end-to-end tests, and in slice 1 the tests of every other package (coverage on Linux); gofmt, vet and build in slice 1, the scripted `init` and the fleet scenario in slice 2, `scripts/test-install.sh` (install.sh) in the last slice on Linux and macOS | code changed |
| `coverage (linux, merged)` | `scripts/coverage.sh --merge` over the three Linux slices: the table per package in the job summary, the `coverage` artifact | after the tests |
| `race detector (unit packages, linux)` | `go test -race -count=1` over every package except `e2e` | code changed |
| `release candidate (six targets, archives, packages, built once)` | `scripts/build-release.sh --packages` for all six targets (binaries, archives, `.deb`, `.rpm`), the packaging templates; uploads the `release-candidate` artifact (`dist/` and `packaging/`) | code changed |
| `reproducible release build` | `scripts/check-reproducible.sh --packages`: build A with the job's cache, build B in a copy of the tree with an empty cache, compare every byte (packages included), then the control build | code changed (beside the candidate, not after it) |
| `release candidate and reproducible build agree (two runners)` | the `SHA256SUMS` and `BUILD-INFO` hashes of the candidate and of build A, from the outputs of the two jobs, must be the same | after both |
| `linux packages (amd64; Debian 13, Ubuntu 24.04, Fedora 45, Rocky Linux 9)`, `linux packages (arm64; Debian 13, Fedora 45)` | `scripts/test-packages.sh` in a container of each, side by side: install the candidate's `.deb` or `.rpm`, check the files, run it, remove it | after the candidate |
| `install.ps1 (powershell, pwsh)` | `scripts/test-install.ps1 -ReleaseDir`: the candidate's Windows binary, installed and refused | after the candidate |
| `gateway image (distroless)` | the image is built from the candidate's `BUILD-INFO` and its binary is compared with the candidate's | after the candidate |
| `wazuh`, `KQL`, `Elastic`, `Sigma`, `RFC 9421`, `Sysmon`, `release scripts`, `demo lab` | as before | code changed |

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
  and the real names are never created), so `test` and `linux-packages` always run, on a
  Linux runner, and skip their steps.
- **Slices.** The end-to-end tests of `e2e/` are one package that runs its tests one after the other
  (about three minutes on Linux and Windows, five on macOS), so `scripts/test-shard.sh` deals its
  top-level tests, sorted by name, round robin over three jobs on Linux and Windows (slice 1, which
  also runs every other package, takes one test for every two of each other slice); every test is in
  exactly one slice. `scripts/test-shard.sh K/N --list` prints the `-run` pattern of a slice, and
  `go test ./e2e -run "$(scripts/test-shard.sh 2/3 --list)"` runs it locally.
- **macOS** runs the whole suite in one job (`1/1`). GitHub is short of macOS runners (December
  2026): the job waited about five minutes for one, a second macOS job waited longer or was cancelled
  after fifteen minutes without starting ("not acquired", re-run it: nothing in it ran). So a pull
  request runs the macOS job only when `scripts/ci-changes.sh` says `macos=true`: a changed file of
  a platform package (`internal/proc`, `codesign`, `hostid`, `safefile`, `policy`, `respond`,
  `integrate`, `managed`, `tui`), of the release, packaging and install machinery or of CI itself,
  `go.mod` or `go.sum`, a file whose name says `darwin`, `macos`, `launchd`, `brew`, `_unix`, `_bsd`
  or `_other`, or a Go file that mentions darwin or has a build constraint for unix or against
  Windows or Linux. Otherwise the job (`test-macos`, the steps of `test` through a YAML anchor) is
  skipped and reports success under its own name, and the coverage merge never waits for it. A push to `main`, the merge queue and the weekly run (`schedule`, Wednesdays) always run
  it, so a macOS failure that a pull request did not run shows on `main` in the run of the merge.
- **Build cache.** Every job that compiles Go installs it through `.github/actions/go`, with a cache
  of its own (`cache: race`, `cache: test-1`, ...) of `GOCACHE` and `GOMODCACHE`. A push to `main`
  saves it under a key that ends with the commit; a pull request and a merge group restore the newest
  one of `main` and never save, so nothing a pull request builds reaches `main`'s cache. Go checks
  every cache entry by content, so a cache only saves time and never changes a result. The release
  workflow does not use it.
- **Fuzzing** (`fuzz.yml`) on a push or pull request mutates only the targets whose package's tests
  build a package that the change touches (`scripts/fuzz.sh --since`); a documentation change fuzzes
  nothing, a change of `go.mod` everything, and a job is started per eight targets, so that a small
  change takes one runner instead of eight. The weekly run fuzzes every target in eight jobs.
- **Fewer jobs.** An account runs at most 20 jobs at once (5 on macOS), and every workflow of a pull
  request draws from that: the Linux packages are tested in one job per architecture (the containers
  run side by side), `install.ps1` in one job for both PowerShell editions.
- **Concurrency.** A newer push to a pull request cancels the run in progress; a run of `main` and of
  a merge group is never cancelled. The workflow `lint` cancels superseded runs as it did before.
- **Timeouts.** Every job has `timeout-minutes`, two to three times the slowest of the last ten runs
  on `main` (December 2026) and at least five minutes: 15 for `reproducible` (which builds the
  packages again), 12 for a slice of `test`, `KQL` (its pull of the emulator image can stall, and is
  stopped after three minutes and tried again), the release candidate and `release scripts`, 10 for
  `install-ps1`, `linux packages` and `race`, 8 for the container and Windows jobs, 5 for the quick ones. A hung test
  costs that, not the six hours of GitHub's default.
- **The race detector** covers the unit tests of every package (the gateway, the sidecar, `watch`
  and the dashboard are concurrent). The end-to-end tests drive a separate binary built without
  `-race`, so they are not part of it.
- **The release candidate** is the output of `scripts/build-release.sh`, built once per run, so a
  target that does not compile fails there. The script builds the targets at the same time. Run
  `scripts/check-reproducible.sh --use-a DIR` to check a build you already have; without the flag it
  builds A itself, as CI and the release workflow do.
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

### Documentation site

The same Markdown is also built into a static site with a sidebar, search, light and dark colours and
a page per manual page. It is built and checked in CI and not published (a repository decision for the
owner, [limits](limits.md#documentation-site-v74)).

```sh
scripts/build-docs.sh              # about 30 seconds; open dist/docsite/site/index.html
scripts/build-docs.sh /tmp/site    # somewhere else
```

It needs Go, and `uv` or `python3` with `venv` (3.11 or newer). The first run installs the generator,
[Zensical](https://zensical.org) 0.1.5, from `scripts/requirements/docs.txt` into `dist/docsite/venv`
by version and hash (Dependabot's `pip` entry for `scripts/requirements` proposes new versions). The
`docs` workflow runs the script and uploads the folder as the `documentation-site` artifact; unpack it
and open `index.html` from disk, no server and no network.

| Light, 1280 px, search from a folder | Dark, 1280 px | Phone, 390 px |
| --- | --- | --- |
| ![The documentation site with the search open: results for "revocation" with the section of each page](img/site/docsite-search-1280-light.png) | ![The Reconcile page in dark colours with the sidebar and the table of contents](img/site/docsite-reconcile-1280-dark.png) | ![The Reconcile page on a phone in light colours](img/site/docsite-reconcile-390-light.png) |

Nothing under `docs/` is changed for the site, so the pages read on GitHub as they always did. The
script runs three steps (`go run ./scripts/docsite stage` and `check`, standard library only):

1. **Stage.** The pages are the Markdown files of `docs/` and the ones that `docs/` links to (the
   README of `rules/`, `examples/`, `catalog/` and `deploy/azure-function/`, `CONTRIBUTING.md`,
   `SECURITY.md`, `CHANGELOG.md` and so on), copied to `dist/docsite/docs` with their relative links
   rewritten: a page to its place in the site, an image or a file of `docs/` to its copy, and
   anything else in the repository (source files, directories, the README, the test data) to GitHub
   on `main`. The navigation is [`docs/README.md`](README.md): its sections are the sections of the
   sidebar and the first link of each table row is a page (the other pages a row links to, such as
   the connector pages, are nested under it). A page that no row links to is listed under "Also in the
   repository" and the script says so. The 85 manual pages of `docs/man` are converted from roff to
   Markdown, with their references to each other as links, and listed on one index page. The copies
   are adjusted where the generator's Markdown (Python-Markdown) and GitHub's (CommonMark) disagree
   (`scripts/docsite/mdfix.go`: nested lists indented to four spaces, a blank line before a list, a
   `\|` in a code span of a table).
2. **Build.** `zensical build --strict` with the generated `zensical.toml`: the offline plugin, no web
   fonts, no widget that asks GitHub for its stars, no analytics, GitHub's heading anchors
   (`pymdownx.slugs`), and the extensions that render the same on GitHub (tables, fenced code, autolinks,
   `~~strike~~`; the generator's other defaults would turn `-->` into an arrow and `$HOME` into math).
3. **Check.** `go run ./scripts/docsite check` reads every HTML page and fails on a link or image that
   does not resolve, a `#fragment` that is not an id of its page, an address that starts with `/`, a
   script, stylesheet or image loaded from the network, a source page without its HTML page, a page that
   is not in the search index, an index entry that points nowhere, and a missing search worker or
   `file://` shim. Links to web pages are not followed, so CI does not depend on other sites.

Add a page the usual way: write it in `docs/`, link it from the index (`docs/README.md`), and run
`go run ./scripts/linkcheck`. To update the generator, change the version in
`scripts/requirements/docs.in`, run the `uv pip compile` command in that file and rebuild. The one file
of the site that is not generated is `scripts/docsite/iframe-worker-shim.js`, the 1.4 KB shim
(iframe-worker 1.0.4, MIT, `iframe-worker.LICENSE`; the npm tarball's SHA-256 is in the comment of
`scripts/docsite/stage.go`) that lets the search of a site opened from a folder run its worker; the
generator would fetch it from unpkg.com on every page view. To update it, `npm pack iframe-worker`,
take `shim/index.js` unchanged and record the new tarball hash.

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
