# Contributing to agent-tag

Thank you for looking at agent-tag. Bug reports, detection rules, new agents for the catalog,
documentation fixes and code are all welcome. This page says how to set up, what a good change
looks like and how the project is versioned. By taking part you agree to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

Questions and usage help: [SUPPORT.md](SUPPORT.md). A security problem: [SECURITY.md](SECURITY.md)
(do not open a public issue for it).

## Before you start

- **Small fixes** (a typo, a broken link, a wrong flag in the docs, a clear bug with a test): open
  a pull request directly.
- **Anything larger** (a new command, a new input format, a change to the tag format or a verdict):
  open an issue first, using the [feature request](.github/ISSUE_TEMPLATE/feature_request.yml)
  form, so the design can be agreed before you write the code. The format is a public contract
  ([the specification](docs/spec.md)); changes to it need the most care.
- **A new agent for the catalog** or **a detection rule** has its own issue form and its own
  recipe, below.
- Read [Limits and test status](docs/limits.md) first. agent-tag is attribution and inventory,
  not authentication, and the documentation says so on purpose. A change must not make a page claim
  more than the code proves.

## Development setup

You need:

- **Go.** `go.mod` says `go 1.26.0` and pins `toolchain go1.27.4`. With Go 1.21 or newer the
  `go` command downloads the pinned toolchain by itself the first time (`GOTOOLCHAIN=auto`, the
  default). Release builds refuse any other compiler, so that a build can be rebuilt by anyone
  ([Install](docs/install.md)).
- **git** and **bash**. The scripts in `scripts/` are bash; on Windows use Git Bash or WSL for them.
  The Go tests need neither.

Optional, for the tests that need them (each test skips when its tool is missing, and CI runs all
of them): `groff` (man pages), `zsh`, `fish` and PowerShell (shell completion), `osqueryi` (the
osquery pack) and Docker (the rule validation jobs below).

```sh
git clone https://github.com/petrhromadka/agent-tag.git
cd agent-tag
go build -o agent-tag ./cmd/agent-tag     # the binary is git-ignored
scripts/check.sh                          # everything CI runs on every OS, in one command
```

While you try the CLI by hand, point `AGENT_TAG_HOME` at a throwaway directory so that you never
touch your real keys (the [CLI reference](docs/reference/cli.md) describes the state directory):

```sh
export AGENT_TAG_HOME="$(mktemp -d)"
./agent-tag init --yes --owner "Me" --agent test-bot --kind claude-code
```

### Design constraints

These are not up for negotiation in a normal pull request ([Development](docs/development.md#design-constraints)):

- One static binary for Linux, macOS and Windows.
- **No new Go module dependencies.** The module uses the standard library, `golang.org/x/sys` and
  `golang.org/x/term`. A change that needs another module needs an issue and a strong reason first.
- No telemetry. The only network use is what the commands document (`pull`, `reconcile --from`
  and `--push`, `run --proxy`, `gateway`).
- Secrets only from the environment or files, never as literals, and never in any output.
- Every change keeps working on Linux, macOS and Windows. Paths, file modes, line endings and
  signals are where it usually goes wrong; CI runs all three.

## Checks

```sh
scripts/check.sh
```

runs, in order: `gofmt -l` (fails when a file is unformatted), `go vet ./...`, the documentation
link check (`go run ./scripts/linkcheck`) and `go test -count=1 ./...`. A pull request is not
reviewed until it passes, and CI repeats it on Linux, macOS and Windows. While you work, run one
package or one test instead of everything:

```sh
go test ./internal/reconcile
go test ./e2e -run TestFleetScenario -count=1
```

CI also runs `scripts/lint.sh` (golangci-lint for Linux, Windows and macOS, govulncheck, and a check
that every workflow action is pinned to a commit) and fuzzes every parser of untrusted input
(`scripts/fuzz.sh`; a new target needs a row in the table of `docs/quality.md`). Run `scripts/lint.sh lint` before you push Go code: it builds the pinned
golangci-lint, and a finding is fixed in the code rather than waived
([Code quality and supply-chain checks](docs/quality.md)).

[`.editorconfig`](.editorconfig) describes the whitespace rules (tabs in Go, two spaces elsewhere,
LF line endings, a final newline). `gofmt` is the authority for Go.

### Test layout

Tests sit next to the code they test; there is no separate test tree except `e2e/`.

| Where | What it tests |
| --- | --- |
| `internal/<package>/*_test.go` | Unit tests of each package. Table-driven where it reads well. |
| `internal/*/testdata`, `internal/cli/testdata/golden` | Fixtures and golden files, compared byte for byte (and kept LF in Windows checkouts by `.gitattributes`). A package's tests take `-update` to rewrite its goldens; review the diff before you commit it. |
| `internal/telemetry/<format>/testdata` | One synthetic export per EDR input format with its golden output. Exports are written from vendor documentation; none comes from a live tenant. |
| `internal/reconcile/scenario` | The shared keys, tags and expected verdicts that every format's fixtures describe. |
| `e2e/` | Drives the **real binary** the way a user does: keygen, issue, run, scan, reconcile, report, the gateway, the dashboard, the terminal UI on a pseudo-terminal. Add a test here for any change a user can see. |
| `rules/` (`go test ./rules`) | Every detection rule is checked against the agent catalog, the Wazuh samples against the launch log format and the generated blocks against `cmd/rulegen`. |
| `scripts/validate-*.sh` | The rule and interop jobs that need other software: KQL in the Kusto emulator, Sigma conversions, Wazuh in a `wazuh-manager` container, Elastic in an Elasticsearch container, RFC 9421 with an independent Python library, and a scripted first run of `agent-tag init`. They need Docker or Python and skip when it is missing, except in CI, where a missing tool fails the job. |

A bug fix starts with a test that fails for the bug, ideally an `e2e/` test that shows it the way a
user meets it, and then the fix. A new feature comes with the tests that would catch its removal.
Tests must not depend on the wall clock beyond what the thing under test is about, on the order
they run in, or on a network (use `httptest` servers on loopback). If you find a flaky test, fix it
or say so in the pull request; do not retry it until it passes.

### Generated files

Some files are written by a program and a test fails when they drift. Regenerate them, never edit
them by hand:

| Files | Regenerate with |
| --- | --- |
| The agent lists in `rules/` (between `GENERATED` markers), `catalog/README.md` and `docs/attach.md` blocks | `go run ./cmd/rulegen` |
| `docs/man/*.1` | `scripts/gen-man.sh` |
| Golden screens, reports and outputs | `go test ./<package> -update` |

## Making a change

1. **Branch** from an up-to-date `main`. Name it after the change (`fix-revoked-list-rollback`,
   `add-zed-agent`).
2. **Change the code and its docs together.** A new flag, command, output or file format is not
   done until the page that describes it is updated: the [CLI reference](docs/reference/cli.md)
   (a test fails for a command without a row), the man pages, and the feature page. Add new pages
   to the [documentation index](docs/README.md). The README is a landing page and holds no
   reference material.
3. **Run `scripts/check.sh`.**
4. **Commit** with a message that explains why. The first line is short and in the imperative
   (`Refuse a revocation list older than the one on record`); the body says what was wrong or
   missing and what the change does about it.
5. **Open a pull request** against `main`; the [template](.github/PULL_REQUEST_TEMPLATE.md) has
   the checklist. Keep it to one topic: unrelated clean-ups go in their own pull request.

### Pull requests

- The title says what changes for the user, in the form the history already uses: the version (if
  the change is a roadmap step), a short theme, a dash and a summary. For example
  `v24: Attach coverage - hooks for 11 more agents, rules generated from the catalog`. A fix or a
  small change has no version: `Fix: report escapes bidirectional controls in process names`.
- The description says what problem it solves, how you know it works (the commands you ran, a
  screenshot for anything visual) and **what you did not verify**. The project states what it has
  not tested (live tenants, live agents, other operating systems) and a pull request is held to
  the same standard.
- All CI jobs must be green before a merge. A failing job that looks unrelated is still yours to
  look at, or to report.
- The history of `main` is one commit per pull request, titled like the pull request; keep the
  title accurate.

## Recipes

### Report a bug well

Use the [bug report](.github/ISSUE_TEMPLATE/bug_report.yml) form. The most useful thing you can
add is the exact command, its output with `--json` where it has it, and `agent-tag version` and
`agent-tag doctor` output. Remove tag tokens, private keys and anything else you would not publish:
a signed tag is a replayable credential and the issue tracker is public.

### Add an agent to the catalog

The catalog ([`catalog/agents.json`](catalog/agents.json), [guide](catalog/README.md)) lists the
process names, install paths, model hosts and hook support of each agent, and the detection rules are
generated from it.

1. Open an issue with the [new agent](.github/ISSUE_TEMPLATE/new_agent.yml) form, or go straight to
   a pull request if you have the facts.
2. Every fact needs a source: the project's own documentation, manifest or source code, with the
   date you read it. A process name that "seems right" is not a fact.
3. Add the entry, then `go run ./cmd/rulegen` and `scripts/check.sh`. If the agent has a hook,
   add its row to `internal/integrate/support.go` (a test fails for an agent without one).

### Add or change a detection rule

The rule files and what CI validates for each are in [rules/README.md](rules/README.md).
Use the [detection rule request](.github/ISSUE_TEMPLATE/detection_rule.yml) form to propose one.

- Edit the SIEM or EDR language you know; say in the pull request which others need the same
  change. Sigma is the canonical form where it can express the rule.
- Agent names, hosts and markers come from the catalog through `cmd/rulegen`, not from copying
  them into a rule.
- Every rule header says that it was **not tested against a live tenant**, unless you did. If you
  did, say which product and version in the pull request.
- Run the validation script of your language if you can (`scripts/validate-kql.sh`,
  `validate-sigma.sh`, `validate-wazuh.sh`); CI runs them all.

### Add a command

[Onboarding](docs/onboarding.md#adding-a-command) has the checklist: one entry in the help table
(summary, example, description), a row in the CLI reference, a generated man page, completion and
`--json` where the command prints data. `e2e/surface_test.go` fails when any of them is missing.

## Versions and the roadmap

agent-tag is built in numbered **steps**, `v1`, `v2`, ... The number names a step of the
[roadmap](docs/roadmap.md), not a release: the only release so far is `v0.35.0`, and releases are
cut by a maintainer ([Releasing](docs/releasing.md#version-scheme)), so a step does not bump a
version number, and `agent-tag version` prints `dev` for a source build.
Each step is one change (or a few pull requests) that keeps CI green on all three operating
systems and closes a stated gap.

When your change is a roadmap step:

- Add a row to the Steps table in [docs/roadmap.md](docs/roadmap.md) (the version, the theme and
  what it closes) and a section below it that says what was built, what was decided differently
  from the plan and **what was not validated**. Honest "not done" lists are part of the standard.
- Add a section to the [changelog](CHANGELOG.md) under `Unreleased`.
- Add at most one line to the README capability table, with the details under `docs/`.

Other changes (fixes, wording, tests) go to the changelog's `Unreleased` section too when a user
would notice them, in the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) groups (Added,
Changed, Deprecated, Removed, Fixed, Security). The changelog is written by hand for readers, not
generated from commit messages.

Releases are made by a workflow when a maintainer pushes a `vX.Y.Z` tag, and
before 1.0 the minor version is the highest roadmap step the release includes
([Releasing](docs/releasing.md#version-scheme)). Contributors never need to cut one; see
[GOVERNANCE.md](GOVERNANCE.md) for who does.

## Licence

By contributing you agree that your contribution is licensed under the [Apache License 2.0](LICENSE),
the licence of the project.
