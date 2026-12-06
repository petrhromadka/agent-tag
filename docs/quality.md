# Code quality and supply-chain checks

What CI checks about the code and the way it is built, beyond "the tests pass", how to run each
check on your machine, and how to answer it when it fails. All of it is free, runs on GitHub's own
runners and needs no token, secret or account at another service.

| Check | What it finds | Workflow | Locally |
| --- | --- | --- | --- |
| [golangci-lint](#static-analysis) | Bugs, unchecked errors, insecure patterns, style drift | `lint.yml` | `scripts/lint.sh lint` |
| [govulncheck](#vulnerabilities-in-dependencies-and-the-toolchain) | Known vulnerabilities the code actually calls, in the Go toolchain or a module | `govulncheck.yml` | `scripts/lint.sh vuln` |
| [CodeQL](#codeql) | Data-flow security bugs | `codeql.yml` | (GitHub only) |
| [Fuzzing](#fuzzing) | Panics and wrong answers on hostile input in the tag and signature parsers | `fuzz.yml` | `scripts/fuzz.sh` |
| [Coverage](#coverage) | Code no test runs | `ci.yml` (Linux) | `scripts/coverage.sh` |
| [Flake hunt](#flake-hunt) | Tests that fail now and then, on Windows | `flake-hunt.yml` | `go test -count=50 -run <test> <package>` |
| [Pinned actions](#pinned-actions-and-token-permissions) | Workflow steps that can change under you; tokens with more rights than a job needs | `lint.yml` | `scripts/lint.sh workflows` |
| [Dependency updates](#dependency-updates) | Outdated Go modules, actions and base images | Dependabot | (GitHub only) |
| [OpenSSF Scorecard](#openssf-scorecard) | A grade for the supply-chain practices above and more | `scorecard.yml` | (GitHub only) |

## Static analysis

`scripts/lint.sh lint` builds the pinned golangci-lint (the version is in the script and nowhere
else, and nothing is added to `go.mod`) and runs it over the code three times, for Linux, Windows
and macOS, because each platform has files of its own (`proc_windows.go`, `proc_darwin.go`, ...) that
one run never sees. `.golangci.yml` is the configuration. It starts from golangci-lint's `standard`
set (errcheck, govet with every analyzer but two, ineffassign, staticcheck, unused) and adds
linters for the classes of bug this code base is exposed to, because it parses untrusted input,
handles keys and signatures, reads and writes files and speaks HTTP:

| Linter | Why it is on |
| --- | --- |
| `gosec` | Weak crypto and randomness, loose file modes, subprocesses built from variables, unsafe |
| `errorlint`, `nilerr`, `errname` | Error handling: `%w` and `errors.Is` instead of `%v` and `==`, a nil returned next to an error |
| `noctx`, `bodyclose` | HTTP requests and listeners without a context, response bodies that leak |
| `bidichk`, `asciicheck` | Hidden bidirectional or non-ASCII characters in source (Trojan Source) |
| `intrange`, `copyloopvar`, `predeclared`, `unconvert`, `usestdlibvars`, `perfsprint`, `exptostd` | Current Go idiom and shadowed built-ins |
| `makezero`, `durationcheck`, `reassign`, `wastedassign`, `asasalint`, `nosprintfhostport` | Small bugs that compile |
| `misspell`, `nolintlint`, `gocheckcompilerdirectives` | Spelling, and `//nolint` comments that name no linter or give no reason |

The rule for the configuration is that **a finding is fixed in the code**, not waived. Anything
that stays is one of:

- A reasoned entry in `.golangci.yml`: `gosec` G304 and G703 (a CLI opens the paths its arguments
  name; the files that matter are opened through `internal/safefile`) and G104 (errcheck owns
  unchecked errors), and `gosec` and `noctx` in `_test.go` files (fixtures in a temporary directory,
  throwaway servers on loopback).
- A single line with `//nolint:<linter> // <reason>`, for example a public tag file written with
  mode 0644 because other accounts read it, SHA-1 printed because EDRs print SHA-1, or retry jitter
  that needs spread and not unpredictability. `nolintlint` rejects one without a reason, and a
  review should reject a reason that only restates the warning.

When adding code, run `scripts/lint.sh lint` before pushing. To bump the linter, change the
version in `scripts/lint.sh`, fix what the new version finds in the same pull request, and say so
in its description.

## Vulnerabilities in dependencies and the toolchain

`scripts/lint.sh vuln` runs [govulncheck](https://go.dev/doc/security/vuln/): it reads the Go
vulnerability database and reports only the vulnerabilities in code the program can reach, in the
modules it uses *and in the standard library of the compiler that builds it*. The `govulncheck`
workflow runs it on every push and pull request and once a week, because the database changes
without a commit.

The first run found one: GO-2026-6859, a crash of the HTTP/1 server in `net/http` fixed in
go1.27.4, in a package that the gateway, the dashboard and the registry client all use. The pinned
toolchain moved from go1.27.3 to go1.27.4 (`go.mod`, the `golang` image in
`packaging/docker/Dockerfile`, the release documentation in [Install](install.md)). A finding in
the toolchain is fixed the same way each time: change the `toolchain` line, the image tag and its
digest, and the documented version together, because `scripts/build-release.sh` refuses a Go that
`go.mod` does not name.

## CodeQL

`codeql.yml` runs GitHub's CodeQL for Go with the `security-extended` queries on every push to
`main`, every pull request and once a week, and reports under Security > Code scanning. It is the
"advanced" setup (a workflow file), so the repository's default setup for CodeQL must stay off;
GitHub refuses the upload of one of the two otherwise.

**The job fails on an open high or critical alert.** After the analysis is uploaded and processed, a
step asks the code scanning API for the open CodeQL alerts of the ref the job analyzed and
[`scripts/codeql-gate.sh`](../scripts/codeql-gate.sh) fails when one has GitHub's `high` or `critical`
security severity (a score of 7.0 or more). So a pull request that adds such a finding is red, and
`main` and the weekly run go red when a new CodeQL query finds one. An alert that was dismissed in the
UI (a false positive, with its reason) does not count, which is why the gate reads the alerts and not
the SARIF file, where a dismissed result still appears. Alerts of lower severity, and the Scorecard
alerts (which come from a different tool), are shown and do not fail the job. The gate has a test
(`scripts/test-codeql-gate.sh`) that the job runs first. A fork's pull request has a read-only token
and no upload, so the step is skipped there. The job is red; it is not a merge condition until a
branch ruleset requires it (a repository setting, [OpenSSF Best Practices](openssf-best-practices.md#what-only-the-owner-can-do)).

**A finding is fixed in the code.** The first scan found five alerts of the rules
`go/unsafe-quoting`, `go/clear-text-logging` and `go/incorrect-integer-conversion`; what was done
with each is in [the evidence page](openssf-best-practices.md#code-scanning-findings-of-v70). A
finding that is a false positive is explained in a comment next to the code, and dismissed in the UI.

## Fuzzing

Native Go fuzzing (`func FuzzXxx(f *testing.F)`) tests the code that reads bytes it does not
control. A fuzz target is also an ordinary test: `go test ./...` runs its seeds, which are the spec's
worked examples and a few malformed inputs, on every platform.

| Target | Package | Property |
| --- | --- | --- |
| `FuzzParse` | `internal/tag` | `Parse` never panics; what it accepts validates, is recognized by `IsToken` and parses to the same payload again |
| `FuzzVerify` | `internal/tag` | With the spec's key trusted, `Verify` accepts only the payloads that key signed, and every refusal wraps one of the documented sentinel errors |
| `FuzzParseSignedDocuments` | `internal/tag` | The parsers of registry indexes, trust bundles, revocation lists, delegations, launch certificates and key encodings never panic |
| `FuzzParseSignature` | `internal/httpsig` | `Parse` of `Signature-Input` and `Signature` never panics; what it accepts is 64 bytes with supported components, and its parameters serialize and parse back to the same inner list |
| `FuzzCheckContentDigest` | `internal/httpsig` | The digest of a body always passes for that body; a field without a `sha-256` member never passes |
| `FuzzSignVerify` | `internal/httpsig` | What `Sign` emits for any method, target and header value, `Parse` reads and `Verify` accepts |
| `FuzzJWS` | `internal/jose` | `ParseJWS` and `Verify` of any token never panic, under any key set; a token that verifies had a signature of a listed key and an allowed algorithm, and flipping a byte of a verified token stops it verifying |
| `FuzzKeySet` | `internal/jose` | `ParseKeySet` of any JWKS or SPIFFE bundle never panics, and every key it keeps is public, of a supported type and curve |
| `FuzzCardSign` | `internal/card` | For any Agent Card `Parse` accepts, signing and adding the signature leaves the signed payload, name and provider unchanged, and the signature verifies with the signing key and no other |
| `FuzzCardVerify` | `internal/card` | `Verify` of any card never panics, and a signature it accepts has a key, `EdDSA` and a `kid` |
| `FuzzSigAgent` | `internal/card` | A Signature Agent Card that `Build` writes always passes `CheckSigAgent`; strings that are not UTF-8 are refused, not rewritten |

`scripts/fuzz.sh [--time 20s] [target-regexp]` finds every target and mutates each in turn. The
`fuzz` workflow runs it for 15 seconds per target on every push and pull request and for 5 minutes
per target once a week (`workflow_dispatch` takes a time). The targets found no defect in their
first minutes; they pin the properties above for the next change.

When a target fails, Go writes the input to `testdata/fuzz/<Target>/<hash>` in the package. Fix
the code, commit that file with the fix, and `go test` runs it from then on. In CI the file is
attached to the run as the `fuzz-crashers` artifact.

## Coverage

On Linux, the `test` job of CI runs `scripts/coverage.sh` instead of a plain `go test`, with the
same tests and the same environment:

- the tests run with `-coverpkg=./...`, so a package is credited for what the tests of other
  packages run through it;
- the end-to-end tests build the binary they drive with coverage instrumentation (the build reads
  `AGENT_TAG_E2E_COVERDIR`, `e2e/e2e_test.go`), so that commands run as real processes count too;
  without it, `internal/cli` would look nearly untested;
- the two profiles are merged, and the script prints a table per package, lowest first, into the job
  summary of the run, and attaches `cover.out`, `cover.html` and `summary.md` as the `coverage`
  artifact. Nothing is uploaded anywhere else.

Run `scripts/coverage.sh` locally (it writes to `coverage/`, which Git ignores) and open
`coverage/cover.html` to see which lines a change leaves untested. The number is a map, not a
goal: no threshold fails the build. The end-to-end fleet scenario and the platform files that only
run on Windows or macOS (the job measures Linux) are why some packages read low.

## Flake hunt

A test that fails one run in twenty is a defect of its own, and on `main` they all failed on the
Windows runner: its process ids are reused within seconds, it starts processes slowly and it is
shared. `flake-hunt.yml` repeats tests there with `go test -json -count=N`:

- **every Monday**, every test of the `e2e` package 20 times (about 20 minutes);
- **by hand** (Actions, *flake-hunt*, *Run workflow*): the packages, a `-run` pattern and the count
  you give;
- **in a pull request** that edits the workflow or one of the three tests that were flaky
  (`TestApprovalHook`, `TestApprovalEndsAfterItsTime`, `TestAttachContract`), those tests 50 times,
  so a change to a flaky test comes with 50 green runs.

The job summary lists each failed test and how many of the runs it failed in; with a `-run` pattern
it also counts the passes of each test. A failing run attaches the `go test -json` output and the
output of every failed test as the `flake-hunt-failures` artifact (30 days). Nothing opens an issue.

The three tests were flaky for these reasons, which is what to look for in the next one:

- **A time limit counted in whole seconds.** `approve --ttl 1s` signed `exp` as the truncated second,
  so an approval signed late in a second lasted a few milliseconds, and a slow runner refused the
  retry. The end is now rounded up (`approvalWindow`), the CLI takes its clock from the `App` so the
  unit test sets the time instead of sleeping, and the end-to-end test that needs real time uses a
  3 s approval and waits 4.2 s.
- **A process id used twice.** The launch log and `list` keep the records of every earlier case,
  and Windows gives a new process an old id, so a lookup by process id returned the previous
  case's row. The attach test finds its record and its row by process id and session.
- **A wall-clock assertion on a loaded machine** (the 100 ms of `attach`, v30), kept as a 1 s limit.

Run one locally the same way: `go test -count=50 -run '^TestApprovalHook$' ./e2e`. Linux does not
reuse process ids quickly and starts processes fast, so a flake that needs Windows may not show
there.

## Pinned actions and token permissions

Every `uses:` in `.github/workflows` names a full commit SHA with the version in a comment:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    persist-credentials: false
```

A tag such as `v7` can be moved to other code after the fact; a commit cannot. Every workflow sets
`permissions:` at the top (read-only `contents` unless a job needs more, and then the job asks for
exactly that: `security-events: write` for code scanning), and `actions/checkout` does not leave the
token in `.git/config`. `scripts/lint.sh workflows` fails a pull request that adds an unpinned
action or a workflow without `permissions:`. To pin a new action, look up the commit of its
release tag (`gh api repos/<owner>/<repo>/commits/<tag> --jq .sha`) and write the tag next to it.

## Dependency updates

`.github/dependabot.yml` opens one weekly pull request per ecosystem: Go modules (`golang.org/x/*`
grouped), GitHub Actions (SHA and version comment updated together) and the base images of
`packaging/docker/Dockerfile`, and the pip requirements of [`scripts/requirements`](../scripts/requirements)
(the one Python tool of `scripts/validate-integrations.sh`, `check-jsonschema`, pinned by version and
hash with every package it needs, and installed with `--require-hashes`, which is what Scorecard's
Pinned-Dependencies check looks for). GitHub opens security updates at once, outside that schedule. The
Go image is excluded on purpose: it moves with the `toolchain` line of `go.mod`, which a person
bumps together with the Dockerfile and [Install](install.md) (see
[above](#vulnerabilities-in-dependencies-and-the-toolchain)). The pinned versions of golangci-lint
and govulncheck in `scripts/lint.sh` are not seen by Dependabot either; check them when you touch
that script.

## OpenSSF Scorecard

`scorecard.yml` runs the [OpenSSF Scorecard](https://scorecard.dev) on every push to `main`,
when branch protection changes and once a week. It grades the practices on this page (pinned
dependencies, token permissions, dependency updates, fuzzing, code scanning, a security policy,
reviews) and publishes the result to the badge in the README and to Security > Code scanning.
Checks that read repository settings need an administrator token that the workflow does not have,
and show `?`; that is expected. The score is advice about the repository's practices, not a
statement about the code.
