# OpenSSF Best Practices: the evidence for every passing criterion

The [OpenSSF Best Practices badge](https://www.bestpractices.dev/en) (the "passing" level) is a
self-certification: a maintainer answers a form of 67 criteria, each with a link to where the
answer can be checked. This page is the answer sheet for agent-tag. For each criterion it says what
the project does and links to the file, workflow or page that shows it, so that whoever fills in
the form (and whoever reviews the answers) copies from one place and every answer can be checked.

**agent-tag has not been registered for the badge.** Registering is an act of the repository owner,
under their account, at <https://www.bestpractices.dev/en/projects/new>; this page does not do it
and the README shows no badge. The same data, in the machine-readable form that tools read, is
[`SECURITY-INSIGHTS.yml`](../SECURITY-INSIGHTS.yml) in the repository root.

- **Criteria read:** the passing level (`/en/criteria/0`) of bestpractices.dev, and
  [`criteria/criteria.yml`](https://github.com/coreinfrastructure/best-practices-badge/blob/main/criteria/criteria.yml)
  of `coreinfrastructure/best-practices-badge` at commit `8749e9c` (2026-12-05), on 2026-12-06. The
  criteria change from time to time; if the form has a criterion this page lacks, the form wins.
- **State described:** `main` with this page, and the repository settings read through the GitHub API
  on 2026-12-06.
- **Answers:** **Met** (with the evidence), **N/A** (the criterion allows it, with the reason),
  **Maintainer** (a statement about a person's knowledge, which only that person can make, with the
  material that supports it) and **Not met** (a SUGGESTED or SHOULD criterion that agent-tag does not
  do, and what would close it). No MUST criterion is "Not met".

A [test](../e2e/openssf_test.go) keeps the page complete: every one of the 67 criteria has a row, and
every row has a link.

## Basics

| Criterion | Answer | Evidence |
| --- | --- | --- |
| `description_good` | Met | The first paragraph of the [README](../README.md) says what an agent tag is, what the CLI does with it and the problem it solves ([The problem](../README.md#the-problem)). |
| `interact` | Met | Obtain: [Install](install.md) and the README's [Try it in 60 seconds](../README.md#try-it-in-60-seconds). Feedback: the [issue forms](../.github/ISSUE_TEMPLATE) and [SUPPORT.md](../SUPPORT.md). Contribute: [CONTRIBUTING.md](../CONTRIBUTING.md). The README links all three ([Contributing and community](../README.md#contributing-and-community)). |
| `contribution` | Met | [Making a change](../CONTRIBUTING.md#making-a-change) and [Pull requests](../CONTRIBUTING.md#pull-requests): branch, change code and docs together, run `scripts/check.sh`, open a pull request against `main`; the [template](../.github/PULL_REQUEST_TEMPLATE.md) has the checklist. |
| `contribution_requirements` | Met | [Checks](../CONTRIBUTING.md#checks) (gofmt, vet, link check, tests, golangci-lint with a stated rule that a finding is fixed, not waived), [Design constraints](../CONTRIBUTING.md#design-constraints) and the [pull request checklist](../.github/PULL_REQUEST_TEMPLATE.md). |
| `floss_license` | Met | [Apache-2.0](../LICENSE). |
| `floss_license_osi` | Met | Apache-2.0 is [approved by the OSI](https://opensource.org/license/apache-2-0). |
| `license_location` | Met | [`LICENSE`](../LICENSE) in the root of the repository. |
| `documentation_basics` | Met | [Getting started](getting-started.md), the README's [Quick start](../README.md#quick-start), [`agent-tag init`](onboarding.md) and the [documentation index](README.md). The commands of these pages are run against the built binary in CI ([Development](development.md#executable-docs)). |
| `documentation_interface` | Met | The [CLI reference](reference/cli.md) and [output and exit codes](reference/output.md) (a test compares the reference with `agent-tag man`), the [specification](spec.md) of the formats, the [JSON schemas](schema) and the [man pages](man). |
| `sites_https` | Met | The repository, the releases and the issue tracker are on `https://github.com/petrhromadka/agent-tag`; the installers fetch over `https` and refuse plain `http` except to loopback ([What the check proves](install.md#what-the-check-proves)). The project has no site of its own. |
| `discussion` | Met | [GitHub issues](https://github.com/petrhromadka/agent-tag/issues) and pull requests: searchable, every issue and comment has a URL, anyone with a GitHub account can take part, and no client software is needed beyond a browser. [Support](../SUPPORT.md) says where each kind of question goes. |
| `english` | Met | All documentation, issue forms, code comments and the [Code of Conduct](../CODE_OF_CONDUCT.md) are in English, and [SUPPORT.md](../SUPPORT.md) takes reports in English. |
| `maintained` | Met | A maintainer ([GOVERNANCE.md](../GOVERNANCE.md#maintainers)) reviews and merges changes ([history of `main`](https://github.com/petrhromadka/agent-tag/commits/main)), and [SECURITY.md](../SECURITY.md#supported-versions) says which versions get fixes. The repository was created on 2026-12-04; Scorecard's "Maintained" check scores a repository under 90 days old 0 and clears by itself. |

## Change control

| Criterion | Answer | Evidence |
| --- | --- | --- |
| `repo_public` | Met | [github.com/petrhromadka/agent-tag](https://github.com/petrhromadka/agent-tag), public. |
| `repo_track` | Met | Git records every change with its author and time ([commits](https://github.com/petrhromadka/agent-tag/commits/main)); `main` has one commit per pull request ([Pull requests](../CONTRIBUTING.md#pull-requests)). |
| `repo_interim` | Met | Every merged pull request is on `main` before any release, and open pull requests are public ([pull requests](https://github.com/petrhromadka/agent-tag/pulls)); the only release so far is a tag of `main`. |
| `repo_distributed` | Met | [Git](https://git-scm.com/), hosted on [GitHub](https://github.com/petrhromadka/agent-tag). |
| `version_unique` | Met | Every release has a unique `vX.Y.Z` version, and `agent-tag version` reports it ([Version scheme](releasing.md#version-scheme)). |
| `version_semver` | Met | [Semantic versioning](https://semver.org/) with the 0.x rule stated in the [version scheme](releasing.md#version-scheme). |
| `version_tags` | Met | The release workflow runs only on a `vX.Y.Z` tag and builds from it ([Releasing](releasing.md)); the [`v0.35.0` tag](https://github.com/petrhromadka/agent-tag/releases/tag/v0.35.0) exists. |
| `release_notes` | Met | The notes of a release are the changes of [CHANGELOG.md](../CHANGELOG.md), taken by [`scripts/release-notes.sh`](../scripts/release-notes.sh), which refuses to run without them; they are not the output of `git log` ([Release notes](releasing.md#release-notes)). The notes of [v0.35.0](https://github.com/petrhromadka/agent-tag/releases/tag/v0.35.0) are the example. |
| `release_notes_vulns` | N/A | No vulnerability of agent-tag itself with a CVE or a GitHub advisory has been fixed so far ([published advisories](https://github.com/petrhromadka/agent-tag/security/advisories): none). When one is, [the release notes name it](releasing.md#security-fixes-in-the-notes): the stub that a release without a changelog falls back to has a "Security fixes" section, and the changelog's Security group is carried into the notes. |

## Reporting

| Criterion | Answer | Evidence |
| --- | --- | --- |
| `report_process` | Met | [Issue forms](../.github/ISSUE_TEMPLATE) for a bug, a feature, a detection rule and a new agent, [Support](../SUPPORT.md#something-is-broken-or-missing) and [Report a bug well](../CONTRIBUTING.md#report-a-bug-well). |
| `report_tracker` | Met | [GitHub issues](https://github.com/petrhromadka/agent-tag/issues). |
| `report_responses` | Met | The tracker has had no bug report so far (0 issues, 2026-12-06), so the answer holds without an example; [Support](../SUPPORT.md) and [Governance](../GOVERNANCE.md#how-decisions-are-made) say who answers. Answer this one again on the day of the form. |
| `enhancement_responses` | Met | As above: no enhancement request has been filed yet; the maintainer answers them under [Governance](../GOVERNANCE.md#how-decisions-are-made). |
| `report_archive` | Met | GitHub keeps issues, pull requests and their comments public and searchable ([issues](https://github.com/petrhromadka/agent-tag/issues?q=is%3Aissue)). |
| `vulnerability_report_process` | Met | [SECURITY.md](../SECURITY.md#report-a-vulnerability) says how to report and what to expect. |
| `vulnerability_report_private` | Met | Private reporting through GitHub security advisories is switched on (the API said `enabled: true` on 2026-12-06); [SECURITY.md](../SECURITY.md#report-a-vulnerability) links the form ([report a vulnerability](https://github.com/petrhromadka/agent-tag/security/advisories/new)) and says what to do if it is off. |
| `vulnerability_report_response` | N/A | No vulnerability report has been received in the last six months (the repository is from 2026-12-04). The stated intention is an acknowledgement within 7 days, inside the 14 days of the criterion ([What to expect](../SECURITY.md#what-to-expect)). |

## Quality

| Criterion | Answer | Evidence |
| --- | --- | --- |
| `build` | Met | `go build ./cmd/agent-tag` ([Development setup](../CONTRIBUTING.md#development-setup)); releases come from [`scripts/build-release.sh`](../scripts/build-release.sh) and are [rebuilt byte for byte](install.md#reproducible-builds) in CI. |
| `build_common_tools` | Met | The Go toolchain ([`go.mod`](../go.mod)) and shell scripts; no build system of its own. |
| `build_floss_tools` | Met | Go, bash and the tools named in [Code quality](quality.md), all FLOSS. |
| `test` | Met | `go test ./...`, run by [`scripts/check.sh`](../scripts/check.sh) and by the [CI workflow](../.github/workflows/ci.yml) on Linux, macOS and Windows; [Checks](../CONTRIBUTING.md#checks) and [Development](development.md) say how to run it. The tests are in the repository under the same licence. |
| `test_invocation` | Met | The standard Go way, `go test ./...` ([`scripts/check.sh`](../scripts/check.sh)). |
| `test_most` | Met | Unit tests per package, [end-to-end tests](../e2e) of the CLI, [fuzz targets](quality.md#fuzzing), and a [coverage report](quality.md#coverage) of every CI run on Linux. The coverage is measured and reported; no threshold is enforced. |
| `test_continuous_integration` | Met | [`ci.yml`](../.github/workflows/ci.yml) runs on every push and pull request; so do [lint](../.github/workflows/lint.yml), [CodeQL](../.github/workflows/codeql.yml), [govulncheck](../.github/workflows/govulncheck.yml) and [fuzz](../.github/workflows/fuzz.yml). |
| `test_policy` | Met | The [pull request checklist](../.github/PULL_REQUEST_TEMPLATE.md) ("Tests cover the change: a bug fix has a test that fails without it, a new behavior has an `e2e/` test where a user can see it") and [Contributing](../CONTRIBUTING.md#pull-requests). |
| `tests_are_added` | Met | The latest major changes each came with tests: the [AuthZEN](../e2e/authzen_test.go) step (v60), the [executable docs](../e2e/docs_test.go) step (v67), and the fixes of the code scanning findings of v70 with [`internal/passport/thumbprint_test.go`](../internal/passport/thumbprint_test.go), [`internal/telemetry/defender/pid_test.go`](../internal/telemetry/defender/pid_test.go) and [`gateway/session_test.go`](../gateway/session_test.go). Each roadmap row says what was tested and [what was not](limits.md). |
| `tests_documented_added` | Met | The [pull request template](../.github/PULL_REQUEST_TEMPLATE.md), which every change proposal starts from, and [Contributing](../CONTRIBUTING.md#making-a-change). |
| `warnings` | Met | `go vet` in [`scripts/check.sh`](../scripts/check.sh), and golangci-lint with [`.golangci.yml`](../.golangci.yml) (staticcheck, gosec, errorlint and others) for Linux, Windows and macOS in [`lint.yml`](../.github/workflows/lint.yml) ([Static analysis](quality.md#static-analysis)). |
| `warnings_fixed` | Met | The rule of [`.golangci.yml`](../.golangci.yml): every finding is fixed in the code, none is waived wholesale; a `//nolint` carries a reason that `nolintlint` checks. |
| `warnings_strict` | Met | The enabled linters go beyond the default set, and gofmt, `go vet` and the link check are part of every check ([Checks](../CONTRIBUTING.md#checks)). |

## Security

| Criterion | Answer | Evidence |
| --- | --- | --- |
| `know_secure_design` | Maintainer | The person who fills in the form states that they know the principles of secure design. The material the project has: the [threat model and framework mapping](threat-model.md), the [limits](limits.md) (what a tag proves and what it does not), the [specification](spec.md) (verification refuses by default, algorithms are fixed, not negotiated), and [SECURITY.md's scope](../SECURITY.md#scope). |
| `know_common_errors` | Maintainer | The person who fills in the form states that they know the common errors and how to counter them. The material: [SECURITY.md's scope](../SECURITY.md#scope) names the classes this software is exposed to (forged or replayed proofs, path traversal, secrets in logs, injection into the dashboard, untrusted input to the readers), and each has a counter in code: [fuzz targets](quality.md#fuzzing) for every parser of untrusted bytes, golangci-lint with gosec, CodeQL with the extended security queries, and `go.mod` with two dependencies. |
| `crypto_published` | Met | Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)), SHA-256, HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)), JWS and JWK ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638), [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037)); [specification, Keys](spec.md#3-keys). |
| `crypto_call` | Met | Every primitive is the Go standard library's (`crypto/ed25519`, `crypto/sha256`, `crypto/rsa`, `crypto/ecdsa`, `crypto/tls`); agent-tag has no cipher or signature code of its own ([`internal/tag/keys.go`](../internal/tag/keys.go), [`internal/jose`](../internal/jose)). |
| `crypto_floss` | Met | Go's [standard library](https://pkg.go.dev/crypto) (BSD licensed); nothing proprietary is needed. |
| `crypto_keylength` | Met | Ed25519 and SHA-256 (about 128 bits of security, above the NIST minimum through 2030); the RSA keys of foreign tokens must have 2048 bits or more (`minRSABits` in [`internal/jose/keys.go`](../internal/jose/keys.go)) and the keys agent-tag makes are 3072 bits ([`internal/ssf/sign.go`](../internal/ssf/sign.go)). TLS is `MinVersion` 1.2. |
| `crypto_working` | Met | No broken algorithm is used for a security decision. The one SHA-1 in the code is the digest an EDR reports, carried in a report for matching and never trusted ([`internal/cli/reconcile.go`](../internal/cli/reconcile.go), with its `nolint` reason). HMAC and `alg: none` tokens are refused by [`internal/jose`](../internal/jose) and the gateway. |
| `crypto_weaknesses` | Met | As `crypto_working`: no SHA-1, CBC mode or RC4 in a security mechanism; the algorithms of a format are fixed by the [specification](spec.md#3-keys), not negotiated. |
| `crypto_pfs` | Met | agent-tag runs no key agreement of its own. Its TLS (the gateway, the dashboard, the connectors) is `crypto/tls`, whose default suites for TLS 1.2 are ECDHE only and which has TLS 1.3 (RSA key exchange is off unless `GODEBUG` turns it on: [crypto/tls](https://pkg.go.dev/crypto/tls#CipherSuites), Go 1.25 documentation). |
| `crypto_password_storage` | N/A | agent-tag stores no password of an external user; it has no accounts, only keys and signed tags ([specification, scope](spec.md#1-purpose-and-scope)). |
| `crypto_random` | Met | Keys and nonces come from `crypto/rand` ([`internal/tag/keys.go`](../internal/tag/keys.go), [`internal/sidecar/sidecar.go`](../internal/sidecar/sidecar.go)). `math/rand/v2` is used only for retry jitter in [`internal/connector/http.go`](../internal/connector/http.go) and for synthetic data in [`internal/fleet/synth`](../internal/fleet/synth); gosec in [`.golangci.yml`](../.golangci.yml) flags a use that is not. |
| `delivery_mitm` | Met | `https` everywhere: the repository, the releases, the installers, the Go module proxy (checksummed by `go.sum`); [What the check proves](install.md#what-the-check-proves). `SHA256SUMS` is signed with Sigstore and the binaries carry build provenance ([Verify a release](releasing.md#verify-a-release)). |
| `delivery_unsigned` | Met | No hash is fetched over `http`: the installers refuse it except to loopback ([install.md](install.md#what-the-check-proves)), and `SHA256SUMS` has a Sigstore bundle that [`scripts/verify-release.sh`](../scripts/verify-release.sh) checks. |
| `vulnerabilities_fixed_60_days` | Met | No vulnerability of medium or higher severity is known to be unpatched once v70 is merged. Dependencies and the toolchain: [govulncheck](../.github/workflows/govulncheck.yml) on every push and weekly, [Dependabot](../.github/dependabot.yml). The code: the CodeQL findings of 2026-12-06 are fixed by v70 (the table [below](#code-scanning-findings-of-v70)), and CodeQL's [job fails](quality.md#codeql) on any new high or critical alert. |
| `vulnerabilities_critical_fixed` | Met | The one critical finding (CodeQL `go/unsafe-quoting`, raised 2026-12-06) is fixed in v70 on the day it was raised; the one finding of govulncheck so far (GO-2026-6859) was fixed by moving the toolchain ([Vulnerabilities in dependencies](quality.md#vulnerabilities-in-dependencies-and-the-toolchain)). |
| `no_leaked_credentials` | Met | GitHub secret scanning and push protection are on (API, 2026-12-06); the pull request checklist says "no secret in code, tests or output", and the keys and tags in the tests and documentation are synthetic ([Design constraints](../CONTRIBUTING.md#design-constraints)). |

## Analysis

| Criterion | Answer | Evidence |
| --- | --- | --- |
| `static_analysis` | Met | [CodeQL](../.github/workflows/codeql.yml) with the `security-extended` queries, golangci-lint (staticcheck, gosec) and govulncheck run on every pull request and push, so before every release ([Static analysis](quality.md#static-analysis), [CodeQL](quality.md#codeql)). |
| `static_analysis_common_vulnerabilities` | Met | CodeQL's `security-extended` suite and gosec look for the common vulnerability classes of Go (injection, unsafe quoting, clear-text logging, integer conversion, weak crypto and randomness): [`codeql.yml`](../.github/workflows/codeql.yml), [`.golangci.yml`](../.golangci.yml). |
| `static_analysis_fixed` | Met | A finding is fixed in the code ([`.golangci.yml`](../.golangci.yml)); a CodeQL alert is fixed or, if it is a false positive, explained next to the code and dismissed in the GitHub UI with its reason; [`scripts/codeql-gate.sh`](../scripts/codeql-gate.sh) fails the job on an open high or critical alert. The table [below](#code-scanning-findings-of-v70) lists the findings of the first scan and what became of each. |
| `static_analysis_often` | Met | On every commit to `main` and every pull request, and weekly ([`codeql.yml`](../.github/workflows/codeql.yml), [`lint.yml`](../.github/workflows/lint.yml)). |
| `dynamic_analysis` | Met | Native Go [fuzzing](quality.md#fuzzing) of the parsers of untrusted input (a short run on every push, five minutes per target weekly: [`fuzz.yml`](../.github/workflows/fuzz.yml)), and [end-to-end tests](../e2e) that drive the built binary, the gateway against fake upstreams and the Kusto and Elasticsearch emulators ([Limits](limits.md#test-status) says what they are not). |
| `dynamic_analysis_unsafe` | N/A | agent-tag is written in Go, a memory-safe language, and has no cgo code (the module is [`go.mod`](../go.mod) and the standard library). |
| `dynamic_analysis_enable_assertions` | Not met | Go's runtime checks bounds and nil on every run, and the fuzz targets assert properties ([Fuzzing](quality.md#fuzzing)), but no CI job runs the tests with the race detector or another instrumented build. A follow-up: a `go test -race` job on Linux. |
| `dynamic_analysis_fixed` | Met | A fuzz failure is committed with its fix as a test ([Fuzzing](quality.md#fuzzing)); the `fuzz-crashers` artifact of a run holds the input. No crasher is open. |

## Code scanning findings of v70

The first CodeQL runs on `main` (2026-12-06) opened the alerts below. The Scorecard alerts that the
same page lists (`BranchProtection`, `CodeReview`, `Maintained`, `CIIBestPractices`) are findings
about the repository's practices, not about the software, and are not vulnerabilities in the sense of
`vulnerabilities_fixed_60_days`: they depend on [repository settings](limits.md#code-scanning-and-the-best-practices-evidence-v70) that only the owner can change.

| Alert | Rule and severity | What it was | What v70 did |
| --- | --- | --- | --- |
| 11, 12 | `go/unsafe-quoting`, critical | `JWKThumbprint` in [`internal/passport/passport.go`](../internal/passport/passport.go) built the JSON that RFC 7638 hashes by joining strings. Each member was encoded first, so a quote could not escape in practice, but the code relied on a helper rather than the encoder, and the members come from a passport that is not yet trusted. | Fixed: the JSON comes from `json.Marshal` of a struct whose fields are in the order RFC 7638 needs; the output is byte for byte the old one. Test: [`thumbprint_test.go`](../internal/passport/thumbprint_test.go). |
| 8, 9, 16 | `go/clear-text-logging`, high | The gateway copies one request field, the session id, into its log record, and CodeQL treats any read of `http.Request.Header` as a possible credential. | Fixed in the code: the fields named as session fields cannot carry a credential (the gateway refuses a name such as `Authorization`, `Cookie` or `X-Api-Key` at start), and the value is bounded and escaped by `encodeSessionID` before it is logged. Test: [`gateway/session_test.go`](../gateway/session_test.go). The comment next to the read in [`gateway/http.go`](../gateway/http.go) says why the finding is a false positive in the first place. |
| 7 | `go/incorrect-integer-conversion`, high | `num` in [`internal/telemetry/defender/defender.go`](../internal/telemetry/defender/defender.go) narrowed a parsed `int64` to `int` without a bound. | Fixed: a process id outside 0 to 2^31-1 is an error that names the column. Test: [`pid_test.go`](../internal/telemetry/defender/pid_test.go). |
| 2 | Scorecard `PinnedDependencies`, medium | [`scripts/validate-integrations.sh`](../scripts/validate-integrations.sh) ran `pip install` by name. | Fixed: the one tool it needs is installed into a throwaway virtual environment from [`scripts/requirements/check-jsonschema.txt`](../scripts/requirements/check-jsonschema.txt), every package pinned by version and hash; Dependabot keeps the file current. |

On the pull request that made the fixes, CodeQL reported no alert (the code scanning API for the
ref of the pull request, 2026-12-06). The alerts of `main` close with the first CodeQL run on `main`
after the merge, which this page does not claim to have seen. A finding that stays open after that
and is a false positive is dismissed in the GitHub UI with its reason, by the owner.

## What only the owner can do

These are not changes to the repository, so this page does not make them:

1. Register the project at bestpractices.dev and copy the answers above into the form; answer
   `know_secure_design`, `know_common_errors`, `report_responses` and `enhancement_responses` as
   facts about the people and the tracker on that day.
2. Put the badge in the README once the form says "passing".
3. Dismiss in the GitHub UI any CodeQL alert that stays open and is a false positive.
4. Turn on the repository settings that the Scorecard checks read (a branch ruleset that requires the
   CI checks, Dependabot security updates, immutable releases) and, to make "CodeQL is clean" a
   condition of a merge, add the `code_scanning` rule to that ruleset. The CodeQL job fails on its
   own meanwhile; a failed job does not stop a merge by itself.
