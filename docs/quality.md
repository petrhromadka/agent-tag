# Code quality and supply-chain checks

What CI checks about the code and the way it is built, beyond "the tests pass", how to run each
check on your machine, and how to answer it when it fails. All of it is free, runs on GitHub's own
runners and needs no token, secret or account at another service.

| Check | What it finds | Workflow | Locally |
| --- | --- | --- | --- |
| [golangci-lint](#static-analysis) | Bugs, unchecked errors, insecure patterns, style drift | `lint.yml` | `scripts/lint.sh lint` |
| [govulncheck](#vulnerabilities-in-dependencies-and-the-toolchain) | Known vulnerabilities the code actually calls, in the Go toolchain or a module | `govulncheck.yml` | `scripts/lint.sh vuln` |
| [CodeQL](#codeql) | Data-flow security bugs | `codeql.yml` | (GitHub only) |
| [Fuzzing](#fuzzing) | Panics, writes and wrong answers on hostile input in every parser of untrusted bytes: tags, signatures, telemetry exports, logs, receipts, BOMs, status lists, approvals, agent configuration | `fuzz.yml` | `scripts/fuzz.sh` |
| [Coverage](#coverage) | Code no test runs | `ci.yml` (Linux) | `scripts/coverage.sh` |
| [Race detector](#race-detector) | Unsynchronised access to shared memory in the gateway, sidecar, `watch`, dashboard and the rest of the unit tests | `ci.yml` (Linux) | `go test -race ./internal/...` |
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
`packaging/docker/Dockerfile`, the release documentation in [Install](install.md)). In December 2026
five more in the standard library (GO-2026-7037, 7038, 7049, 7051 and 7052: `net/http`,
`net/http/httputil` and `encoding/json`, fixed in go1.27.5) moved it on to go1.27.5. A finding in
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
| `FuzzRead` | `internal/telemetry/defender` | The Defender reader (advanced hunting CSV, Graph and API JSON) never panics, reads the same bytes to the same events twice, hands an error of `emit` back, and gives events that `Normalize` leaves unchanged |
| `FuzzRead`, `FuzzEach` | `internal/telemetry/sysmon` | The Sysmon reader (XML, JSON, UTF-16) and its record iterator satisfy the same properties |
| `FuzzRead` | `internal/telemetry/osquery` | The osquery reader (result log, batch, snapshot, `osqueryi`, `es_process_events`) satisfies the same properties |
| `FuzzRead` | `internal/telemetry/falcon` | The Falcon reader (CSV, JSON, NDJSON) satisfies the same properties |
| `FuzzRead` | `internal/telemetry/elastic` | The Elastic reader (Defend and Winlogbeat NDJSON, search responses) satisfies the same properties |
| `FuzzRead` | `internal/telemetry/agentsinfo` | The Defender agent inventory reader satisfies the same properties, and every profile names its source |
| `FuzzRead`, `FuzzDecode` | `internal/telemetry/launches` | A launch log read as telemetry gives only events marked self-reported; `Decode` accepts version 1 and nothing else |
| `FuzzRead`, `FuzzDecode` | `internal/telemetry/otel` | The OTLP reader never fails on in-memory input and its counts add up; every record it maps is accepted by the action log decoder, has the source `otel`, carries no arguments in clear and has well-formed launch and tag ids; attributes, bodies and names stay within the reader's bounds |
| `FuzzReadEvents`, `FuzzReadSysmon`, `FuzzReadDefender`, `FuzzReadOSQuery`, `FuzzReadESLogger` | `internal/telemetry/files` | The file event readers satisfy the common properties; what they emit passes `Validate` (an operation, a path within `MaxPath`, a time) |
| `FuzzReadEvents`, `FuzzReadSysmon`, `FuzzReadDefender`, `FuzzReadElastic`, `FuzzReadZeek` | `internal/telemetry/network` | The egress readers satisfy the common properties and emit only DNS and connect events |
| `FuzzProxyReader`, `FuzzParseProxyColumns` | `internal/telemetry/network` | For any CSV and any accepted column map the proxy reader emits only connections that name a host; an accepted column map is written back by `String` and parses to the same map |
| `FuzzRead`, `FuzzGrantsWorkflowWrite` | `internal/telemetry/github` | An audit event keeps every text to 300 runes without control characters and always has an action; `GrantsWorkflowWrite` is true only for scopes that name `workflow` |
| `FuzzParse`, `FuzzTrailers`, `FuzzParsePerson`, `FuzzRepoOfRemote` | `internal/telemetry/git` | The `git log` parser emits only commit hashes as ids, at most `MaxTrailers` trailers and cleaned, bounded text; a remote names a repository as two non-empty parts or nothing |
| `FuzzDecode` | `internal/audit` | `Decode` of an action log line never panics; what it accepts has the documented version, phase, decision, tool, ids and digest, and written back it decodes to the same record |
| `FuzzHookInput` | `internal/audit` | `ReadInput` and `Parse` of a hook input in any agent's dialect never panic; the record made of it is bounded, valid UTF-8 without control characters, names a tool, has no arguments in clear unless asked, and `Decode` accepts it |
| `FuzzCanonical`, `FuzzClean`, `FuzzIDs` | `internal/audit` | `Canonical` returns one JSON value that is its own canonical form; `Clean` returns valid UTF-8 within its limit without control or format characters, so an agent's string cannot forge a log line; the id checks accept only the documented shapes |
| `FuzzSummarizeLog` | `gateway` | `SummarizeLog` of any gateway log never panics, counts skipped lines within the line count, lists a bounded number of refusal reasons and quotas, and every quota's fill is from 0 to 1 |
| `FuzzLine` | `internal/chain` | `ParseFields`, `IsCheckpoint`, `StateOf` and `Hash` never panic and agree; a checkpoint that `ParseCheckpoint` accepts stops verifying when its head or the record it covers changes |
| `FuzzVerify` | `internal/chain` | `Verify` of any log, rotated log and checkpoint file never panics and writes nothing into the directory; it reports "intact" only when every link holds (checked by a second implementation), the counted signers are the trusted key and no checkpoint attests a missing record |
| `FuzzAppend` | `internal/launchlog` | `Append` of a record with any text writes one line per record and nothing outside the log's directory; each line is the record with the next sequence number and the hash of the line before, and the chain verifies intact |
| `FuzzReceiptChain` | `internal/passport` | The receipt parsers and `CheckReceiptChain` never panic; a chain with no failed check has every receipt signed by the one trusted key, a receipt whose claims changed after signing does not verify, and with no trusted key no signature check passes |
| `FuzzGrants` | `internal/passport` | `GrantCovers` and `AttenuatesGrants` never panic and agree; an accepted child never has a larger body limit, another port or a method the parent lacks |
| `FuzzPassport` | `internal/passport` | `Parse`, `Checks`, `CheckController` and `VerifySignature` never panic; an unsigned claim set never verifies and a passport that verifies stops verifying when its claims change |
| `FuzzEnvelope` | `internal/bom` | `ParseEnvelope`, `Body`, `PAE` and `Verify` never panic; with no trusted key or a wrong one no signature verifies, and one verifies only if a trusted key signed that type and payload (checked by a second implementation) |
| `FuzzSignVerify` | `internal/bom` | A signed DSSE envelope verifies with its key and no other, a change to its type, payload or signature stops it, and different (type, body) pairs never share a pre-authentication encoding |
| `FuzzEvaluate` | `internal/bom` | `Evaluate` returns ok, drifted or not-compared only for a BOM a trusted key signed; with no key or the wrong one every file is invalid |
| `FuzzStatement` | `internal/bom` | `ParseStatement`, `Document`, `ParseDocument`, `Digest` and `Compare` never panic; an accepted statement is in-toto v1 for CycloneDX with valid subjects |
| `FuzzDecode`, `FuzzList` | `internal/statuslist` | `Decode` never panics or expands past `MaxBytes` and round-trips through `Encode`; an index out of range is `ErrOutOfRange`; growing and widening a list keep every status |
| `FuzzToken` | `internal/statuslist` | `Parse` never panics; a token verifies only if the key made its signature, and a lookup never answers from an unsigned list or calls an out-of-range index valid |
| `FuzzClaim` | `internal/statuslist` | `ParseClaim`, `Validate` and `CheckURI` never panic; an accepted claim has an absolute URI of at most 500 characters without space, control character or fragment, and a non-negative index |
| `FuzzRequestFile` | `internal/approval` | `Read`, `Find` and `Scan` of any request file and stored grant never panic and write nothing; a request is approved only by a grant signed by a trusted approver for that digest and tag |
| `FuzzApprovalToken` | `internal/approval` | `Verify`, `Install` and `Lookup` never panic; with no key or a wrong one they return nothing and write nothing; with the signing key the approval is for the digest and subject asked and inside its window, and a once-approval is good for one `Lookup` |
| `FuzzCollect` | `internal/inventory` | `Collect` over any bytes in any agent's configuration files (JSON, JSONC, TOML, rules, skills) never panics, writes nothing below the account, and its inventory is JSON that `ParseInventory` reads back to the same inventory |
| `FuzzParseConfigFormats` | `internal/inventory` | The JSON, JSONC and TOML readers never panic, and valid JSON is read by the JSONC reader to the same value |
| `FuzzRedaction` | `internal/inventory` | What a configuration says about credentials never reaches the inventory: environment values, the argument after a credential flag, `--token=...` and the user, password and query values of a URL (also of a URL that Go cannot parse) |
| `FuzzReconcile` | `internal/reconcile` | Reconciling any telemetry, launch log, gateway log, action log, OpenTelemetry export and cloud audit log together never panics, leaves no file behind, renders every output format, and calls no agent verified or of another owner unless its tag exists among the signed tags; with no key trusted no row of the report claims either verdict |
| `FuzzReconcileOutputStable` | `internal/reconcile` | Two runs over the same inputs write the same bytes in every format |

What the properties of the newer targets have in common (v71): a reader of untrusted bytes returns
or reports an error and never panics; it writes nothing (the targets that touch a directory compare
the tree before and after); and nothing it reads makes an agent `verified`, or an approval, a
receipt, a BOM or a status list valid, unless a trusted key made the signature, which the target
checks again with a second, independent implementation of the same rule. The fuzzer holds no
private key, so a mutation can never forge one. The telemetry readers share their properties in
`internal/telemetry/fuzzcheck`: the same bytes read twice give the same events, an error from the
`emit` callback stops the read and comes back out, and `Normalize` of an event changes nothing the
second time.

`scripts/fuzz.sh [--time 20s] [--shard K/N] [--since BASE] [--list] [--check-docs] [target-regexp]`
finds every target and mutates each in turn. `--check-docs` fails when a target has no row in the
table above (it runs in the `fuzz` workflow, so a new target cannot go undocumented). `--since BASE`
keeps only the targets that a change since `BASE` can reach: those whose package's tests build a
package of this module with a changed file in its directory; a change of `go.mod`, `go.sum` or the
script, or a `BASE` it cannot compare with, keeps them all. The `fuzz` workflow runs each target
the change reaches for 15 seconds on every push and pull request (a documentation change fuzzes
nothing), and every target for 5 minutes once a week. Its `plan` job counts the targets and spreads
them round robin over the jobs (`--shard K/N`): one job per eight targets, at most eight, for a push
or pull request, and eight for the weekly run and a run by hand (`workflow_dispatch` takes a time,
and a slice of about nine targets has to finish within the 90-minute job limit, so keep it under 9
minutes). Run all of them for a minute each with
`scripts/fuzz.sh --time 60s`; it takes about as many minutes as there are targets.

The first minutes of the newer targets found three defects, each fixed with its input kept as a
seed under `testdata/fuzz/`: `git.RepoOfRemote` returned a blank owner for `0@0: /0`; the GitHub
audit reader emitted an event whose action was only blanks; and `inventory` showed the user and
password of an MCP server URL that Go cannot parse (a space in the user name, a `#` in the
password), which an inventory must never show (it now shows nothing after `scheme://` for such a
URL that holds an `@`). The other properties held; the first runs of the chain, BOM and launch log
targets failed only because a property was written too strictly, and the inputs stay as seeds.

When a target fails, Go writes the input to `testdata/fuzz/<Target>/<hash>` in the package. Fix
the code, commit that file with the fix, and `go test` runs it from then on. In CI the file is
attached to the run as the `fuzz-crashers-<slice>` artifact of the job that found it.

## Coverage

On Linux, the `test` jobs of CI run `scripts/coverage.sh --shard K/3` instead of a plain `go test`,
with the same tests and the same environment, and the `coverage` job merges the three slices
(`scripts/coverage.sh --merge`):

- the tests run with `-coverpkg=./...`, so a package is credited for what the tests of other
  packages run through it;
- the end-to-end tests build the binary they drive with coverage instrumentation (the build reads
  `AGENT_TAG_E2E_COVERDIR`, `e2e/e2e_test.go`), so that commands run as real processes count too;
  without it, `internal/cli` would look nearly untested;
- the profiles are merged, and the script prints a table per package, lowest first, into the job
  summary of the `coverage` job, and attaches `cover.out`, `cover.html` and `summary.md` as the `coverage`
  artifact. Nothing is uploaded anywhere else.

Run `scripts/coverage.sh` locally (it writes to `coverage/`, which Git ignores) and open
`coverage/cover.html` to see which lines a change leaves untested. The number is a map, not a
goal: no threshold fails the build. The end-to-end fleet scenario and the platform files that only
run on Windows or macOS (the job measures Linux) are why some packages read low.

## Race detector

The `race` job of CI runs `go test -race -count=1` over every package except `e2e`, on Linux (the
race detector needs cgo, which the runner has). The gateway, the sidecar, `watch` and the
dashboard serve requests on several goroutines, so a data race there is a bug that a normal run
passes most of the time. The job has a timeout of its own (10 minutes; the run takes about 80
seconds).

The end-to-end tests are not part of it: they drive a separate `agent-tag` binary that the test
builds without `-race`, so the detector would only watch the test harness. Running them against a
binary built with `-race` is a follow-up. Locally: `go test -race ./internal/... ./gateway/...`
(slow on a laptop; pick the package you changed).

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
