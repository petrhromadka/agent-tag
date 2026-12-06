## What and why

<!-- The problem this solves and what changes for a user. For a bug fix, how it showed up. Link the issue: "Closes #123". -->

## How you know it works

<!-- The commands you ran and what they printed; the test that fails without the change; a screenshot for anything visual. -->

## What was not verified

<!-- What you could not run or check: another operating system, a live agent, a live EDR or SIEM tenant, a browser. "Nothing" is a fine answer if it is true. -->

## Checklist

- [ ] `scripts/check.sh` passes (gofmt, vet, documentation links, all tests).
- [ ] `scripts/lint.sh lint` reports nothing (golangci-lint on three platforms); a `//nolint` carries a reason.
- [ ] The change works on Linux, macOS and Windows, or the pull request says where it cannot.
- [ ] Tests cover the change: a bug fix has a test that fails without it, a new behavior has an `e2e/` test where a user can see it.
- [ ] Docs are updated with the code: the page that describes it, the [CLI reference](https://github.com/petrhromadka/agent-tag/blob/main/docs/reference/cli.md) and man pages for a command or flag (`scripts/gen-man.sh`), the [docs index](https://github.com/petrhromadka/agent-tag/blob/main/docs/README.md) for a new page.
- [ ] Generated files are regenerated, not edited by hand (`go run ./cmd/rulegen`, `scripts/gen-man.sh`, `-update` for goldens), and the diff of goldens is reviewed.
- [ ] No new Go module dependency, no telemetry, no secret in code, tests or output.
- [ ] The documentation does not claim more than the code and tests prove; new limits are in [docs/limits.md](https://github.com/petrhromadka/agent-tag/blob/main/docs/limits.md).
- [ ] For a roadmap step: a row and a section in [docs/roadmap.md](https://github.com/petrhromadka/agent-tag/blob/main/docs/roadmap.md).
- [ ] A change a user would notice has a line in [CHANGELOG.md](https://github.com/petrhromadka/agent-tag/blob/main/CHANGELOG.md) under `Unreleased`.
- [ ] I have read [CONTRIBUTING.md](https://github.com/petrhromadka/agent-tag/blob/main/CONTRIBUTING.md) and agree to the [Code of Conduct](https://github.com/petrhromadka/agent-tag/blob/main/CODE_OF_CONDUCT.md).
