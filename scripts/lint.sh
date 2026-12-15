#!/usr/bin/env bash
# Static analysis, with the same pinned tools locally and in CI (docs/quality.md#static-analysis).
#
#   scripts/lint.sh [lint | vuln | workflows | all]     (default: all)
#
#   lint       golangci-lint with .golangci.yml, once per operating system the code is built for,
#              because every platform has files of its own (proc_windows.go, proc_darwin.go, ...)
#   vuln       govulncheck: known vulnerabilities in the Go toolchain and the modules that the code
#              actually calls (it reports nothing for code that is only imported)
#   workflows  every `uses:` of .github/workflows and .github/actions is pinned to a full commit SHA
#              or names an action of .github/actions, and every workflow has a `permissions:` block
#              (the checks that OpenSSF Scorecard makes)
#
# The tools are built with `go install` and `go run <module>@<version>`, so nothing is added to go.mod
# and the versions below are the only place that names them. Bump them here, in a pull request of
# their own.
set -euo pipefail

# golangci-lint v2.15.0 (2026-10-16), govulncheck v1.10.0.
GOLANGCI_LINT="github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0"
GOVULNCHECK="golang.org/x/vuln/cmd/govulncheck@v1.10.0"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

lint() {
  # Built for this machine; GOOS only tells it which platform's files to analyze.
  local os bin
  bin="$(mktemp -d)"
  trap 'rm -rf "$bin"' RETURN
  GOBIN="$bin" go install "$GOLANGCI_LINT"
  for os in linux windows darwin; do
    echo "golangci-lint ($os)"
    GOOS="$os" "$bin/golangci-lint" run ./...
  done
}

vuln() {
  echo "govulncheck"
  go run "$GOVULNCHECK" ./...
}

workflows() {
  local bad=0 f
  # `uses: owner/repo@<40 hex>` pins an action. The only other form is an action of this repository
  # (`./.github/actions/<name>`), whose own `uses:` are checked the same way; `docker://` images are
  # not used.
  while IFS= read -r line; do
    echo "not pinned to a commit SHA: $line" >&2
    bad=1
  done < <(grep -nE '^\s*-?\s*uses:' .github/workflows/*.yml .github/actions/*/action.yml |
    grep -vE 'uses:\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}|\./\.github/actions/[a-z0-9-]+)(\s|$)' || true)
  for f in .github/workflows/*.yml; do
    if ! grep -qE '^permissions:' "$f"; then
      echo "$f: no top-level permissions: block (the token must be least-privilege by default)" >&2
      bad=1
    fi
  done
  [ "$bad" -eq 0 ] && echo "workflows: every action is pinned to a commit and every workflow sets permissions"
  return "$bad"
}

case "${1:-all}" in
  lint) lint ;;
  vuln) vuln ;;
  workflows) workflows ;;
  all) workflows; lint; vuln ;;
  -h | --help) sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//' ;;
  *) echo "usage: scripts/lint.sh [lint | vuln | workflows | all]" >&2; exit 2 ;;
esac
