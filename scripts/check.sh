#!/usr/bin/env bash
# Local pre-push check: formatting, vet, the documentation link check, and the full test suite (CI runs the same on three OSes).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
  echo "gofmt needed:" >&2
  echo "$unformatted" >&2
  exit 1
fi

go vet ./...
go run ./scripts/linkcheck
go test -count=1 ./...
