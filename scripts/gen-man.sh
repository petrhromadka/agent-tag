#!/usr/bin/env bash
# Regenerates the man pages in docs/man from the command table and flag sets of the binary
# ('agent-tag man'), so they cannot drift from 'agent-tag help'.
#
#   scripts/gen-man.sh           rewrite docs/man
#   scripts/gen-man.sh --check   fail when docs/man is out of date (CI and scripts/check.sh run the Go test of the same)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
go run -buildvcs=false ./cmd/agent-tag man --out "$tmp/man" >/dev/null

case "${1:-}" in
  --check)
    if ! diff -r "$tmp/man" docs/man; then
      echo "docs/man is out of date: run scripts/gen-man.sh" >&2
      exit 1
    fi
    echo "docs/man is up to date"
    ;;
  "")
    mkdir -p docs/man
    rm -f docs/man/*.1
    cp "$tmp"/man/*.1 docs/man/
    echo "wrote $(find docs/man -maxdepth 1 -name '*.1' | wc -l | tr -d ' ') man pages to docs/man"
    ;;
  *)
    echo "usage: scripts/gen-man.sh [--check]" >&2
    exit 2
    ;;
esac
