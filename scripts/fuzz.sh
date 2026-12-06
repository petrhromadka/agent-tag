#!/usr/bin/env bash
# Runs every native Go fuzz target (func FuzzXxx in a _test.go file) for a fixed time each.
#
#   scripts/fuzz.sh [--time 20s] [--shard K/N] [--list] [target-regexp]
#
# The seeds of every target also run as ordinary test cases in `go test ./...`; this script mutates
# them. `go test -fuzz` takes one target of one package at a time, so the script finds them and runs
# them in turn. The first failure stops it: the input that broke the target is written to
# testdata/fuzz/<Target>/ in the package, and from then on `go test` runs it as a regression test.
# Commit that file together with the fix. See docs/quality.md#fuzzing.
#
#   --shard K/N  runs the K-th of N slices of the (sorted) target list, counting from 1, so that CI
#                can spread the targets over N jobs (every target is in exactly one slice)
#   --list       prints the targets of the slice, one "package target" per line, and runs nothing
#   --check-docs fails when a target has no row (its name and its package between backticks) in the
#                table of docs/quality.md, and runs nothing
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

duration=20s
shard=1
shards=1
list=0
check=0
while [ $# -gt 0 ]; do
  case "$1" in
    --time) duration="$2"; shift 2 ;;
    --shard)
      if ! [[ "${2:-}" =~ ^([0-9]+)/([0-9]+)$ ]] || [ "${BASH_REMATCH[1]}" -lt 1 ] || [ "${BASH_REMATCH[1]}" -gt "${BASH_REMATCH[2]}" ]; then
        echo "fuzz.sh: --shard wants K/N with 1 <= K <= N, got '${2:-}'" >&2
        exit 2
      fi
      shard="${BASH_REMATCH[1]}"
      shards="${BASH_REMATCH[2]}"
      shift 2
      ;;
    --list) list=1; shift ;;
    --check-docs) check=1; shift ;;
    -h | --help) sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) break ;;
  esac
done
pattern="${1:-.}"

found=0
missing=0
index=0
while IFS=: read -r file name; do
  [[ "$name" =~ $pattern ]] || continue
  index=$((index + 1))
  [ $(((index - 1) % shards + 1)) -eq "$shard" ] || continue
  pkg="./$(dirname "$file")"
  if [ "$check" -eq 1 ]; then
    if ! grep -F "\`${name}\`" docs/quality.md | grep -qF "\`${pkg#./}\`"; then
      echo "fuzz.sh: docs/quality.md has no row for ${name} of ${pkg#./}" >&2
      missing=$((missing + 1))
    fi
    found=$((found + 1))
    continue
  fi
  if [ "$list" -eq 1 ]; then
    echo "$pkg $name"
    found=$((found + 1))
    continue
  fi
  echo "fuzz $pkg $name for $duration"
  go test "$pkg" -run '^$' -fuzz "^${name}\$" -fuzztime "$duration" </dev/null
  found=$((found + 1))
done < <(grep -rEo --include='*_test.go' '^func Fuzz[A-Za-z0-9_]+' . | sed -E 's|^\./||; s|:func |:|' | sort)

if [ "$index" -eq 0 ]; then
  echo "fuzz.sh: no fuzz target matches '$pattern'" >&2
  exit 1
fi
if [ "$check" -eq 1 ]; then
  if [ "$missing" -gt 0 ]; then
    exit 1
  fi
  echo "docs/quality.md lists all $found fuzz target(s)"
  exit 0
fi
if [ "$list" -eq 1 ]; then
  exit 0
fi
echo "fuzzed $found target(s), $duration each (slice $shard of $shards)"
