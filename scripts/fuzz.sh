#!/usr/bin/env bash
# Runs every native Go fuzz target (func FuzzXxx in a _test.go file) for a fixed time each.
#
#   scripts/fuzz.sh [--time 20s] [target-regexp]
#
# The seeds of every target also run as ordinary test cases in `go test ./...`; this script mutates
# them. `go test -fuzz` takes one target of one package at a time, so the script finds them and runs
# them in turn. The first failure stops it: the input that broke the target is written to
# testdata/fuzz/<Target>/ in the package, and from then on `go test` runs it as a regression test.
# Commit that file together with the fix. See docs/quality.md#fuzzing.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

duration=20s
while [ $# -gt 0 ]; do
  case "$1" in
    --time) duration="$2"; shift 2 ;;
    -h | --help) sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) break ;;
  esac
done
pattern="${1:-.}"

found=0
while IFS=: read -r file name; do
  [[ "$name" =~ $pattern ]] || continue
  pkg="./$(dirname "$file")"
  echo "fuzz $pkg $name for $duration"
  go test "$pkg" -run '^$' -fuzz "^${name}\$" -fuzztime "$duration" </dev/null
  found=$((found + 1))
done < <(grep -rEo --include='*_test.go' '^func Fuzz[A-Za-z0-9_]+' . | sed -E 's|^\./||; s|:func |:|' | sort)

if [ "$found" -eq 0 ]; then
  echo "fuzz.sh: no fuzz target matches '$pattern'" >&2
  exit 1
fi
echo "fuzzed $found target(s), $duration each"
