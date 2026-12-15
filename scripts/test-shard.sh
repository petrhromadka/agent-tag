#!/usr/bin/env bash
# Runs one slice of the test suite, so that CI can spread `go test ./...` over several jobs per
# operating system (docs/development.md#ci). The end-to-end tests of e2e/, sorted by name, are dealt
# round robin; slice 1 also runs the tests of every other package, at the same time, as
# `go test ./...` would, and so takes one end-to-end test for every two that each other slice takes.
# Every test is in exactly one slice, and the N slices together are the whole suite.
#
#   scripts/test-shard.sh K/N [--cover DIR] [--list]
#
#   --cover DIR  measure coverage as scripts/coverage.sh does, and leave the parts in DIR for
#                `scripts/coverage.sh --merge` (unit.out, e2e-test.out and the e2e/ directory of the
#                binaries the end-to-end tests run)
#   --list       print the -run pattern of the end-to-end tests of the slice, and run nothing
#
# The end-to-end tests are found in the source (func TestXxx(t *testing.T) of e2e/*_test.go), not
# by compiling the package; a test that only some operating systems build is still in one slice.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

die() { echo "test-shard: $*" >&2; exit 2; }

[ $# -ge 1 ] || die "needs K/N (try --help)"
case "$1" in -h | --help) sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;; esac
if ! [[ "$1" =~ ^([0-9]+)/([0-9]+)$ ]] || [ "${BASH_REMATCH[1]}" -lt 1 ] || [ "${BASH_REMATCH[1]}" -gt "${BASH_REMATCH[2]}" ]; then
  die "wants K/N with 1 <= K <= N, got '$1'"
fi
shard="${BASH_REMATCH[1]}"
shards="${BASH_REMATCH[2]}"
shift
cover=""
list=false
while [ $# -gt 0 ]; do
  case "$1" in
    --cover) [ $# -ge 2 ] || die "--cover needs a directory"; cover="$2"; shift 2 ;;
    --list) list=true; shift ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

# Every `func Test` line of e2e/ must be a test the pattern below finds, or a test would run in no
# slice at all.
tests="$(grep -hE '^func Test' e2e/*_test.go | grep -v '^func TestMain(' || true)"
names="$(sed -nE 's/^func (Test[A-Za-z0-9_]*)\(t \*testing\.T\) \{$/\1/p' <<<"$tests" | LC_ALL=C sort -u)"
[ -n "$names" ] || die "found no end-to-end test in e2e/*_test.go"
if [ "$(grep -c . <<<"$tests")" -ne "$(grep -c . <<<"$names")" ]; then
  die "a func Test line of e2e/ is not of the form 'func TestXxx(t *testing.T) {', so its slice is unknown:
$(grep -vE '^func Test[A-Za-z0-9_]*\(t \*testing\.T\) \{$' <<<"$tests")"
fi
# Slice 1 also runs every other package, so it takes one test for every two that each other slice
# takes: the tests are dealt to 2N-1 seats in turn, seat 0 is slice 1, seats 2s-3 and 2s-2 are slice s.
pattern="$(awk -v k="$shard" -v n="$shards" '
  { seat = (NR - 1) % (2 * n - 1); s = (seat == 0) ? 1 : int((seat + 1) / 2) + 1 }
  s == k' <<<"$names" | paste -sd '|' -)"
[ -n "$pattern" ] || die "slice $shard of $shards has no end-to-end test (there are $(grep -c . <<<"$names"))"
run="^($pattern)\$"
if $list; then
  echo "$run"
  exit 0
fi

unit_args=(-count=1)
e2e_args=(-count=1 -run "$run")
if [ -n "$cover" ]; then
  mkdir -p "$cover/e2e"
  cover="$(cd "$cover" && pwd)"
  unit_args+=(-coverprofile="$cover/unit.out" -coverpkg=./...)
  e2e_args+=(-coverprofile="$cover/e2e-test.out" -coverpkg=./...)
  # e2e/e2e_test.go builds the binaries it runs with coverage when this is set.
  export AGENT_TAG_E2E_COVERDIR="$cover/e2e"
fi

echo "test-shard: slice $shard of $shards: $(awk -F'|' '{print NF}' <<<"$pattern") end-to-end tests$([ "$shard" -eq 1 ] && echo ", and the other packages")"
unit_pid=""
unit_log=""
if [ "$shard" -eq 1 ]; then
  pkgs=()
  while IFS= read -r p; do pkgs+=("$p"); done < <(go list ./... | grep -v '/e2e$')
  unit_log="$(mktemp)"
  trap 'rm -f "$unit_log"' EXIT
  # The other packages print when they are done, after the end-to-end tests stream theirs.
  go test "${unit_args[@]}" "${pkgs[@]}" >"$unit_log" 2>&1 &
  unit_pid=$!
fi
status=0
go test "${e2e_args[@]}" ./e2e || status=1
if [ -n "$unit_pid" ]; then
  wait "$unit_pid" || status=1
  cat "$unit_log"
fi
exit "$status"
