#!/usr/bin/env bash
# Test coverage of the whole suite, with the standard toolchain only (no service, no token).
#
# It runs `go test` with -coverpkg=./... so that a package is credited for what the tests of other
# packages run through it, and it builds the binary the end-to-end tests drive with coverage
# instrumentation (e2e/e2e_test.go, AGENT_TAG_E2E_COVERDIR), so that the commands run as real
# processes count too. The two profiles are merged.
#
#   scripts/coverage.sh [--out DIR] [--summary FILE] [-- go test flags...]
#
# --out DIR       where cover.out (the merged profile), cover.html and summary.md go (default: coverage/)
# --summary FILE  append the Markdown summary to FILE, for CI: pass "$GITHUB_STEP_SUMMARY"
#
# Linux CI runs it on every push and pull request (docs/quality.md#coverage).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

out="$root/coverage"
summary=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    --summary) summary="$2"; shift 2 ;;
    --) shift; break ;;
    -h | --help) sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "coverage.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$out"
out="$(cd "$out" && pwd)"
rm -rf "$out/e2e" "$out/unit.out" "$out/e2e.out"
mkdir -p "$out/e2e"

module="$(go list -m)"

AGENT_TAG_E2E_COVERDIR="$out/e2e" go test -count=1 -coverprofile="$out/unit.out" -coverpkg=./... "$@" ./...

go tool covdata textfmt -i="$out/e2e" -o="$out/e2e.out"
{ cat "$out/unit.out"; tail -n +2 "$out/e2e.out"; } > "$out/cover.out"
go tool cover -html="$out/cover.out" -o "$out/cover.html"

# One row per package: the statements a test ran over the statements there are. A block that
# appears in several profiles (every test binary writes all packages) counts once, and counts as
# covered when any of them ran it.
report() {
  awk -v module="$module" '
    NR == 1 { next }
    {
      block = $1; stmts[block] = $2
      if ($3 > 0) hit[block] = 1
    }
    END {
      for (b in stmts) {
        file = b; sub(/:.*/, "", file)
        pkg = file; sub(/\/[^\/]*$/, "", pkg); sub("^" module "/?", "", pkg)
        if (pkg == "") pkg = "."
        total[pkg] += stmts[b]; all += stmts[b]
        if (b in hit) { covered[pkg] += stmts[b]; got += stmts[b] }
      }
      printf "A\t%d\t%d\n", all, got
      for (p in total) printf "R\t%.1f\t%s\t%d\n", (total[p] ? 100 * covered[p] / total[p] : 0), p, total[p]
    }' "$1" | sort -t "$(printf '\t')" -k1,1 -k2,2n | awk -F'\t' -v title="$2" '
    $1 == "A" {
      printf "### %s\n\n**%.1f%%** of %d statements are run by a test.\n\n", title, ($2 ? 100 * $3 / $2 : 0), $2
      print "| package | statements | covered |"
      print "| --- | ---: | ---: |"
    }
    $1 == "R" { printf "| `%s` | %d | %.1f%% |\n", $3, $4, $2 }'
}

{
  report "$out/cover.out" "Test coverage"
  echo
  echo "Unit tests and the end-to-end tests together, with \`-coverpkg=./...\`; the lowest-covered packages come first. The merged profile and an HTML report are attached to the run as the \`coverage\` artifact."
} > "$out/summary.md"

cat "$out/summary.md"
if [ -n "$summary" ]; then
  { cat "$out/summary.md"; echo; } >> "$summary"
fi
