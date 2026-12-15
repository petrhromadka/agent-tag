#!/usr/bin/env bash
# Test coverage of the whole suite, with the standard toolchain only (no service, no token).
#
# It runs `go test` with -coverpkg=./... so that a package is credited for what the tests of other
# packages run through it, and it builds the binary the end-to-end tests drive with coverage
# instrumentation (e2e/e2e_test.go, AGENT_TAG_E2E_COVERDIR), so that the commands run as real
# processes count too. The profiles are merged.
#
#   scripts/coverage.sh [--out DIR] [--summary FILE]
#   scripts/coverage.sh --shard K/N --out DIR
#   scripts/coverage.sh --merge [--out DIR] [--summary FILE] PART...
#
# --out DIR       where cover.out (the merged profile), cover.html and summary.md go (default: coverage/)
# --summary FILE  append the Markdown summary to FILE, for CI: pass "$GITHUB_STEP_SUMMARY"
# --shard K/N     run slice K of N of the suite (scripts/test-shard.sh) and leave its profiles in DIR,
#                 without a report: CI runs the slices in separate jobs
# --merge PART... merge the profiles that --shard left in the PART directories, and report
#
# Linux CI runs it on every push and pull request (docs/quality.md#coverage), three slices and a
# merge.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

out="$root/coverage"
summary=""
shard=""
merge=false
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    --summary) summary="$2"; shift 2 ;;
    --shard) shard="$2"; shift 2 ;;
    --merge) merge=true; shift ;;
    -h | --help) sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    -*) echo "coverage.sh: unknown argument $1" >&2; exit 2 ;;
    *) break ;;
  esac
done

mkdir -p "$out"
out="$(cd "$out" && pwd)"

if [ -n "$shard" ]; then
  $merge && { echo "coverage.sh: --shard and --merge do not go together" >&2; exit 2; }
  rm -rf "$out/e2e" "$out"/*.out
  exec "$root/scripts/test-shard.sh" "$shard" --cover "$out"
fi

if $merge; then
  [ $# -gt 0 ] || { echo "coverage.sh: --merge needs the directories of the slices" >&2; exit 2; }
  parts=("$@")
else
  [ $# -eq 0 ] || { echo "coverage.sh: unknown argument $1" >&2; exit 2; }
  # The whole suite as one slice, in a directory of its own.
  rm -rf "$out/all"
  "$root/scripts/test-shard.sh" 1/1 --cover "$out/all"
  parts=("$out/all")
fi

module="$(go list -m)"

# The binaries the end-to-end tests ran, from every slice, as one text profile; then every profile
# of a test binary, with one mode line at the top.
covdirs=""
profiles=()
for p in "${parts[@]}"; do
  [ -d "$p" ] || { echo "coverage.sh: $p is not a directory" >&2; exit 2; }
  if [ -d "$p/e2e" ]; then covdirs="${covdirs:+$covdirs,}$p/e2e"; fi
  for f in "$p"/*.out; do
    [ -f "$f" ] && profiles+=("$f")
  done
done
[ "${#profiles[@]}" -gt 0 ] || { echo "coverage.sh: no profile in ${parts[*]}" >&2; exit 1; }
if [ -n "$covdirs" ]; then
  go tool covdata textfmt -i="$covdirs" -o="$out/e2e.out.tmp"
  profiles+=("$out/e2e.out.tmp")
fi
{
  head -n 1 "${profiles[0]}"
  for f in "${profiles[@]}"; do tail -n +2 "$f"; done
} > "$out/cover.out"
rm -f "$out/e2e.out.tmp"
go tool cover -html="$out/cover.out" -o "$out/cover.html"

# One row per package: the statements a test ran over the statements there are. A block that
# appears in several profiles (every test binary writes all packages) counts once, and counts as
# covered when any of them ran it.
report() {
  awk -v module="$module" '
    /^mode: / { next }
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
