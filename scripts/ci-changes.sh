#!/usr/bin/env bash
# Decides which CI jobs a change needs: "code=false" when every changed file is documentation,
# "code=true" otherwise and whenever the answer cannot be worked out. The `changes` job of
# .github/workflows/ci.yml runs it; the heavy jobs (the Windows and macOS tests, the containers,
# the release build) read the answer and skip themselves, so that a documentation change costs the
# link check and the tests that read the Markdown, not the whole matrix (docs/development.md#ci).
#
# It also prints "macos=true" when a changed file can behave differently on macOS (see is_macos
# below), and whenever the answer cannot be worked out: a pull request runs the macOS tests only
# then. A push to main, the merge queue and the weekly run always run them.
#
# Usage: scripts/ci-changes.sh [--list] BASE HEAD [--three-dot]
#   BASE HEAD     the two commits to compare (both must be in the checkout)
#   --three-dot   compare HEAD with the merge base of BASE and HEAD (a pull request: what the
#                 branch changed, not what the base branch gained meanwhile)
#   --list        print the changed files and the verdict of each, then the answer
# Prints "code=true|false" and "macos=true|false" (and appends them to $GITHUB_OUTPUT when that is
# set).
#
# What counts as documentation: Markdown files (except under testdata/ and CHANGELOG.md, which
# scripts/test-release.sh reads), screenshots under docs/img and docs/assets, LICENSE and the
# issue forms. Everything else, including docs/schema, docs/man and the recorded top-demo.cast,
# is read by a test or generated from the code, so it is code here.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

die() { echo "ci-changes: $*" >&2; exit 2; }

list=false
three_dot=false
args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --list) list=true; shift ;;
    --three-dot) three_dot=true; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d;s/^# \{0,1\}//' ; exit 0 ;;
    -*) die "unknown argument: $1 (try --help)" ;;
    *) args+=("$1"); shift ;;
  esac
done
[ "${#args[@]}" -eq 2 ] || die "needs BASE and HEAD (try --help)"
base="${args[0]}"
head="${args[1]}"

emit() { # emit CODE MACOS: each true or false
  printf 'code=%s\nmacos=%s\n' "$1" "$2"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then printf 'code=%s\nmacos=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"; fi
  exit 0
}

# Fail safe: anything unclear means "run everything".
case "$base" in ''|*[!0]*) ;; *) echo "ci-changes: no base commit (a new branch): running everything" >&2; emit true true ;; esac
base="$(git rev-parse --verify --quiet "$base^{commit}")" || { echo "ci-changes: the base commit is not in the checkout: running everything" >&2; emit true true; }
head="$(git rev-parse --verify --quiet "$head^{commit}")" || { echo "ci-changes: the head commit is not in the checkout: running everything" >&2; emit true true; }

range="$base..$head"
if $three_dot; then range="$base...$head"; fi
files="$(git diff --name-only --no-renames "$range")" || { echo "ci-changes: git diff failed: running everything" >&2; emit true true; }
# A change that touches no file (an empty merge, a re-run) has nothing to skip.
[ -n "$files" ] || { echo "ci-changes: no changed files: running everything" >&2; emit true true; }

is_docs() { # is_docs PATH
  case "$1" in
    CHANGELOG.md) return 1 ;;
    */testdata/*|testdata/*) return 1 ;;
    *.md|LICENSE|docs/img/*.png|docs/img/*.gif|docs/img/*.svg|docs/assets/*.png|docs/assets/*.gif|docs/assets/*.svg) return 0 ;;
    .github/ISSUE_TEMPLATE/*|.github/CODEOWNERS|.github/FUNDING.yml) return 0 ;;
    *) return 1 ;;
  esac
}

# is_macos PATH: can the change of this file make the macOS tests pass or fail differently? The list
# is generous on purpose: a file of a platform package, of the release and install machinery or of
# CI itself, the module's requirements, a file whose name names a platform, and every Go file (as it
# is in HEAD) that mentions darwin or has a build constraint for unix or against Windows or Linux.
is_macos() {
  case "$1" in
    go.mod | go.sum | install.sh | .github/workflows/ci.yml | .github/actions/*) return 0 ;;
    packaging/* | scripts/mkarchive/* | scripts/test-install.sh | scripts/build-release.sh) return 0 ;;
    scripts/package-release.sh | scripts/render-packaging.sh | scripts/test-shard.sh) return 0 ;;
    scripts/validate-init.sh | scripts/ci-changes.sh | scripts/coverage.sh) return 0 ;;
    internal/proc/* | internal/codesign/* | internal/hostid/* | internal/safefile/*) return 0 ;;
    internal/policy/* | internal/respond/* | internal/integrate/* | internal/managed/* | internal/tui/*) return 0 ;;
  esac
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
    *darwin* | *macos* | *launchd* | *brew* | *_unix* | *_bsd* | *_other*) return 0 ;;
  esac
  case "$1" in
    *.go)
      local text
      # A file the change deleted has no content in HEAD; its name and directory decided above.
      text="$(git show "$head:$1" 2>/dev/null)" || return 1
      grep -qi 'darwin' <<<"$text" && return 0
      grep -qE '^//go:build .*(unix|!windows|!linux)' <<<"$text" && return 0
      ;;
  esac
  return 1
}

code=false
macos=false
while IFS= read -r f; do
  if is_docs "$f"; then
    if $list; then printf '  docs  %s\n' "$f"; fi
  else
    code=true
    if is_macos "$f"; then
      macos=true
      if $list; then printf '  code  %s  (macOS)\n' "$f"; fi
    elif $list; then
      printf '  code  %s\n' "$f"
    fi
  fi
done <<<"$files"
emit "$code" "$macos"
