#!/usr/bin/env bash
# Proves that a release build is reproducible: builds every target twice, the second time from a
# copy of the sources in another directory with an empty build cache, another time zone, locale
# and umask, and requires every byte to match. A third build with another SOURCE_DATE_EPOCH must
# differ, so that the comparison cannot pass vacuously. CI runs this on every change.
#
# Usage: scripts/check-reproducible.sh [--out DIR] [--use-a DIR] [--targets LIST] [--version V] [--packages]
#   --out DIR       keep both builds in DIR/a and DIR/b (default: a temporary directory, removed)
#   --use-a DIR     take build A from DIR (a directory made by scripts/build-release.sh, with its
#                   BUILD-INFO) instead of building it again: CI builds the release candidate once,
#                   hands it to the jobs that test it, and has this job rebuild only B. --targets
#                   and --version are then those of that build, and --out keeps B only.
#   --targets LIST  as for scripts/build-release.sh (default: all six targets)
#   --version V     the version stamped into the binaries (default: as for scripts/build-release.sh).
#                   The release workflow passes the tag, and ships build A.
#   --packages      build the archives and the .deb and .rpm packages too (scripts/build-release.sh
#                   --packages) and compare them like the binaries. With --use-a, a build A that has
#                   packages (packages=true in its BUILD-INFO) is compared with packages, always.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

die() { echo "check-reproducible: $*" >&2; exit 1; }

keep=""
use_a=""
targets=""
version_flag=""
packages=false
while [ $# -gt 0 ]; do
  case "$1" in
    --out) [ $# -ge 2 ] || die "--out needs a directory"; keep="$2"; shift 2 ;;
    --use-a) [ $# -ge 2 ] || die "--use-a needs a directory"; use_a="$2"; shift 2 ;;
    --targets) [ $# -ge 2 ] || die "--targets needs a list"; targets="$2"; shift 2 ;;
    --version) [ $# -ge 2 ] || die "--version needs a value"; version_flag="$2"; shift 2 ;;
    --packages) packages=true; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d;s/^# \{0,1\}//' ; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done
git rev-parse --git-dir >/dev/null 2>&1 || die "needs a git checkout (it copies the tracked files to a second directory)"
if [ -n "$use_a" ]; then
  [ -z "$targets" ] && [ -z "$version_flag" ] || die "--use-a takes the targets and the version of build A: do not pass --targets or --version"
  [ -f "$use_a/BUILD-INFO" ] && [ -f "$use_a/SHA256SUMS" ] || die "--use-a $use_a: no BUILD-INFO and SHA256SUMS there (a directory made by scripts/build-release.sh)"
  use_a="$(cd "$use_a" && pwd)"
  # What was handed over is what the build wrote down, before anything is compared with it.
  (cd "$use_a" && { sha256sum -c SHA256SUMS >/dev/null 2>&1 || shasum -a 256 -c SHA256SUMS >/dev/null 2>&1; }) ||
    die "--use-a $use_a: the files do not match its SHA256SUMS"
  targets="$(sed -n 's/^targets=//p' "$use_a/BUILD-INFO")"
  [ -n "$targets" ] || die "--use-a $use_a: BUILD-INFO has no targets"
  if grep -qx 'packages=true' "$use_a/BUILD-INFO"; then packages=true; fi
fi

if [ -n "$keep" ]; then
  mkdir -p "$keep"
  work="$(cd "$keep" && pwd)"
else
  work="$(mktemp -d)"
  trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
fi
mkdir -p "$work/b" "$work/c" "$work/src" "$work/tmp" "$work/gocache"

args=()
if [ -n "$targets" ]; then args+=(--targets "$targets"); fi
if $packages; then args+=(--packages); fi

if [ -n "$use_a" ]; then
  a="$use_a"
  echo "== build A: $a (built before, by the job that made the release candidate)"
else
  a="$work/a"
  mkdir -p "$a"
  echo "== build A: this checkout"
  "$root/scripts/build-release.sh" --out "$a" ${version_flag:+--version "$version_flag"} ${args[@]+"${args[@]}"}
fi

# Everything build A decided, written down by the script itself.
info() { sed -n "s/^$1=//p" "$a/BUILD-INFO"; }
version="$(info version)"; commit="$(info commit)"; epoch="$(info source_date_epoch)"
[ -n "$version" ] && [ -n "$commit" ] && [ -n "$epoch" ] || die "BUILD-INFO of build A is incomplete"

# nfpm, which makes the .deb and .rpm, is a tool of the packaging and not part of what is compared:
# it is built once, with the usual build cache, for build B and the control build.
if $packages && [ -z "${NFPM:-}" ]; then
  "$root/scripts/package-release.sh" --install-nfpm "$work/tools"
  export NFPM="$work/tools/nfpm"
fi

echo
echo "== build B: a copy in $work/src, empty build cache, TZ=Pacific/Kiritimati, LC_ALL=C, umask 077"
# Tracked and untracked-but-not-ignored files: the tree as it is, with no .git and no dist/.
git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf - | tar -xf - -C "$work/src"
(
  cd "$work/src"
  umask 077
  TZ=Pacific/Kiritimati LC_ALL=C TMPDIR="$work/tmp" GOCACHE="$work/gocache" \
    ./scripts/build-release.sh --out "$work/b" --version "$version" --commit "$commit" --epoch "$epoch" \
      ${args[@]+"${args[@]}"}
)

echo
status=0
for f in "$a"/*; do
  name="$(basename "$f")"
  if cmp -s "$f" "$work/b/$name"; then
    printf '  same      %s\n' "$name"
  else
    printf '  DIFFERENT %s\n' "$name"
    status=1
  fi
done
for f in "$work/b"/*; do
  if [ ! -e "$a/$(basename "$f")" ]; then
    printf '  only in B %s\n' "$(basename "$f")"
    status=1
  fi
done
if [ "$status" -ne 0 ]; then
  echo
  diff "$a/SHA256SUMS" "$work/b/SHA256SUMS" || true
  die "the two builds differ: the release is not reproducible"
fi

echo
echo "== control: another SOURCE_DATE_EPOCH must change the bytes"
ctl_target="${targets%%,*}"
[ -n "$ctl_target" ] || ctl_target="linux/amd64"
[ "$ctl_target" = host ] && ctl_target="$(go env GOOS)/$(go env GOARCH)"
ctl_args=()
if $packages; then ctl_args+=(--packages); fi
"$root/scripts/build-release.sh" --out "$work/c" --version "$version" --commit "$commit" --epoch "$((epoch + 86400))" --targets "$ctl_target" \
  ${ctl_args[@]+"${ctl_args[@]}"} >/dev/null
ctl_name="agent-tag-${ctl_target%%/*}-${ctl_target##*/}"
[ "${ctl_target%%/*}" = windows ] && ctl_name="$ctl_name.exe"
if cmp -s "$a/$ctl_name" "$work/c/$ctl_name"; then
  die "a build one day later has the same bytes as build A: the build date is not in the binary, so the comparison above proves nothing"
fi
echo "  $ctl_name differs, as it must"
if $packages; then
  # The packages and archives carry the build time too (the mtime of every file in them).
  for f in "$work/c"/agent-tag_* "$work/c"/agent-tag-*.rpm; do
    [ -f "$f" ] || continue
    if cmp -s "$f" "$a/$(basename "$f")"; then
      die "a build one day later has the same bytes as build A in $(basename "$f"): the build time is not in it, so the comparison above proves nothing"
    fi
    echo "  $(basename "$f") differs, as it must"
  done
fi

echo
n="$(wc -l <"$a/SHA256SUMS" | tr -d ' ')"
if $packages; then
  echo "check-reproducible: OK, $n files (binaries, archives, packages) are byte-identical across two independent builds"
else
  echo "check-reproducible: OK, $n binaries are byte-identical across two independent builds"
fi
cat "$a/SHA256SUMS"
