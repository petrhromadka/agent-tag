#!/usr/bin/env bash
# Fills the Homebrew formula and the Scoop manifest in packaging/ with the version and the hashes
# of a release, read from its SHA256SUMS (as scripts/build-release.sh writes it).
#
# Usage: scripts/render-packaging.sh SHA256SUMS --version 1.2.3 [--out DIR]
#
#   SHA256SUMS       the manifest of the release; it must list all six binaries
#   --version V      the release version, with or without the leading v (default: BUILD-INFO
#                    next to SHA256SUMS)
#   --out DIR        where agent-tag.rb and agent-tag.json go (default: next to SHA256SUMS)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
die() { echo "render-packaging: $*" >&2; exit 1; }

sums=""
version=""
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || die "--version needs a value"; version="$2"; shift 2 ;;
    --out) [ $# -ge 2 ] || die "--out needs a directory"; out="$2"; shift 2 ;;
    -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d;s/^# \{0,1\}//' ; exit 0 ;;
    -*) die "unknown argument: $1 (try --help)" ;;
    *) [ -z "$sums" ] || die "one SHA256SUMS file only"; sums="$1"; shift ;;
  esac
done
[ -n "$sums" ] || die "usage: scripts/render-packaging.sh SHA256SUMS --version 1.2.3 [--out DIR]"
[ -f "$sums" ] || die "no such file: $sums"
[ -n "$out" ] || out="$(dirname "$sums")"
if [ -z "$version" ] && [ -f "$(dirname "$sums")/BUILD-INFO" ]; then
  version="$(sed -n 's/^version=//p' "$(dirname "$sums")/BUILD-INFO")"
fi
version="${version#v}"
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$' ||
  die "the version must look like 1.2.3 (got \"$version\"): a package manager cannot order a development version"

hash_of() { # hash_of ASSET
  local h
  h="$(awk -v n="$1" '{ f = $2; sub(/^\*/, "", f); if (f == n) print tolower($1) }' "$sums" | sort -u)"
  [ "$(printf '%s\n' "$h" | grep -c .)" = 1 ] || die "$sums must list $1 exactly once"
  case "$h" in *[!0-9a-f]*) die "the hash of $1 is not hexadecimal" ;; esac
  [ "${#h}" = 64 ] || die "the hash of $1 is not 64 characters"
  printf '%s' "$h"
}

mkdir -p "$out"
subst=(-e "s|@VERSION@|$version|g")
for pair in DARWIN_ARM64:darwin-arm64 DARWIN_AMD64:darwin-amd64 LINUX_ARM64:linux-arm64 LINUX_AMD64:linux-amd64 \
            WINDOWS_AMD64:windows-amd64.exe WINDOWS_ARM64:windows-arm64.exe; do
  subst+=(-e "s|@SHA256_${pair%%:*}@|$(hash_of "agent-tag-${pair#*:}")|g")
done

sed "${subst[@]}" "$root/packaging/homebrew/agent-tag.rb.in" >"$out/agent-tag.rb"
sed "${subst[@]}" "$root/packaging/scoop/agent-tag.json.in" >"$out/agent-tag.json"

if grep -n '@[A-Z0-9_]*@' "$out/agent-tag.rb" "$out/agent-tag.json"; then
  die "a placeholder was left unfilled (see above)"
fi
if command -v jq >/dev/null 2>&1; then jq -e . "$out/agent-tag.json" >/dev/null || die "agent-tag.json is not valid JSON"; fi
if command -v ruby >/dev/null 2>&1; then ruby -c "$out/agent-tag.rb" >/dev/null || die "agent-tag.rb is not valid Ruby"; fi

echo "render-packaging: agent-tag $version"
echo "  $out/agent-tag.rb     Homebrew formula, for Formula/agent-tag.rb of the tap"
echo "  $out/agent-tag.json   Scoop manifest, for bucket/agent-tag.json of the bucket"
