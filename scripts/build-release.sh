#!/usr/bin/env bash
# Reproducible release build: static binaries of agent-tag for Linux, macOS and Windows on amd64
# and arm64, a SHA256SUMS manifest and, with --packages, the archives and Linux packages of each. The same source, version, commit and SOURCE_DATE_EPOCH
# give the same bytes on any machine, in any directory. docs/install.md describes the flags and
# how to cut a release; scripts/check-reproducible.sh proves the property (CI runs it).
#
# Usage: scripts/build-release.sh [--out DIR] [--targets LIST] [--version V] [--commit C] [--epoch N]
#                                 [--packages]
#
#   --out DIR       output directory (default: dist/ in the repository)
#   --targets LIST  comma-separated os/arch pairs, or "host" for this machine's
#                   (default: linux, darwin and windows on amd64 and arm64)
#   --version V     version string, such as v1.2.3 (default: git describe, else "dev")
#   --commit C      commit id stamped into the binary (default: git rev-parse, else "unknown")
#   --epoch N       build time as Unix seconds (default: $SOURCE_DATE_EPOCH, else the commit time)
#   --packages      also write a .tar.gz or .zip per target and a .deb and .rpm per Linux target
#                   (scripts/package-release.sh; needs the network once, for nfpm), all listed in
#                   SHA256SUMS. Off by default: the gateway image builds with this script too.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

out="$root/dist"
targets="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64,windows/arm64"
version=""
commit=""
epoch="${SOURCE_DATE_EPOCH:-}"
packages=false

die() { echo "build-release: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --out) [ $# -ge 2 ] || die "--out needs a directory"; out="$2"; shift 2 ;;
    --targets) [ $# -ge 2 ] || die "--targets needs a list"; targets="$2"; shift 2 ;;
    --version) [ $# -ge 2 ] || die "--version needs a value"; version="$2"; shift 2 ;;
    --commit) [ $# -ge 2 ] || die "--commit needs a value"; commit="$2"; shift 2 ;;
    --epoch) [ $# -ge 2 ] || die "--epoch needs Unix seconds"; epoch="$2"; shift 2 ;;
    --packages) packages=true; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d;s/^# \{0,1\}//' ; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

# --- inputs: everything that ends up in the binary is decided here, none of it implicitly later.
in_git=false
if git -C "$root" rev-parse --git-dir >/dev/null 2>&1; then in_git=true; fi

if [ -z "$version" ]; then
  version="dev"
  if $in_git; then version="$(git -C "$root" describe --tags --always --dirty 2>/dev/null || echo dev)"; fi
fi
if [ -z "$commit" ]; then
  commit="unknown"
  if $in_git; then commit="$(git -C "$root" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"; fi
fi
if [ -z "$epoch" ] && $in_git; then epoch="$(git -C "$root" log -1 --format=%ct 2>/dev/null || true)"; fi
[ -n "$epoch" ] || die "no build time: set SOURCE_DATE_EPOCH or pass --epoch (this is not a git checkout)"

case "$epoch" in ''|*[!0-9]*) die "--epoch and SOURCE_DATE_EPOCH must be Unix seconds, got: $epoch" ;; esac
# These go into -ldflags -X, where a space or a quote would split the argument.
case "$version" in ''|*[!A-Za-z0-9._+-]*) die "version may only contain letters, digits and ._+-: $version" ;; esac
case "$commit" in ''|*[!A-Za-z0-9._+-]*) die "commit may only contain letters, digits and ._+-: $commit" ;; esac

utc() { # utc FORMAT: the build time in UTC, GNU date or BSD date
  date -u -d "@$epoch" "+$1" 2>/dev/null || date -u -r "$epoch" "+$1"
}
build_date="$(utc %Y-%m-%d)"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else die "need sha256sum or shasum"; fi
}

# --- toolchain: go.mod names the compiler releases are built with.
command -v go >/dev/null 2>&1 || die "go is not installed; go.mod wants $(awk '/^toolchain /{print $2}' go.mod)"
want_go="$(awk '/^toolchain /{print $2}' go.mod)"
[ -n "$want_go" ] || die "go.mod has no toolchain line"
have_go="$(go env GOVERSION)"
[ "$have_go" = "$want_go" ] || die "go.mod pins $want_go but this is $have_go (with GOTOOLCHAIN=auto, go switches by itself; GOTOOLCHAIN=local does not)"

if [ "$targets" = host ]; then targets="$(go env GOOS)/$(go env GOARCH)"; fi
targets="$(echo "$targets" | tr ',' ' ')"

mkdir -p "$out"
out="$(cd "$out" && pwd)"
rm -f "$out/SHA256SUMS" "$out/BUILD-INFO" "$out"/agent-tag_*.tar.gz "$out"/agent-tag_*.zip "$out"/agent-tag_*.deb "$out"/agent-tag-*.rpm

# One flag set for every target. -trimpath drops build paths, -buildvcs=false keeps the state of
# the checkout out of the binary, -buildid= keeps the build cache out of it, and the three -X
# values are the only inputs that vary between releases.
ldflags="-s -w -buildid= -X main.version=$version -X main.commit=$commit -X main.date=$build_date"

echo "build-release: $version  commit $commit  $build_date (SOURCE_DATE_EPOCH=$epoch)  $have_go"

# The targets build at the same time, each in a go build of its own: a build spends much of its time
# in the linker, which uses one core. What a build prints goes to a log, shown in target order.
logs="$(mktemp -d)"
trap 'rm -rf "$logs"' EXIT
names=""
built=()
pids=()
for t in $targets; do
  goos="${t%%/*}"; goarch="${t##*/}"
  [ "$goos/$goarch" = "$t" ] && [ -n "$goos" ] && [ -n "$goarch" ] || die "bad target $t (want os/arch)"
  name="agent-tag-$goos-$goarch"
  [ "$goos" = windows ] && name="$name.exe"
  env CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOAMD64=v1 GOARM64=v8.0 \
      GOFLAGS=-mod=readonly GOWORK=off GOEXPERIMENT= GOFIPS140=off \
    go build -trimpath -buildvcs=false -ldflags "$ldflags" -o "$out/$name" ./cmd/agent-tag >"$logs/$name" 2>&1 &
  pids+=("$!")
  built+=("$t $name")
  names="$names $name"
done
failed=""
for i in "${!pids[@]}"; do
  name="${built[$i]#* }"
  wait "${pids[$i]}" || failed="$failed $name"
  cat "$logs/$name"
done
[ -z "$failed" ] || die "the build failed for:$failed"

for entry in "${built[@]}"; do
  t="${entry%% *}"; name="${entry#* }"
  # The mtime is not part of the bytes, but a tool that archives dist/ should not see "now".
  touch -d "@$epoch" "$out/$name" 2>/dev/null || touch -t "$(utc %Y%m%d%H%M.%S)" "$out/$name"
  size="$(wc -c <"$out/$name" | tr -d ' ')"
  printf '  %-14s %-28s %6d KiB  %s\n' "$t" "$name" "$((size / 1024))" "$(sha256_of "$out/$name" | cut -c1-16)"
done

# SHA256SUMS: "<hash>  <name>" in byte order, the format sha256sum -c reads.
for name in $names; do
  printf '%s  %s\n' "$(sha256_of "$out/$name")" "$name"
done | LC_ALL=C sort -k2 >"$out/SHA256SUMS"

# BUILD-INFO records every input, so a rebuild can be started from it.
{
  echo "version=$version"
  echo "commit=$commit"
  echo "source_date_epoch=$epoch"
  echo "go=$have_go"
  echo "targets=$(echo "$targets" | tr ' ' ',')"
  echo "flags=CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0 -trimpath -buildvcs=false -ldflags \"$ldflags\""
} >"$out/BUILD-INFO"
touch -d "@$epoch" "$out/SHA256SUMS" "$out/BUILD-INFO" 2>/dev/null || touch -t "$(utc %Y%m%d%H%M.%S)" "$out/SHA256SUMS" "$out/BUILD-INFO"

count="$(wc -l <"$out/SHA256SUMS" | tr -d ' ')"
echo "build-release: wrote $count binaries, SHA256SUMS and BUILD-INFO to $out"

if $packages; then
  "$root/scripts/package-release.sh" "$out"
  count="$(wc -l <"$out/SHA256SUMS" | tr -d ' ')"
  echo "build-release: SHA256SUMS now lists $count files: the binaries, the archives and the packages"
fi
