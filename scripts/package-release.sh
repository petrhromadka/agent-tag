#!/usr/bin/env bash
# Adds the archives and the Linux packages of a release to a directory made by
# scripts/build-release.sh: one .tar.gz per Linux and macOS target, one .zip per Windows target,
# and a .deb and an .rpm per Linux target. Each carries the binary of the directory itself, the
# LICENSE, the man pages and the shell completions (Windows: PowerShell completion only). Every
# new file is listed in SHA256SUMS, so the signature and the build provenance of the release cover
# it like the binaries. The same inputs give the same bytes on any machine, in any directory:
# scripts/check-reproducible.sh --packages proves it. docs/install.md#linux-packages-and-archives
# has the layout and how to install.
#
# Usage: scripts/package-release.sh DIR
#        scripts/package-release.sh --install-nfpm TOOLDIR
#
#   DIR             a directory made by scripts/build-release.sh (binaries, SHA256SUMS, BUILD-INFO)
#   --install-nfpm  only install the nfpm below into TOOLDIR, for NFPM: scripts/check-reproducible.sh
#                   builds it once for its builds
#
# scripts/build-release.sh --packages runs it. Needs go (the archives are written by the Go
# standard library, scripts/mkarchive) and gzip. The .deb and .rpm are made by nfpm, version NFPM_VERSION
# below, which this script installs with `go install` into a temporary directory (nothing is added to
# go.mod); set NFPM to the path of a ready nfpm of that version to skip the download.
set -euo pipefail

# nfpm v2.49.0 (2026-11-12). Bump it here, in a pull request of its own: a new nfpm may change the
# bytes of the packages.
NFPM_VERSION="v2.49.0"
NFPM_MODULE="github.com/goreleaser/nfpm/v2/cmd/nfpm"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
die() { echo "package-release: $*" >&2; exit 1; }

install_nfpm() { # install_nfpm DIR
  # A version query: go install ignores go.mod and GOFLAGS of this checkout, and go.sum of nfpm
  # and the checksum database pin every module it builds from.
  env -u GOFLAGS GOWORK=off GOBIN="$1" go install "$NFPM_MODULE@$NFPM_VERSION" >&2 ||
    die "could not install nfpm $NFPM_VERSION (needs the network; or set NFPM to the path of a ready one)"
}

dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --install-nfpm) [ $# -eq 2 ] || die "--install-nfpm needs a directory, and nothing else"; mkdir -p "$2"; install_nfpm "$2"; exit 0 ;;
    -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d;s/^# \{0,1\}//' ; exit 0 ;;
    -*) die "unknown argument: $1 (try --help)" ;;
    *) [ -z "$dir" ] || die "one DIR only"; dir="$1"; shift ;;
  esac
done
[ -n "$dir" ] || die "usage: scripts/package-release.sh DIR (try --help)"
[ -f "$dir/BUILD-INFO" ] && [ -f "$dir/SHA256SUMS" ] || die "$dir has no BUILD-INFO and SHA256SUMS (a directory made by scripts/build-release.sh)"
dir="$(cd "$dir" && pwd)"

info() { sed -n "s/^$1=//p" "$dir/BUILD-INFO" | head -n 1; }
version="$(info version)"; epoch="$(info source_date_epoch)"; targets="$(info targets | tr ',' ' ')"
[ -n "$version" ] && [ -n "$epoch" ] && [ -n "$targets" ] || die "BUILD-INFO of $dir is incomplete"
case "$epoch" in ''|*[!0-9]*) die "source_date_epoch in BUILD-INFO is not Unix seconds: $epoch" ;; esac
case "$version" in ''|*[!A-Za-z0-9._+-]*) die "version may only contain letters, digits and ._+-: $version" ;; esac

command -v go >/dev/null 2>&1 || die "go is not installed"
command -v gzip >/dev/null 2>&1 || die "gzip is not installed"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else die "need sha256sum or shasum"; fi
}
utc() { date -u -d "@$epoch" "+$1" 2>/dev/null || date -u -r "$epoch" "+$1"; }
touch_epoch() { touch -d "@$epoch" "$@" 2>/dev/null || touch -t "$(utc %Y%m%d%H%M.%S)" "$@"; }

# The name of a version in a file name, and the version a package manager is given. A package
# manager orders versions, so a build that is not X.Y.Z[-pre][+meta] ("dev", a commit id) is
# packaged as 0.0.0-<it>, which sorts before every release.
plain="${version#v}"
pkgver="$plain"
printf '%s\n' "$pkgver" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$' || pkgver="0.0.0-$plain"

tmp="$(mktemp -d)"
trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT

# --- tools. -trimpath and a fixed environment keep the helper's own build out of the picture; it
# writes the archives, it is not shipped.
(cd "$root" && env CGO_ENABLED=0 GOFLAGS=-mod=readonly GOWORK=off go build -trimpath -buildvcs=false -o "$tmp/mkarchive" ./scripts/mkarchive)
(cd "$root" && env CGO_ENABLED=0 GOFLAGS=-mod=readonly GOWORK=off go build -trimpath -buildvcs=false -o "$tmp/agent-tag-host" ./cmd/agent-tag)
mkarchive="$tmp/mkarchive"

want_deb_rpm=false
for t in $targets; do case "$t" in linux/*) want_deb_rpm=true ;; esac; done
nfpm="${NFPM:-}"
if $want_deb_rpm && [ -z "$nfpm" ]; then
  mkdir "$tmp/tools"
  install_nfpm "$tmp/tools"
  nfpm="$tmp/tools/nfpm"
fi
if $want_deb_rpm; then
  [ -x "$nfpm" ] || die "NFPM=$nfpm is not an executable file"
  "$nfpm" --version 2>&1 | grep -q "ModuleSum" || die "$nfpm does not look like nfpm"
fi

# --- files shared by every package: license, man pages (as they are, and gzipped for the Linux
# packages, whose policies want that), completions of the shells.
common="$tmp/common"
mkdir -p "$common/man" "$common/completions"
cp "$root/LICENSE" "$common/LICENSE"
for page in "$root"/docs/man/*.1; do
  [ -f "$page" ] || die "no man pages in docs/man (scripts/gen-man.sh writes them)"
  "$mkarchive" gzip -o "$common/man/$(basename "$page").gz" "$page"
done
"$tmp/agent-tag-host" completion bash >"$common/completions/agent-tag.bash"
"$tmp/agent-tag-host" completion zsh >"$common/completions/_agent-tag"
"$tmp/agent-tag-host" completion fish >"$common/completions/agent-tag.fish"
"$tmp/agent-tag-host" completion powershell >"$common/completions/agent-tag.ps1"

assets=""
add_asset() { assets="$assets $1"; touch_epoch "$dir/$1"; }

for t in $targets; do
  goos="${t%%/*}"; goarch="${t##*/}"
  bin="$dir/agent-tag-$goos-$goarch"
  [ "$goos" = windows ] && bin="$bin.exe"
  [ -f "$bin" ] || die "$bin is not there: build it first (scripts/build-release.sh)"
  base="agent-tag_${plain}_${goos}_${goarch}"

  # --- the archive: one directory, named like the file, so that it unpacks into itself.
  files=("644:$base/LICENSE=$common/LICENSE")
  if [ "$goos" = windows ]; then
    files+=("755:$base/agent-tag.exe=$bin" "644:$base/completions/agent-tag.ps1=$common/completions/agent-tag.ps1")
    "$mkarchive" zip -epoch "$epoch" -o "$dir/$base.zip" "${files[@]}"
    add_asset "$base.zip"
  else
    files+=("755:$base/agent-tag=$bin"
            "644:$base/completions/agent-tag.bash=$common/completions/agent-tag.bash"
            "644:$base/completions/_agent-tag=$common/completions/_agent-tag"
            "644:$base/completions/agent-tag.fish=$common/completions/agent-tag.fish"
            "644:$base/completions/agent-tag.ps1=$common/completions/agent-tag.ps1")
    for page in "$root"/docs/man/*.1; do files+=("644:$base/man/man1/$(basename "$page")=$page"); done
    "$mkarchive" tgz -epoch "$epoch" -o "$dir/$base.tar.gz" "${files[@]}"
    add_asset "$base.tar.gz"
  fi

  # --- the .deb and .rpm of a Linux target.
  [ "$goos" = linux ] || continue
  case "$goarch" in amd64) rpmarch=x86_64 ;; arm64) rpmarch=aarch64 ;; *) die "no package architecture for $goarch" ;; esac
  sed -e "s|@ARCH@|$goarch|g" -e "s|@VERSION@|$pkgver|g" -e "s|@BIN@|$bin|g" -e "s|@STAGE@|$common|g" \
    "$root/packaging/nfpm/nfpm.yaml.in" >"$tmp/nfpm-$goarch.yaml"
  if grep -n '@[A-Z]*@' "$tmp/nfpm-$goarch.yaml"; then die "a placeholder was left unfilled (see above)"; fi
  # SOURCE_DATE_EPOCH is the time of every file in the package and of its build.
  SOURCE_DATE_EPOCH="$epoch" "$nfpm" package -f "$tmp/nfpm-$goarch.yaml" -p deb -t "$dir/agent-tag_${plain}_${goarch}.deb" >&2
  add_asset "agent-tag_${plain}_${goarch}.deb"
  SOURCE_DATE_EPOCH="$epoch" "$nfpm" package -f "$tmp/nfpm-$goarch.yaml" -p rpm -t "$dir/agent-tag-${plain}-1.${rpmarch}.rpm" >&2
  add_asset "agent-tag-${plain}-1.${rpmarch}.rpm"
done

# --- SHA256SUMS lists the binaries and now the archives and packages too, in byte order.
{
  # a second run of this script replaces the lines of the first
  awk -v names="$assets" 'BEGIN { n = split(names, a, " "); for (i = 1; i <= n; i++) skip[a[i]] = 1 } { f = $2; sub(/^\*/, "", f); if (!(f in skip)) print }' "$dir/SHA256SUMS"
  for name in $assets; do
    printf '%s  %s\n' "$(sha256_of "$dir/$name")" "$name"
  done
} | LC_ALL=C sort -k2 >"$dir/SHA256SUMS.new"
mv "$dir/SHA256SUMS.new" "$dir/SHA256SUMS"

# BUILD-INFO says that the packages are there and what made them, so that a rebuild starts from it.
{
  grep -v '^packages=\|^nfpm=\|^package_version=' "$dir/BUILD-INFO" || true
  echo "packages=true"
  echo "package_version=$pkgver"
  if $want_deb_rpm; then echo "nfpm=$NFPM_VERSION"; fi
} >"$dir/BUILD-INFO.new"
mv "$dir/BUILD-INFO.new" "$dir/BUILD-INFO"
touch_epoch "$dir/SHA256SUMS" "$dir/BUILD-INFO"

n=0; for _ in $assets; do n=$((n + 1)); done
echo "package-release: wrote $n archives and packages to $dir ($plain, package version $pkgver)"
for name in $assets; do printf '  %-48s %6d KiB\n' "$name" "$(($(wc -c <"$dir/$name") / 1024))"; done
