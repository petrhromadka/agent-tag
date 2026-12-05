#!/bin/sh
# Installs the agent-tag release binary for this machine (Linux or macOS, amd64 or arm64).
#
# Downloads the binary and the release's SHA256SUMS, checks the binary against it, and only then
# puts it in place. A mismatch, a missing entry or a missing manifest stops the install with
# nothing written. Windows: use install.ps1.
#
# Usage: sh install.sh [--version VERSION] [--bin-dir DIR] [--base-url URL_OR_DIR]
#
#   --version V      release to install, such as v1.2.3 (default: the latest release)
#   --bin-dir DIR    where agent-tag goes (default: ~/.local/bin)
#   --base-url U     read the assets from here instead of the GitHub release: an https:// URL,
#                    a loopback http:// URL, or a directory holding agent-tag-<os>-<arch> and
#                    SHA256SUMS (a mirror, or a release downloaded by hand)
#
# What the check does and does not prove: docs/install.md.
set -eu

repo="petrhromadka/agent-tag"
version="latest"
bin_dir="${HOME:-}/.local/bin"
base_url=""

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  red='\033[31m'; dim='\033[2m'; bold='\033[1m'; reset='\033[0m'
else
  red=''; dim=''; bold=''; reset=''
fi

die() {
  printf '%binstall.sh: %s%b\n' "$red" "$*" "$reset" >&2
  exit 1
}

usage() {
  sed -n '2,/^set -eu/p' "$0" | sed '$d;s/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || die "--version needs a value"; version="$2"; shift 2 ;;
    --bin-dir) [ $# -ge 2 ] || die "--bin-dir needs a directory"; bin_dir="$2"; shift 2 ;;
    --base-url) [ $# -ge 2 ] || die "--base-url needs a URL or directory"; base_url="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'install.sh: unknown argument: %s (try --help)\n' "$1" >&2; exit 2 ;;
  esac
done
[ -n "$bin_dir" ] || die "HOME is not set: pass --bin-dir"

# --- platform
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  MINGW*|MSYS*|CYGWIN*) die "this is Windows: use install.ps1" ;;
  *) die "no agent-tag release for $(uname -s); build from source: go install github.com/$repo/cmd/agent-tag@latest" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "no agent-tag release for $(uname -m); build from source: go install github.com/$repo/cmd/agent-tag@latest" ;;
esac
# A shell running under Rosetta reports x86_64 on an Apple silicon Mac; the arm64 build is the right one.
if [ "$os" = darwin ] && [ "$arch" = amd64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
  arch=arm64
fi
asset="agent-tag-$os-$arch"

# --- where the assets come from
if [ -z "$base_url" ]; then
  case "$version" in
    latest) base_url="https://github.com/$repo/releases/latest/download" ;;
    [0-9]*) base_url="https://github.com/$repo/releases/download/v$version" ;;
    *) base_url="https://github.com/$repo/releases/download/$version" ;;
  esac
elif [ -d "$base_url" ]; then
  base_url="file://$(cd "$base_url" && pwd)"
fi
case "$base_url" in
  https://*|file://*|http://127.0.0.1|http://127.0.0.1[:/]*|http://localhost|http://localhost[:/]*|"http://[::1]"|"http://[::1]"[:/]*) ;;
  *) die "refusing to download from $base_url: use https://, a loopback http:// URL or a directory" ;;
esac
base_url="${base_url%/}"

# --- tools
if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
elif command -v openssl >/dev/null 2>&1; then
  sha256() { openssl dgst -sha256 "$1" | awk '{print $NF}'; }
else
  die "need sha256sum, shasum or openssl to check the download"
fi

fetch() { # fetch URL DEST
  case "$1" in
    file://*) cp "${1#file://}" "$2" 2>/dev/null ;;
    https://*)
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --connect-timeout 15 --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$2" "$1"
      elif command -v wget >/dev/null 2>&1; then
        wget -q --https-only -O "$2" "$1"
      else
        die "need curl or wget"
      fi ;;
    *)
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --connect-timeout 15 -o "$2" "$1"
      elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
      else
        die "need curl or wget"
      fi ;;
  esac
}

tmp="$(mktemp -d)"
installing=""
cleanup() {
  rm -rf "$tmp"
  if [ -n "$installing" ]; then rm -f "$installing"; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

printf '%bInstalling agent-tag%b %s for %s/%s\n' "$bold" "$reset" "$version" "$os" "$arch"
printf '  %-9s %s\n' "from" "$base_url"

fetch "$base_url/SHA256SUMS" "$tmp/SHA256SUMS" || die "cannot get $base_url/SHA256SUMS (is there a release $version with assets?)"
fetch "$base_url/$asset" "$tmp/$asset" || die "cannot get $base_url/$asset"
size="$(wc -c <"$tmp/$asset" | tr -d ' ')"
printf '  %-9s %s  %s KiB\n' "download" "$asset" "$((size / 1024))"

# --- verify: the manifest must list this asset exactly once (or always with the same hash), and
# the downloaded bytes must hash to it.
want="$(awk -v n="$asset" '{ f = $2; sub(/^\*/, "", f); if (f == n) print tolower($1) }' "$tmp/SHA256SUMS" | sort -u)"
if [ -z "$want" ]; then
  die "refusing to install: SHA256SUMS has no entry for $asset. Nothing was installed."
fi
if [ "$(printf '%s\n' "$want" | wc -l | tr -d ' ')" -ne 1 ]; then
  die "refusing to install: SHA256SUMS lists $asset with different hashes. Nothing was installed."
fi
case "$want" in
  *[!0-9a-f]*) die "refusing to install: the SHA256SUMS entry for $asset is not a SHA-256 hash. Nothing was installed." ;;
esac
[ "${#want}" -eq 64 ] || die "refusing to install: the SHA256SUMS entry for $asset is not a SHA-256 hash. Nothing was installed."
got="$(sha256 "$tmp/$asset")"
if [ "$got" != "$want" ]; then
  printf '%binstall.sh: refusing to install: %s does not match SHA256SUMS%b\n' "$red" "$asset" "$reset" >&2
  printf '  %-9s %s\n' "expected" "$want" >&2
  printf '  %-9s %s\n' "got" "$got" >&2
  printf 'Nothing was installed.\n' >&2
  exit 1
fi
printf '  %-9s sha256 %.16s... matches SHA256SUMS\n' "verify" "$got"

# --- install: write next to the target and rename, so a running agent-tag is replaced atomically.
mkdir -p "$bin_dir" || die "cannot create $bin_dir"
target="$bin_dir/agent-tag"
previous=""
if [ -x "$target" ]; then previous="$("$target" version 2>/dev/null | head -n 1 || true)"; fi
installing="$bin_dir/.agent-tag.$$"
cp "$tmp/$asset" "$installing"
chmod 755 "$installing"
mv -f "$installing" "$target"
installing=""
printf '  %-9s %s\n' "install" "$target"

if ! now="$("$target" version 2>&1)"; then
  die "installed $target but it does not run: $now"
fi
now="$(printf '%s\n' "$now" | head -n 1)"
printf '  %-9s %s\n' "version" "$now"
if [ -n "$previous" ] && [ "$previous" != "$now" ]; then
  printf '  %-9s %b%s%b\n' "replaced" "$dim" "$previous" "$reset"
fi

# shellcheck disable=SC2016  # the literal $PATH is what the user should type
case ":${PATH:-}:" in
  *":$bin_dir:"*) printf '\nNext: agent-tag keygen\n' ;;
  *) printf '\n%s is not on your PATH. Add it for this shell:\n  export PATH="%s:%s"\nthen run: agent-tag keygen\n' "$bin_dir" "$bin_dir" '$PATH' ;;
esac
