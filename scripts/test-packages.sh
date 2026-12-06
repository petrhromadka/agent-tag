#!/usr/bin/env bash
# Installs the .deb or .rpm of a release on this machine with its own package manager, checks what
# was installed and that it works, and removes the package again. It changes the machine it runs
# on, so it is meant for a container: CI runs it in Debian, Ubuntu and Fedora images
# (docs/development.md#ci), and it refuses to run elsewhere unless --force says so.
#
# Usage: scripts/test-packages.sh DIR [--force]
#
#   DIR      a directory made by scripts/build-release.sh --packages (the packages, BUILD-INFO,
#            SHA256SUMS); the package of this machine's architecture is the one tested
#   --force  run outside a container (it installs and removes a system package: needs root)
#
# apt-get is used where there is dpkg, dnf where there is rpm. Exit 0 only when every check passed.
set -euo pipefail

failures=0
ok() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }
check() { # check DESCRIPTION COMMAND...
  local what="$1"; shift
  if "$@" >/dev/null 2>&1; then ok "$what"; else fail "$what"; fi
}
die() { echo "test-packages: $*" >&2; exit 1; }
# Container images are bare: this uses coreutils, grep, awk, gzip and bash, and nothing else (no
# cmp, no ldd), so a missing tool is never mistaken for a broken package.
sha() { sha256sum | cut -d' ' -f1; }
same_as() { [ "$(sha)" = "$(sha <"$1")" ]; } # the standard input has the content of the file

dir=""
force=false
while [ $# -gt 0 ]; do
  case "$1" in
    --force) force=true; shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d;s/^# \{0,1\}//' ; exit 0 ;;
    -*) die "unknown argument: $1 (try --help)" ;;
    *) [ -z "$dir" ] || die "one DIR only"; dir="$1"; shift ;;
  esac
done
[ -n "$dir" ] || die "usage: scripts/test-packages.sh DIR [--force] (try --help)"
[ -f "$dir/BUILD-INFO" ] || die "$dir has no BUILD-INFO (a directory made by scripts/build-release.sh --packages)"
dir="$(cd "$dir" && pwd)"
[ "$(id -u)" = 0 ] || die "this installs a package: run it as root, in a container"
if ! $force && [ ! -e /.dockerenv ] && [ ! -e /run/.containerenv ]; then
  die "this does not look like a container, and it installs and removes a system package: run it in one, or pass --force"
fi

version="$(sed -n 's/^version=//p' "$dir/BUILD-INFO")"
plain="${version#v}"
case "$(uname -m)" in
  x86_64) arch=amd64; rpmarch=x86_64 ;;
  aarch64|arm64) arch=arm64; rpmarch=aarch64 ;;
  *) die "no package for $(uname -m)" ;;
esac

if command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  kind=deb
  pkg="$dir/agent-tag_${plain}_${arch}.deb"
elif command -v rpm >/dev/null 2>&1 && command -v dnf >/dev/null 2>&1; then
  kind=rpm
  pkg="$dir/agent-tag-${plain}-1.${rpmarch}.rpm"
else
  die "neither dpkg with apt-get nor rpm with dnf is here"
fi
[ -f "$pkg" ] || die "no $pkg"
# What was built is what is installed: the package is the one SHA256SUMS lists.
if [ -f "$dir/SHA256SUMS" ] && command -v sha256sum >/dev/null 2>&1; then
  (cd "$dir" && grep -F -- "  $(basename "$pkg")" SHA256SUMS | sha256sum -c - >/dev/null 2>&1) || die "$(basename "$pkg") does not match SHA256SUMS"
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
os_name="$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"')"
echo "test-packages: $(basename "$pkg") on ${os_name:-an unknown system} ($(uname -m))"

# Container images of Ubuntu and Debian's slim variants tell dpkg to leave out man pages and
# documentation to stay small; the man pages are what is being checked here, so they are put back.
install_pkg() {
  if [ "$kind" = deb ]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      -o Dpkg::Options::=--path-include=/usr/share/man/* -o Dpkg::Options::=--path-include=/usr/share/doc/*/copyright "$pkg"
  else dnf install -y "$pkg"; fi
}
remove_pkg() {
  if [ "$kind" = deb ]; then DEBIAN_FRONTEND=noninteractive apt-get remove -y agent-tag
  else dnf remove -y agent-tag; fi
}
installed() { if [ "$kind" = deb ]; then dpkg -s agent-tag; else rpm -q agent-tag; fi; }
not_installed() { ! installed; }
not_on_path() { hash -r; ! command -v agent-tag; } # the shell remembers where it ran agent-tag from
files_unchanged() { # the package manager's own verification prints a line for every file that differs
  if [ "$kind" = rpm ]; then [ -z "$(rpm -V agent-tag)" ]; else [ -z "$(dpkg --verify agent-tag)" ]; fi
}

echo "== not installed yet"
if command -v agent-tag >/dev/null 2>&1; then die "agent-tag is already on this machine: $(command -v agent-tag)"; fi

echo "== install"
install_pkg >"$work/install.log" 2>&1 || { cat "$work/install.log"; die "the package manager refused the package"; }
ok "$([ "$kind" = deb ] && echo apt-get || echo dnf) installed it"
check "the package manager knows it" installed
# Fedora's PATH lists /usr/sbin before /usr/bin and the two are one directory: compare real paths.
check "agent-tag is on the PATH, and it is /usr/bin/agent-tag" test "$(readlink -f "$(command -v agent-tag)")" = /usr/bin/agent-tag
said="$(agent-tag version | head -n 1)"
case "$said" in
  "agent-tag $version "*|"agent-tag $version") ok "agent-tag version: $said" ;;
  *) fail "agent-tag version says \"$said\", not $version" ;;
esac
check "version --json is JSON with the version" bash -c "agent-tag version --json | grep -q '\"version\": \"$version\"'"
check "the installed binary is the release binary" bash -c "$(declare -f sha same_as); same_as '$dir/agent-tag-linux-$arch' </usr/bin/agent-tag"

echo "== files"
# The man pages are the ones this binary writes: nothing older, nothing missing.
agent-tag man --out "$work/man" >/dev/null
pages=0
for page in "$work"/man/*.1; do
  pages=$((pages + 1))
  name="$(basename "$page")"
  if ! gzip -dc "/usr/share/man/man1/$name.gz" 2>/dev/null | same_as "$page"; then fail "the man page $name is missing or differs from 'agent-tag man'"; fi
done
if [ "$pages" -ge 80 ]; then ok "all $pages man pages are installed, as 'agent-tag man' writes them"; else fail "only $pages man pages"; fi
check "no other man page of agent-tag is installed" bash -c "[ \"\$(ls /usr/share/man/man1/agent-tag*.1.gz | wc -l)\" = $pages ]"
for shell in bash zsh fish; do
  case "$shell" in
    bash) path=/usr/share/bash-completion/completions/agent-tag ;;
    fish) path=/usr/share/fish/vendor_completions.d/agent-tag.fish ;;
    zsh) if [ "$kind" = deb ]; then path=/usr/share/zsh/vendor-completions/_agent-tag; else path=/usr/share/zsh/site-functions/_agent-tag; fi ;;
  esac
  check "the $shell completion is installed and is what 'agent-tag completion $shell' writes" bash -c "$(declare -f sha same_as); agent-tag completion $shell | same_as '$path'"
done
check "the bash completion parses" bash -n /usr/share/bash-completion/completions/agent-tag
if [ "$kind" = deb ]; then
  check "the license is /usr/share/doc/agent-tag/copyright" grep -q 'Apache License' /usr/share/doc/agent-tag/copyright
else
  check "the license is /usr/share/licenses/agent-tag/LICENSE" grep -q 'Apache License' /usr/share/licenses/agent-tag/LICENSE
  check "the license is marked as a license file" bash -c "rpm -qL agent-tag | grep -q LICENSE"
fi
if command -v man >/dev/null 2>&1; then
  check "man finds the page" bash -c "man -w agent-tag >/dev/null"
fi
check "the package manager's own verification finds no file changed" files_unchanged

echo "== it works"
home="$work/home"
mkdir -p "$home"
check "agent-tag help exits 0" env HOME="$home" agent-tag help
check "agent-tag keygen makes a key" env HOME="$home" AGENT_TAG_HOME="$home/.agent-tag" agent-tag keygen

echo "== install again (the same version), then remove"
check "installing the same package again works" install_pkg
check "it is still one package" installed
remove_pkg >"$work/remove.log" 2>&1 || { cat "$work/remove.log"; fail "the package manager could not remove the package"; }
check "agent-tag is gone from the PATH" not_on_path
check "the package manager does not know it" not_installed
leftovers="$(ls /usr/bin/agent-tag /usr/share/man/man1/agent-tag* /usr/share/bash-completion/completions/agent-tag \
  /usr/share/fish/vendor_completions.d/agent-tag.fish /usr/share/zsh/vendor-completions/_agent-tag \
  /usr/share/zsh/site-functions/_agent-tag /usr/share/doc/agent-tag /usr/share/licenses/agent-tag 2>/dev/null || true)"
if [ -z "$leftovers" ]; then ok "every file of the package is gone"; else fail "left behind: $leftovers"; fi

if [ "$failures" -gt 0 ]; then echo "$failures check(s) failed"; exit 1; fi
echo "all package checks passed"
