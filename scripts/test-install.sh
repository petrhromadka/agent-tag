#!/usr/bin/env bash
# End-to-end test of install.sh against a release built here: a good install from a directory and
# over loopback HTTP, and the refusals (tampered binary, entry missing from SHA256SUMS, no
# SHA256SUMS, plain http to a remote host), each of which must leave the install directory as it
# was. Needs go (for the build), python3 (for the loopback server) and sh. CI runs it on Linux
# and macOS; install.ps1 has scripts/test-install.ps1 for Windows.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
server_pid=""
cleanup() {
  if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

failures=0
ok() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }
check() { # check DESCRIPTION CONDITION-COMMAND...
  local what="$1"; shift
  if "$@" >/dev/null 2>&1; then ok "$what"; else fail "$what"; fi
}

SH="${INSTALL_TEST_SH:-sh}"
install() { "$SH" "$root/install.sh" "$@"; }

echo "== build a release of this checkout for this machine"
"$root/scripts/build-release.sh" --out "$work/dist" --targets host --version v0.0.0-test >/dev/null
asset="$(awk '{print $2}' "$work/dist/SHA256SUMS")"
[ "$(wc -l <"$work/dist/SHA256SUMS" | tr -d ' ')" = 1 ] || { echo "expected one asset"; exit 1; }
echo "  $asset"

echo "== install from a directory"
install --base-url "$work/dist" --bin-dir "$work/bin1" >"$work/out1" 2>&1 || { cat "$work/out1"; fail "install from a directory exits 0"; }
cat "$work/out1"
check "binary is installed and executable" test -x "$work/bin1/agent-tag"
check "it is the release (version v0.0.0-test)" grep -q 'agent-tag v0.0.0-test (commit' < <("$work/bin1/agent-tag" version)
check "it is byte-identical to the build" cmp "$work/dist/$asset" "$work/bin1/agent-tag"
check "no temporary file is left behind" test "$(find "$work/bin1" -type f | wc -l | tr -d ' ')" = 1

echo "== install over HTTP on loopback"
python3 -u -m http.server 0 --bind 127.0.0.1 --directory "$work/dist" >"$work/server.log" 2>&1 &
server_pid=$!
port=""
for _ in $(seq 1 100); do
  port="$(sed -n 's/.*port \([0-9][0-9]*\).*/\1/p' "$work/server.log" | head -n 1)"
  [ -n "$port" ] && break
  sleep 0.1
done
[ -n "$port" ] || { cat "$work/server.log"; echo "the HTTP server did not start"; exit 1; }
install --base-url "http://127.0.0.1:$port" --bin-dir "$work/bin2" >/dev/null 2>&1 || fail "install over http://127.0.0.1 exits 0"
check "binary installed over HTTP is byte-identical" cmp "$work/dist/$asset" "$work/bin2/agent-tag"
kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
server_pid=""

refuses() { # refuses DESCRIPTION EXPECTED-TEXT BASE-URL: exit 1, message, install dir untouched
  local what="$1" text="$2" base="$3" bin="$work/bin-refuse"
  rm -rf "$bin"; mkdir -p "$bin"
  printf 'previous install\n' >"$bin/agent-tag"
  local code=0
  install --base-url "$base" --bin-dir "$bin" >"$work/stdout" 2>"$work/stderr" || code=$?
  if [ "$code" -ne 1 ]; then fail "$what: exit status $code, want 1"; return; fi
  if ! grep -q "$text" "$work/stderr"; then fail "$what: stderr lacks \"$text\""; cat "$work/stderr"; return; fi
  if [ "$(cat "$bin/agent-tag")" != "previous install" ] || [ "$(find "$bin" -type f | wc -l | tr -d ' ')" != 1 ]; then
    fail "$what: the install directory changed"; return
  fi
  ok "$what"
}

echo "== refusals"
cp -R "$work/dist" "$work/tampered"
printf 'x' >>"$work/tampered/$asset"
refuses "a tampered binary is refused" "does not match SHA256SUMS" "$work/tampered"
if grep -q "expected" "$work/stderr" && grep -q "got" "$work/stderr"; then ok "the refusal shows both hashes"; else fail "the refusal shows both hashes"; fi

cp -R "$work/dist" "$work/noentry"
echo "0000000000000000000000000000000000000000000000000000000000000000  agent-tag-plan9-amd64" >"$work/noentry/SHA256SUMS"
refuses "an asset missing from SHA256SUMS is refused" "has no entry" "$work/noentry"

cp -R "$work/dist" "$work/badhash"
echo "not-a-hash  $asset" >"$work/badhash/SHA256SUMS"
refuses "a malformed SHA256SUMS entry is refused" "not a SHA-256 hash" "$work/badhash"

cp -R "$work/dist" "$work/nosums"
rm "$work/nosums/SHA256SUMS"
refuses "a missing SHA256SUMS is refused" "cannot get" "$work/nosums"

refuses "plain http to a remote host is refused" "refusing to download" "http://example.com/releases"

echo
if [ "$failures" -ne 0 ]; then echo "test-install: $failures failure(s)"; exit 1; fi
echo "test-install: OK"
