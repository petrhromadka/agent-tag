#!/usr/bin/env bash
# Scripted first run of 'agent-tag init' on a clean state, the way a user or a CI job runs it:
# init, init again (nothing may change), verify and launch under the tag it issued, JSON output.
# Runs on Linux, macOS and Windows (Git Bash); CI runs it on all three. State goes to a temporary
# directory, never to your real configuration.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
if command -v cygpath >/dev/null 2>&1; then
  work="$(cygpath -m "$work")" # native path for the Windows binary
fi

exe="$work/agent-tag$(go env GOEXE)"
go build -buildvcs=false -o "$exe" ./cmd/agent-tag

export AGENT_TAG_HOME="$work/state"
export HOME="$work/home" USERPROFILE="$work/home"
mkdir -p "$HOME/.claude" # an agent product for init to find

fail() { echo "validate-init: $*" >&2; exit 1; }

# Without a terminal and without --yes init refuses instead of guessing.
if "$exe" init </dev/null >/dev/null 2>"$work/err"; then fail "init without --yes did not refuse"; fi
grep -q -- '--yes' "$work/err" || fail "the refusal does not say to pass --yes: $(cat "$work/err")"

first="$("$exe" init --yes --owner "CI team" --attach auto)"
printf '%s\n' "$first"
for want in "[1/5] Owner" "created" "issued" "verified" "claude-code" "Done. Next:"; do
  grep -qF -- "$want" <<<"$first" || fail "the first run does not print: $want"
done
id="$(grep -o 'agt2_[0-9a-f]*_[0-9a-f]*' <<<"$first" | head -1)"
[ -n "$id" ] || fail "no tag id in the output"

second="$("$exe" init --yes --owner "CI team" --attach auto)"
grep -qF "Already set up, nothing changed." <<<"$second" || fail "the second run is not idempotent:
$second"
grep -qF "$id" <<<"$second" || fail "the second run did not reuse the tag $id"

"$exe" verify "$id"
"$exe" list --tags | grep -qF "$id" || fail "list --tags does not show $id"
"$exe" run --tag "$id" -- "$exe" version

json="$("$exe" init --yes --json --owner "CI team")"
grep -qF '"changed": false' <<<"$json" || fail "init --json reports a change on a third run: $json"

echo "validate-init: ok"
