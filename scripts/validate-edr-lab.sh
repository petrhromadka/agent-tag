#!/usr/bin/env bash
# Smoke test of the EDR detection lab (deploy/demo/compose.edr.yaml, docs/demo-lab.md): runs the
# one command of the documentation,
#
#   docker compose -f deploy/demo/compose.edr.yaml up --build --abort-on-container-exit
#
# and checks that it exits 0, that its output shows one verified, one claim-invalid and one untagged
# agent and the two hits of the Elastic rule, that Elasticsearch is published nowhere, and that
# `down -v` removes everything. Needs docker with compose v2 and pulls the Elasticsearch image
# (a large one) and two base images. Set AGENT_TAG_DEMO_KEEP=1 to leave the lab as it is (stop it
# with `docker compose -f deploy/demo/compose.edr.yaml down -v`).
#
#   scripts/validate-edr-lab.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose=(docker compose -f "$root/deploy/demo/compose.edr.yaml")
work="$(mktemp -d)"
failed=1

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  if [ -n "${CI:-}" ]; then
    echo "validate-edr-lab: docker is not available (required in CI)" >&2
    exit 1
  fi
  echo "validate-edr-lab: SKIPPED: docker is not available" >&2
  exit 0
fi

cleanup() {
  if [ "$failed" -ne 0 ]; then
    echo "--- the lab failed; its containers:" >&2
    "${compose[@]}" ps --all >&2 || true
  fi
  if [ "${AGENT_TAG_DEMO_KEEP:-}" = 1 ] && [ "$failed" -eq 0 ]; then
    echo "the lab is still there (AGENT_TAG_DEMO_KEEP=1); remove it with: ${compose[*]} down -v"
  else
    "${compose[@]}" down --volumes --remove-orphans --timeout 5 >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

fail() {
  echo "edr lab: $*" >&2
  exit 1
}

# expect <name> <file> <fixed text> [count]: the file holds the text, exactly <count> times if given.
expect() {
  local name="$1" file="$2" text="$3" count="${4:-}" got
  got="$(grep -cF -- "$text" "$file" || true)"
  if [ -n "$count" ]; then
    [ "$got" = "$count" ] || fail "$name: want $count line(s) with '$text', found $got in:
$(cat "$file")"
  else
    [ "$got" -gt 0 ] || fail "$name: no line with '$text' in:
$(cat "$file")"
  fi
  echo "ok: $name"
}

"${compose[@]}" down --volumes --remove-orphans --timeout 5 >/dev/null 2>&1 || true

# The Elastic image is the slow part of a cold start: pull it while the lab image builds.
pull() {
  for attempt in 1 2 3; do
    if "${compose[@]}" pull --quiet elasticsearch; then
      return 0
    fi
    [ "$attempt" = 3 ] || sleep 10
  done
  return 1
}
echo "pulling Elasticsearch and building the lab image"
pull &
pulling=$!
"${compose[@]}" build --quiet lab
wait "$pulling" || fail "could not pull the Elasticsearch image"

echo "starting the lab: docker compose -f deploy/demo/compose.edr.yaml up --build --abort-on-container-exit"
start=$SECONDS
code=0
"${compose[@]}" up --build --abort-on-container-exit >"$work/lab.log" 2>&1 || code=$?
echo "the lab ran $((SECONDS - start)) s and exited $code"
sed 's/^[^|]*| //' "$work/lab.log" >"$work/out.txt"
[ "$code" = 0 ] || {
  cat "$work/lab.log" >&2
  fail "docker compose up exited $code, want 0"
}

expect "the lab says it passed" "$work/out.txt" "edr lab: verified=1 claim-invalid=1 untagged=1 - all checks passed" 1
expect "the tagged agent is verified" "$work/out.txt" "ok: the tagged agent is verified" 1
expect "the impostor's claim is invalid" "$work/out.txt" "ok: the impostor agent is claim-invalid (launcher-not-genuine)" 1
expect "the untagged agent is untagged" "$work/out.txt" "ok: the untagged agent is untagged" 1
expect "the rule hits the two unverified agents only" "$work/out.txt" "ok: the rule hits the impostor and the untagged agent, and not the verified one" 1
expect "reconcile counted one of each" "$work/out.txt" "3 agents: 1 verified (1 mine), 0 other owner, 1 claim invalid, 1 untagged" 1
expect "the verdicts are in the lookup index" "$work/out.txt" "agent-tag-verdicts: 5 verdicts indexed" 1

# Nothing is published: the lab is reachable from no other machine and from no other process of this one.
if [ -n "$("${compose[@]}" ps --all --format '{{.Publishers}}' | tr -d '[] \n')" ]; then
  fail "the lab publishes a port: $("${compose[@]}" ps --all --format '{{.Name}} {{.Publishers}}')"
fi
echo "ok: no port is published"

failed=0
echo "edr lab: all checks passed"
