#!/usr/bin/env bash
# Smoke test of the demo lab (deploy/demo, docs/demo-lab.md): starts it with one command, waits for
# the sample agent and the unlaunched one to finish, and checks that
#
#   - the agent under agent-tag reached the fake model API through the gateway, twice (Anthropic and
#     OpenAI), and the fake model saw none of the agent-tag fields;
#   - the gateway logged both as verified and refused the agent started by hand (401, untagged);
#   - a plain request from the host is refused too, on the one published port, bound to loopback;
#   - the gateway's launch ids are the ones in the launch log, and its metrics count the requests.
#
# Then removes every container, network and volume it created. Needs docker with compose v2, and
# pulls two base images. Set AGENT_TAG_DEMO_KEEP=1 to leave the lab running (stop it with
# `docker compose -f deploy/demo/compose.yaml down -v`).
#
#   scripts/validate-demo.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose=(docker compose -f "$root/deploy/demo/compose.yaml")
work="$(mktemp -d)"
failed=1

cleanup() {
  if [ "$failed" -ne 0 ]; then
    echo "--- the lab failed; its logs:" >&2
    "${compose[@]}" logs --no-color >&2 || true
  fi
  if [ "${AGENT_TAG_DEMO_KEEP:-}" = 1 ] && [ "$failed" -eq 0 ]; then
    echo "the lab is still running (AGENT_TAG_DEMO_KEEP=1); stop it with: ${compose[*]} down -v"
  else
    "${compose[@]}" down --volumes --remove-orphans --timeout 5 >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

fail() {
  echo "demo lab: $*" >&2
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
echo "starting the lab (builds the image: this takes a minute the first time)"
"${compose[@]}" up --build --detach

# The sample agent and the unlaunched one are one-shot services: wait for both to exit.
for service in agent rogue; do
  id=""
  for _ in $(seq 1 120); do
    id="$("${compose[@]}" ps --all --quiet "$service")"
    [ -n "$id" ] && [ "$(docker inspect --format '{{.State.Status}}' "$id")" = exited ] && break
    sleep 2
  done
  [ -n "$id" ] || fail "$service never started"
  [ "$(docker inspect --format '{{.State.Status}}' "$id")" = exited ] || fail "$service did not finish within 4 minutes"
  code="$(docker inspect --format '{{.State.ExitCode}}' "$id")"
  [ "$code" = 0 ] || fail "$service exited with $code"
  echo "ok: $service finished with exit code 0"
done

for service in setup agent rogue fake-model gateway; do
  "${compose[@]}" logs --no-color --no-log-prefix "$service" >"$work/$service.log" 2>&1
done
grep '^{' "$work/gateway.log" >"$work/gateway.jsonl" || true

expect "the agent reached the model through the gateway (Anthropic and OpenAI)" "$work/agent.log" "HTTP 200, the model says" 2
expect "the agent ran under the tag" "$work/agent.log" "sample-agent: running under tag agt2_" 2
expect "the unlaunched agent was refused" "$work/rogue.log" "refused with HTTP 401"
expect "the fake model saw no agent-tag field" "$work/fake-model.log" "agent-tag fields seen: none" 2
if grep 'agent-tag fields seen:' "$work/fake-model.log" | grep -qv 'seen: none$'; then
  fail "the fake model API saw agent-tag fields: the gateway must remove them"
fi
expect "gateway log: two verified requests" "$work/gateway.jsonl" '"decision":"forwarded","status":200,"verdict":"verified"' 2
expect "gateway log: the unlaunched agent is untagged" "$work/gateway.jsonl" '"decision":"rejected","status":401,"verdict":"untagged"' 1

# A plain request from the host, to the one published port.
published="$("${compose[@]}" port gateway 8443)"
[ "$published" = "127.0.0.1:8443" ] || fail "the gateway is published on $published, not on 127.0.0.1:8443"
echo "ok: the only published port is $published"
status="$(curl -s -o "$work/body" -w '%{http_code}' -X POST "http://$published/anthropic/v1/messages" -d '{}')"
[ "$status" = 401 ] || fail "a request without a proof got $status, want 401"
expect "a request without a proof, from the host, is refused" "$work/body" agent_tag_untagged

# The gateway's launch ids are the launch log's: the join key with an EDR's view of the launch.
"${compose[@]}" exec -T gateway cat /state/launches.jsonl >"$work/launches.jsonl"
launches="$(grep -o '"launch_id":"[0-9a-f]*"' "$work/gateway.jsonl" | sort -u)"
[ -n "$launches" ] || fail "no launch id in the gateway log"
while read -r line; do
  grep -qF "$line" "$work/launches.jsonl" || fail "the gateway's $line is not in the launch log"
done <<<"$launches"
echo "ok: every launch id of the gateway log is in the launch log"

"${compose[@]}" exec -T gateway wget -q -O - http://127.0.0.1:9464/metrics >"$work/metrics"
expect "metrics count the verified requests" "$work/metrics" 'agent_tag_gateway_requests_total{verdict="verified",owner="Demo team",route="/anthropic/",decision="forwarded"} 1'

failed=0
echo "demo lab: all checks passed"
