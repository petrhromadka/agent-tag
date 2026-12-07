#!/usr/bin/env bash
# Records agent-tag events with a real agent-tag binary, for the Wazuh checks (scripts/validate-wazuh.sh):
#
#   scripts/wazuh/record-events.sh <agent-tag binary> <output directory>
#
# It runs a small scenario in a private state directory (the output directory is created, nothing
# of yours is touched) and writes
#   launches.jsonl  the launch log: a genuine launch (start, stop), launches refused for a revoked tag, an
#                   expired tag and a host binding, the records of 'watch' for an untagged agent, and the
#                   'enforced' records of 'enforce' for an agent whose tag was revoked while it ran (first
#                   reported, then stopped)
#   scan-events.jsonl  'scan --events' while the genuine launch ran: with the launch log it verifies the launch
#   verdicts.jsonl  'scan --jsonl' of the same untagged agent
#   gateway.jsonl   the log of a real gateway in front of a stub model API: a signed request, an
#                   unsigned one in observe mode and an unsigned one in require mode
#   revoked.cdb     'list --revoked --cdb': the CDB list of revoked tag ids
#   expected.txt    one line per event above in the format of rules/wazuh/testdata/logtest.txt:
#                   the rule, level and MITRE technique ids the Wazuh rules must give it
#   home/           the state directory (owner key, trust) the scenario used
# The untagged agent is scripts/wazuh/stubagent built as claude, a program the agent catalog knows by its process name.
# Needs Linux or macOS, bash, go, curl and python3 (the stub API).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
bin="$(cd "$(dirname "${1:?usage: record-events.sh <agent-tag binary> <output directory>}")" && pwd)/$(basename "$1")"
out="${2:?usage: record-events.sh <agent-tag binary> <output directory>}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
rm -rf "$out/home" "$out/state" "$out/bin"
mkdir -p "$out/bin" "$out/state"
: >"$out/launches.jsonl"

export AGENT_TAG_HOME="$out/home" AGENT_TAG_MARKER_DIR="$out/state/active" AGENT_TAG_LAUNCH_LOG="$out/launches.jsonl"
pids=()
cleanup() {
  for p in "${pids[@]+"${pids[@]}"}"; do kill "$p" 2>/dev/null || true; done
}
trap cleanup EXIT

issue() { # issue <args>: prints the tag id
  "$bin" issue "$@" 2>&1 >/dev/null | grep -o 'agt2_[0-9a-f]*_[0-9a-f]*' | head -n 1
}
free_port() {
  python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}
wait_port() { # wait_port <port>
  for _ in $(seq 1 100); do
    if curl -s -o /dev/null "http://127.0.0.1:$1/" 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  echo "record-events: nothing listens on port $1" >&2
  return 1
}

"$bin" keygen >/dev/null 2>&1
good="$(issue --owner "Platform team" --agent release-bot --kind claude-code --purpose "release automation" --ttl 1h)"
revoked="$(issue --owner "Platform team" --agent old-bot --ttl 1h)"
expired="$(issue --owner "Platform team" --agent short-bot --ttl 1s)"
hosted="$(issue --owner "Platform team" --agent build-bot --ttl 1h --host no-such-host.invalid)"
"$bin" revoke "$revoked" >/dev/null 2>&1
sleep 2

# Launches: three refused ones, and a genuine one that is still running while 'scan --events' takes a snapshot (a
# reconcile of the launch log and that snapshot verifies it).
for t in "$revoked" "$expired" "$hosted"; do
  if "$bin" run --tag "$t" -- "$bin" version >/dev/null 2>&1; then
    echo "record-events: agent-tag ran the tag $t that must be refused" >&2
    exit 1
  fi
done
"$bin" list --revoked --cdb >"$out/revoked.cdb"
go build -C "$root" -o "$out/bin/sleeper" ./scripts/wazuh/stubagent
"$bin" run --tag "$good" -- "$out/bin/sleeper" 6 >/dev/null 2>&1 &
genuine=$!
pids+=("$genuine")
sleep 2
"$bin" scan --events "$out/scan-events.jsonl" >/dev/null 2>&1

# An untagged agent: a program the catalog knows by its name, seen by 'watch' and by 'scan --jsonl'.
cp "$out/bin/sleeper" "$out/bin/claude"
# Detached (setsid -f), so that it has no agent among its ancestors: a descendant of an agent is no agent of its own.
rm -f "$out/stub.pid"
setsid -f sh -c 'echo $$ >"$1"; exec "$2" >/dev/null 2>&1' sh "$out/stub.pid" "$out/bin/claude"
for _ in $(seq 1 50); do
  [ -s "$out/stub.pid" ] && break
  sleep 0.1
done
stub="$(cat "$out/stub.pid")"
pids+=("$stub")
sleep 1
timeout 6 "$bin" watch --interval 1s >/dev/null 2>&1 || true
: >"$out/verdicts.jsonl"
"$bin" scan --jsonl "$out/verdicts.jsonl" >/dev/null 2>&1

# Enforcement: an agent that a launcher started, whose tag is revoked while it runs. 'enforce' reports it (an
# 'enforced' record with the outcome reported), 'enforce --stop' ends it (the outcome terminated or killed).
# The CDB list of revoked ids was written before, so this tag is not in it and the revoked-id rule stays out.
enforced="$(issue --owner "Platform team" --agent enforce-bot --kind claude-code --ttl 1h)"
"$bin" run --tag "$enforced" -- "$out/bin/sleeper" 60 >/dev/null 2>&1 &
enforce_launcher=$!
pids+=("$enforce_launcher")
sleep 2
"$bin" revoke "$enforced" >/dev/null 2>&1
"$bin" enforce >/dev/null 2>&1 || true
"$bin" enforce --stop --grace 2s >/dev/null 2>&1 || true
wait "$enforce_launcher" 2>/dev/null || true

wait "$genuine" 2>/dev/null || true

# A real gateway in front of a stub model API: a signed request, an unsigned one in observe mode, an unsigned one in require mode.
upstream="$(free_port)"
(cd "$out" && exec python3 -m http.server "$upstream" --bind 127.0.0.1 >/dev/null 2>&1) &
pids+=("$!")
wait_port "$upstream"
pub="$(ls "$AGENT_TAG_HOME"/keys/*.pub | head -n 1)"
: >"$out/gateway.jsonl"
for mode in observe require; do
  gw="$(free_port)"
  "$bin" gateway --listen "127.0.0.1:$gw" --mode "$mode" --pub "$pub" --route "/openai/=http://127.0.0.1:$upstream" --log "$out/gateway.jsonl" >/dev/null 2>&1 &
  gwpid=$!
  pids+=("$gwpid")
  for _ in $(seq 1 100); do
    if curl -s -o /dev/null "http://127.0.0.1:$gw/readyz" 2>/dev/null; then break; fi
    sleep 0.1
  done
  if [ "$mode" = observe ]; then
    "$bin" run --tag "$good" --proxy "http://127.0.0.1:$gw" -- sh -c 'curl -s -o /dev/null -X POST -d "{}" "$OPENAI_BASE_URL/chat/completions"' >/dev/null 2>&1
  fi
  curl -s -o /dev/null -X POST -d '{}' "http://127.0.0.1:$gw/openai/v1/chat/completions" || true
  kill -TERM "$gwpid" 2>/dev/null || true
  wait "$gwpid" 2>/dev/null || true
done

# What the Wazuh rules must make of each recorded event.
pick() { # pick <file> <grep pattern> ...: the first line that matches every pattern
  local f="$1" l
  shift
  l="$(cat "$f")"
  for pat in "$@"; do l="$(printf '%s\n' "$l" | grep -F -- "$pat" || true)"; done
  printf '%s\n' "$l" | head -n 1
}
expect() { # expect <expectation> <line>
  if [ -z "$2" ]; then
    echo "record-events: no event recorded for the expectation $1" >&2
    exit 1
  fi
  printf '%s %s\n' "$1" "$2" >>"$out/expected.txt"
}
: >"$out/expected.txt"
# The first launch of the good tag is the genuine one that the snapshot saw; the gateway run below starts a second.
start="$(pick "$out/launches.jsonl" '"event":"start"' "\"tag_id\":\"$good\"")"
launch_id="$(printf '%s\n' "$start" | grep -o '"launch_id":"[0-9a-f]*"')"
expect "100801:3" "$start"
expect "100802:2" "$(pick "$out/launches.jsonl" '"event":"stop"' "$launch_id")"
expect "100820:12:T1550.001" "$(pick "$out/launches.jsonl" '"event":"refused"' "\"tag_id\":\"$revoked\"")"
expect "100805:10:T1550.001" "$(pick "$out/launches.jsonl" '"event":"refused"' "\"tag_id\":\"$expired\"")"
expect "100804:7" "$(pick "$out/launches.jsonl" '"event":"refused"' "\"tag_id\":\"$hosted\"")"
expect "100818:8:T1550.001" "$(pick "$out/launches.jsonl" '"event":"enforced"' "\"tag_id\":\"$enforced\"" '"outcome":"reported"')"
expect "100821:10:T1550.001" "$(pick "$out/launches.jsonl" '"event":"enforced"' "\"tag_id\":\"$enforced\"" '"action":"stop"' '"outcome":"terminated"')"
expect "100813:7:T1059" "$(pick "$out/launches.jsonl" '"event":"agent-start"' "\"agent_pid\":$stub,")"
expect "100813:7:T1059" "$(pick "$out/verdicts.jsonl" '"event":"agent-verdict"' "\"agent_pid\":$stub,")"
expect "100840:0" "$(pick "$out/gateway.jsonl" '"verdict":"verified"')"
expect "100843:7" "$(pick "$out/gateway.jsonl" '"decision":"forwarded"' '"verdict":"untagged"')"
expect "100843:7" "$(pick "$out/gateway.jsonl" '"decision":"rejected"' '"verdict":"untagged"')"
echo "recorded $(wc -l <"$out/launches.jsonl" | tr -d ' ') launch log lines, $(wc -l <"$out/verdicts.jsonl" | tr -d ' ') verdict lines and $(wc -l <"$out/gateway.jsonl" | tr -d ' ') gateway lines in $out"
