#!/usr/bin/env bash
# Validates the agent-tag content for Wazuh against a real manager, the wazuh/wazuh-manager container:
#
#   1. a real agent-tag records events (scripts/wazuh/record-events.sh): launches, refused launches, an
#      untagged agent seen by 'watch' and 'scan --jsonl', a real gateway;
#   2. the manager starts, and deploy/wazuh/install-manager.sh installs the rules and the CDB lists
#      (the revoked tag ids 'agent-tag list --revoked --cdb' wrote, the sample verdict list);
#   3. every sample event of rules/wazuh/testdata/logtest.txt and every recorded event goes through the
#      manager's logtest service (scripts/wazuh/logtest_check.py): the rule, level and MITRE technique
#      ids must be the expected ones;
#   4. the same events are appended to the files the shared agent configuration collects
#      (deploy/wazuh/agent.conf: its Linux localfile entries are in the manager's own ossec.conf), and
#      the manager's log collector reads them into alerts.json (scripts/wazuh/alerts_check.py): the
#      alerts the dashboard and active response read;
#   5. deploy/wazuh/agent.conf passes verify-agent-conf;
#   6. 'agent-tag reconcile --push' with a target of type wazuh-cdb uploads the verdicts through the
#      manager's real API, the manager reloads, and the rule for a verified launch (100832) fires;
#   7. the active response (off as shipped, switched on for the check): 'agent-tag respond' flags a stub
#      agent, refuses a message whose executable hash is not the process's, and through the manager's
#      execd stops an untagged stub agent that 'scan' found.
# Needs docker. In CI a missing docker fails; elsewhere the script skips.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# wazuh/wazuh-manager 4.14.11, pushed to Docker Hub 2026-12-02.
image="wazuh/wazuh-manager:4.14.11@sha256:5294323d7623bc9e20a80f89332a9c8553e21e99fb31a69a91377fa2dec013d2"
# The revoked tag of the sample events.
sample_revoked="agt2_56475aa75463474c0285df5dbf2bcab7_00000000000000ff"
py=/var/ossec/framework/python/bin/python3

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  if [ -n "${CI:-}" ]; then
    echo "validate-wazuh: docker is not available (required in CI)" >&2
    exit 1
  fi
  echo "validate-wazuh: SKIPPED: docker is not available" >&2
  exit 0
fi

work="$(mktemp -d)"
name="agent-tag-wazuh-$$"
dump_logs() {
  docker exec "$name" tail -n 60 /var/ossec/logs/ossec.log >&2 2>&1 || true
}
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
dx() { docker exec "$name" "$@"; }

# 1. A real agent-tag, its events and the list of revoked tag ids.
GOFLAGS="${GOFLAGS:-} -buildvcs=false" go build -C "$root" -o "$work/agent-tag" ./cmd/agent-tag
"$root/scripts/wazuh/record-events.sh" "$work/agent-tag" "$work/rec"
echo "$sample_revoked:revoked" >>"$work/rec/revoked.cdb"
grep -q ':revoked$' "$work/rec/revoked.cdb"

# The sample events and the recorded ones, as corpus files; the raw events of both go to the log files of step 4
# (lines of the active response log, which are no JSON, to active-responses.log).
cat "$root/rules/wazuh/testdata/logtest.txt" >"$work/corpus.txt"
cp "$work/rec/expected.txt" "$work/recorded.txt"
cat "$work/corpus.txt" "$work/recorded.txt" | grep -v '^#' | grep -v '^[^ ]*\*[0-9]* ' | sed 's/^[^ ]* //' >"$work/events.jsonl"
grep '^{' "$work/events.jsonl" | grep -v '"decision":' | grep -v '"event":"agent-verdict"' >"$work/launches.jsonl"
grep -v '^{' "$work/events.jsonl" >"$work/ar.log" || true
grep '"decision":' "$work/events.jsonl" >"$work/gateway.jsonl" || true
grep '"event":"agent-verdict"' "$work/events.jsonl" >"$work/verdicts.jsonl" || true

# The Linux localfile entries of the shared agent configuration, as a block of the manager's own ossec.conf.
python3 - "$root/deploy/wazuh/agent.conf" "$work/localfile.xml" <<'PY'
import re, sys
text = re.sub(r"<!--.*?-->", "", open(sys.argv[1], encoding="utf-8").read(), flags=re.S)
block = re.search(r'<agent_config os="Linux">(.*?)</agent_config>', text, flags=re.S).group(1)
open(sys.argv[2], "w", encoding="utf-8").write("<ossec_config>%s</ossec_config>\n" % block)
PY

# The active response of deploy/wazuh/active-response.conf, with the kill block switched on (it is commented out as shipped).
python3 - "$root/deploy/wazuh/active-response.conf" "$work/active-response.xml" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
kill = re.search(r"<!--[^<]*(<active-response>\s*<command>agent-tag-kill</command>.*?</active-response>)\s*-->", text, flags=re.S)
assert kill, "the kill block of active-response.conf"
text = text.replace(kill.group(0), kill.group(1))
open(sys.argv[2], "w", encoding="utf-8").write(re.sub(r"<!--.*?-->", "", text, flags=re.S))
PY

# 2. The manager, with the rules and the lists.
# SYS_PTRACE: the active response reads the executable of the stub agent (/proc/<pid>/exe). Root on a host may;
# in a container the capability is dropped by default, and the response skips with 'cannot be read'.
docker run -d --name "$name" --cap-add SYS_PTRACE "$image" >/dev/null
ready() {
  # wazuh-control status exits 1 while any daemon is stopped, and optional ones (wazuh-clusterd,
  # wazuh-maild, ...) always are, so only its output counts.
  local status
  status="$(dx /var/ossec/bin/wazuh-control status 2>&1 || true)"
  case "$status" in
    *"wazuh-analysisd is running"*) dx test -S /var/ossec/queue/sockets/logtest ;;
    *) return 1 ;;
  esac
}
wait_ready() {
  for _ in $(seq 1 100); do
    if ready; then
      return 0
    fi
    sleep 3
  done
  echo "validate-wazuh: the manager did not become ready" >&2
  dx /var/ossec/bin/wazuh-control status >&2 2>&1 || true
  dump_logs
  return 1
}
wait_ready

dx mkdir -p /tmp/agent-tag /home/builder/.local/state/agent-tag /var/log/agent-tag
docker cp "$root/rules/wazuh/agent-tag_rules.xml" "$name:/tmp/agent-tag/agent-tag_rules.xml"
docker cp "$root/deploy/wazuh/install-manager.sh" "$name:/tmp/agent-tag/install-manager.sh"
docker cp "$root/deploy/wazuh/agent.conf" "$name:/tmp/agent-tag/agent.conf"
docker cp "$work/rec/revoked.cdb" "$name:/var/ossec/etc/lists/agent-tag-revoked"
docker cp "$root/rules/wazuh/testdata/agent-tag-verdicts" "$name:/var/ossec/etc/lists/agent-tag-verdicts"
docker cp "$work/localfile.xml" "$name:/tmp/agent-tag/localfile.xml"
docker cp "$work/active-response.xml" "$name:/tmp/agent-tag/active-response.xml"
docker cp "$root/deploy/wazuh/active-response/agent-tag-ar" "$name:/tmp/agent-tag/agent-tag-ar"
docker cp "$work/agent-tag" "$name:/tmp/agent-tag/agent-tag"
docker cp "$work/rec/bin/claude" "$name:/tmp/agent-tag/claude"
docker cp "$root/scripts/wazuh/logtest_check.py" "$name:/tmp/agent-tag/logtest_check.py"
docker cp "$root/scripts/wazuh/alerts_check.py" "$name:/tmp/agent-tag/alerts_check.py"
docker cp "$work/corpus.txt" "$name:/tmp/agent-tag/corpus.txt"
docker cp "$work/recorded.txt" "$name:/tmp/agent-tag/recorded.txt"
dx sh -c 'chown wazuh:wazuh /var/ossec/etc/lists/agent-tag-revoked /var/ossec/etc/lists/agent-tag-verdicts &&
  touch /home/builder/.local/state/agent-tag/launches.jsonl /var/log/agent-tag/gateway.jsonl /var/log/agent-tag/verdicts.jsonl &&
  cat /tmp/agent-tag/localfile.xml /tmp/agent-tag/active-response.xml >>/var/ossec/etc/ossec.conf &&
  install -m 755 /tmp/agent-tag/agent-tag /usr/local/bin/agent-tag &&
  install -m 755 /tmp/agent-tag/claude /usr/local/bin/claude &&
  install -o root -g wazuh -m 750 /tmp/agent-tag/agent-tag-ar /var/ossec/active-response/bin/agent-tag-ar'
# The installer: copies the rules, adds the lists to <ruleset>, checks the configuration, restarts the manager.
dx sh /tmp/agent-tag/install-manager.sh
# Run again, it changes nothing.
dx sh /tmp/agent-tag/install-manager.sh --no-restart >/dev/null
test "$(dx grep -c 'etc/lists/agent-tag-verdicts' /var/ossec/etc/ossec.conf)" = 1
wait_ready

# 3. Every sample and recorded event fires its rule.
dx "$py" /tmp/agent-tag/logtest_check.py /tmp/agent-tag/corpus.txt /tmp/agent-tag/recorded.txt

# 5. The shared agent configuration is valid.
dx /var/ossec/bin/verify-agent-conf -f /tmp/agent-tag/agent.conf

# 4. The log collector reads the same events from the files of the shared agent configuration.
docker cp "$work/launches.jsonl" "$name:/tmp/agent-tag/launches.jsonl"
docker cp "$work/gateway.jsonl" "$name:/tmp/agent-tag/gateway.jsonl"
docker cp "$work/verdicts.jsonl" "$name:/tmp/agent-tag/verdicts.jsonl"
docker cp "$work/ar.log" "$name:/tmp/agent-tag/ar.log"
dx sh -c 'cat /tmp/agent-tag/ar.log >>/var/ossec/logs/active-responses.log &&
  cat /tmp/agent-tag/launches.jsonl >>/home/builder/.local/state/agent-tag/launches.jsonl &&
  cat /tmp/agent-tag/gateway.jsonl >>/var/log/agent-tag/gateway.jsonl &&
  cat /tmp/agent-tag/verdicts.jsonl >>/var/log/agent-tag/verdicts.jsonl'
dx "$py" /tmp/agent-tag/alerts_check.py /tmp/agent-tag/corpus.txt /tmp/agent-tag/recorded.txt --timeout 180

# 6. The wazuh-cdb connector against the manager's real API: the verdicts reach the list, the rules use them.
wait_api() {
  for _ in $(seq 1 60); do
    if dx curl -sk -u wazuh:wazuh -X POST 'https://localhost:55000/security/user/authenticate?raw=true' -o /dev/null -w '%{http_code}' 2>/dev/null | grep -q 200; then
      return 0
    fi
    sleep 3
  done
  echo "validate-wazuh: the manager's API did not answer" >&2
  dx tail -n 40 /var/ossec/logs/api.log >&2 2>&1 || true
  return 1
}
wait_api
good_start="$(sed -n '1p' "$work/recorded.txt" | sed 's/^[^ ]* //')"
good_launch="$(printf '%s\n' "$good_start" | grep -o '"launch_id":"[0-9a-f]*"' | head -n 1 | cut -d'"' -f4)"
test -n "$good_launch"
cat >"$work/connectors.json" <<JSON
{
  "v": 1,
  "targets": {
    "wazuh-verdicts": {
      "type": "wazuh-cdb",
      "url": "https://localhost:55000",
      "username": "wazuh",
      "password": "file:/tmp/agent-tag/api-password",
      "list": "agent-tag-verdicts",
      "reload": "analysisd",
      "tls": { "ca_file": "/var/ossec/api/configuration/ssl/server.crt" }
    }
  }
}
JSON
printf 'wazuh' >"$work/api-password"
printf '100832:3 %s\n' "$good_start" >"$work/after-push.txt"
docker cp "$work/rec/home" "$name:/tmp/agent-tag/home"
docker cp "$work/rec/launches.jsonl" "$name:/tmp/agent-tag/rec-launches.jsonl"
docker cp "$work/rec/scan-events.jsonl" "$name:/tmp/agent-tag/scan-events.jsonl"
docker cp "$work/connectors.json" "$name:/tmp/agent-tag/connectors.json"
docker cp "$work/api-password" "$name:/tmp/agent-tag/api-password"
docker cp "$work/after-push.txt" "$name:/tmp/agent-tag/after-push.txt"
# Before the push the launch is in no list (step 3: rule 100801). The launch log and the process snapshot taken while the
# launch ran verify it.
dx env AGENT_TAG_HOME=/tmp/agent-tag/home /tmp/agent-tag/agent-tag reconcile \
  --input events:/tmp/agent-tag/scan-events.jsonl --input launchlog:/tmp/agent-tag/rec-launches.jsonl \
  --launcher /tmp/agent-tag/agent-tag \
  --connectors /tmp/agent-tag/connectors.json --push wazuh-verdicts
if ! dx grep -q "^$good_launch:verified\$" /var/ossec/etc/lists/agent-tag-verdicts; then
  echo "validate-wazuh: the pushed list has no verified verdict for the launch $good_launch:" >&2
  dx cat /var/ossec/etc/lists/agent-tag-verdicts >&2
  exit 1
fi
for _ in $(seq 1 30); do
  if dx "$py" /tmp/agent-tag/logtest_check.py /tmp/agent-tag/after-push.txt >/dev/null 2>&1; then
    pushed=yes
    break
  fi
  sleep 2
done
if [ "${pushed:-no}" != yes ]; then
  dx "$py" /tmp/agent-tag/logtest_check.py /tmp/agent-tag/after-push.txt >&2 || true
  echo "validate-wazuh: the verdict list the connector pushed did not change rule 100832" >&2
  exit 1
fi

# 7. The active response. 'agent-tag respond' first by hand, with the message Wazuh would send, against a stub agent that
# the catalog knows as claude (flag, a tampered executable hash); then through the manager's execd: scan finds the
# untagged stub, its verdict record reaches the log collector, rule 100813 fires and agent-tag-kill stops it.
ar_message() { # ar_message <verdict record> <action> [tamper]
  python3 - "$@" <<'PY'
import json, sys
event = json.loads(sys.argv[1])
if len(sys.argv) > 3:
    event["exe_sha256"] = "0" * 64
data = {k: (str(v).lower() if isinstance(v, bool) else str(v)) for k, v in event.items() if not isinstance(v, dict)}
print(json.dumps({"version": 1, "origin": {"name": "node01", "module": "wazuh-execd"}, "command": "add",
                  "parameters": {"extra_args": ["--action", sys.argv[2]], "alert": {"rule": {"id": "100813", "level": 7}, "data": data}}}))
PY
}
dx sh -c 'nohup /usr/local/bin/claude 600 </dev/null >/dev/null 2>&1 &'
sleep 2
# shellcheck disable=SC2016 # the loop runs in the container's shell, which expands it
stub_pid="$(dx sh -c 'for p in /proc/[0-9]*; do if [ "$(readlink "$p/exe" 2>/dev/null)" = /usr/local/bin/claude ]; then echo "${p#/proc/}"; fi; done' | head -n 1)"
test -n "$stub_pid"
record="$(dx env AGENT_TAG_HOME=/tmp/agent-tag/home-ar /usr/local/bin/agent-tag scan --jsonl - | grep "\"agent_pid\":$stub_pid," | head -n 1)"
test -n "$record"
alive() { dx test -d "/proc/$stub_pid"; }
ar_message "$record" flag >"$work/ar-flag.json"
ar_message "$record" kill tamper >"$work/ar-tamper.json"
flagged="$(docker exec -i "$name" /usr/local/bin/agent-tag respond --wazuh --log - <"$work/ar-flag.json")"
case "$flagged" in *'"ar_result":"flagged"'*'"catalog_agent":"Claude Code"'*) ;; *) echo "validate-wazuh: respond did not flag the stub: $flagged" >&2; exit 1 ;; esac
tampered="$(docker exec -i "$name" /usr/local/bin/agent-tag respond --wazuh --log - <"$work/ar-tamper.json")"
case "$tampered" in *'"ar_result":"skipped"'*'SHA-256'*) ;; *) echo "validate-wazuh: respond acted on a process whose executable differs from the alert: $tampered" >&2; exit 1 ;; esac
alive || { echo "validate-wazuh: respond ended the stub although it only flags or refuses" >&2; exit 1; }
printf '%s\n' "$record" >"$work/ar-record.jsonl"
docker cp "$work/ar-record.jsonl" "$name:/tmp/agent-tag/ar-record.jsonl"
dx sh -c 'cat /tmp/agent-tag/ar-record.jsonl >>/home/builder/.local/state/agent-tag/launches.jsonl'
for _ in $(seq 1 60); do
  alive || break
  sleep 2
done
if alive; then
  echo "validate-wazuh: the active response did not stop the untagged stub (pid $stub_pid)" >&2
  dx tail -n 5 /var/ossec/logs/active-responses.log >&2 2>&1 || true
  dx grep -i -E "execd|active-response|agent-tag" /var/ossec/logs/ossec.log >&2 2>&1 | tail -n 20 || true
  exit 1
fi
dx grep -q '"ar_result":"killed"' /var/ossec/logs/active-responses.log
for _ in $(seq 1 30); do
  if dx grep -q '"id":"100861"' /var/ossec/logs/alerts/alerts.json; then
    stopped=yes
    break
  fi
  sleep 2
done
[ "${stopped:-no}" = yes ] || { echo "validate-wazuh: no alert of rule 100861 for the stopped agent" >&2; exit 1; }

echo "ok: $(grep -c . "$work/events.jsonl") sample and recorded events fire their Wazuh rules in wazuh-manager 4.14.11 (logtest and the log collector), the shared agent configuration is valid, the wazuh-cdb connector pushed verdicts through the real API and the active response stopped an untagged agent"
