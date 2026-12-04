#!/usr/bin/env bash
# Validates the Wazuh rules for the launch log (rules/wazuh/) with wazuh-logtest in a
# wazuh/wazuh-manager container:
#   - every sample line of rules/wazuh/testdata/logtest.txt fires its rule with its level,
#     decoded by Wazuh's JSON decoder;
#   - a launch of a revoked tag that a real agent-tag refused fires the revoked-id CDB rule, with
#     the CDB list that 'agent-tag list --revoked --cdb' writes;
#   - the verdict list rules (100830-100833) fire for launch ids in a sample list of
#     rules/wazuh/testdata/agent-tag-verdicts, in the format the 'wazuh-cdb' connector writes (a
#     quoted value for 'claim-invalid:<reason>'): analysisd compiles the list and the lookups match.
# Needs docker. In CI a missing docker fails; elsewhere the script skips.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# wazuh/wazuh-manager 4.14.11, pushed to Docker Hub 2026-12-02.
image="wazuh/wazuh-manager:4.14.11@sha256:5294323d7623bc9e20a80f89332a9c8553e21e99fb31a69a91377fa2dec013d2"
# The revoked tag of the sample lines.
sample_revoked="agt2_56475aa75463474c0285df5dbf2bcab7_00000000000000ff"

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
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

# 1. A revoked tag, a refused launch of it, and the CDB list of revoked ids, from a real agent-tag.
GOFLAGS="${GOFLAGS:-} -buildvcs=false" go build -C "$root" -o "$work/agent-tag" ./cmd/agent-tag
export AGENT_TAG_HOME="$work/home" AGENT_TAG_MARKER_DIR="$work/state/agent-tag/active"
"$work/agent-tag" keygen >/dev/null 2>&1
id="$("$work/agent-tag" issue --owner "CI" --agent ci-bot --ttl 1h 2>&1 >/dev/null | grep -o 'agt2_[0-9a-f]*_[0-9a-f]*' | head -n 1)"
"$work/agent-tag" revoke "$id" >/dev/null
if "$work/agent-tag" run --tag "$id" -- "$work/agent-tag" version >/dev/null 2>&1; then
  echo "validate-wazuh: agent-tag ran a revoked tag" >&2
  exit 1
fi
refused="$(grep '"event":"refused"' "$work/state/agent-tag/launches.jsonl")"
"$work/agent-tag" list --revoked --cdb >"$work/agent-tag-revoked"
grep -qx "$id:revoked" "$work/agent-tag-revoked"
echo "$sample_revoked:revoked" >>"$work/agent-tag-revoked"

# 2. The manager, with the rules and the list.
docker run -d --name "$name" "$image" >/dev/null
ready() {
  # wazuh-control status exits 1 while any daemon is stopped, and optional ones (wazuh-clusterd,
  # wazuh-maild, ...) always are, so only its output counts.
  local status
  status="$(docker exec "$name" /var/ossec/bin/wazuh-control status 2>&1 || true)"
  case "$status" in
    *"wazuh-analysisd is running"*) docker exec "$name" test -S /var/ossec/queue/sockets/logtest ;;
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
  docker exec "$name" /var/ossec/bin/wazuh-control status >&2 2>&1 || true
  docker exec "$name" ls -la /var/ossec/queue/sockets >&2 2>&1 || true
  docker exec "$name" tail -n 40 /var/ossec/logs/ossec.log >&2 2>&1 || true
  return 1
}
wait_ready
docker cp "$root/rules/wazuh/agent-tag_rules.xml" "$name:/var/ossec/etc/rules/agent-tag_rules.xml"
docker cp "$work/agent-tag-revoked" "$name:/var/ossec/etc/lists/agent-tag-revoked"
docker cp "$root/rules/wazuh/testdata/agent-tag-verdicts" "$name:/var/ossec/etc/lists/agent-tag-verdicts"
docker exec "$name" sh -c 'chown wazuh:wazuh /var/ossec/etc/rules/agent-tag_rules.xml /var/ossec/etc/lists/agent-tag-revoked /var/ossec/etc/lists/agent-tag-verdicts &&
  touch /var/ossec/etc/lists/agent-tag-revoked /var/ossec/etc/lists/agent-tag-verdicts &&
  sed -i "s#</ruleset>#  <list>etc/lists/agent-tag-revoked</list>\n    <list>etc/lists/agent-tag-verdicts</list>\n  </ruleset>#" /var/ossec/etc/ossec.conf'
docker exec "$name" /var/ossec/bin/wazuh-analysisd -t
docker exec "$name" /var/ossec/bin/wazuh-control restart >/dev/null
wait_ready

# 3. Every line fires its rule.
failed=0
check() { # check <rule id>:<level> <line>
  if ! printf '%s\n' "$2" | docker exec -i "$name" /var/ossec/bin/wazuh-logtest -q -U "$1:json" >/dev/null 2>&1; then
    echo "FAIL: want rule $1 for: $2" >&2
    printf '%s\n' "$2" | docker exec -i "$name" /var/ossec/bin/wazuh-logtest 2>&1 | sed 's/^/    /' >&2 || true
    failed=$((failed + 1))
  fi
}
count=0
while IFS= read -r line; do
  case "$line" in '' | '#'*) continue ;; esac
  check "${line%% *}" "${line#* }"
  count=$((count + 1))
done <"$root/rules/wazuh/testdata/logtest.txt"
check "100820:12" "$refused"
count=$((count + 1))
if [ "$failed" -gt 0 ]; then
  echo "validate-wazuh: $failed of $count lines did not fire their rule" >&2
  exit 1
fi
echo "ok: $count launch log lines fire their Wazuh rules (wazuh-manager 4.14.11), including the revoked-id and verdict list CDB rules"
