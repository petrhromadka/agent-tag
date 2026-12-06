#!/bin/sh
# Example 4: the gateway, with a fake model API.
#
# The network side of the same idea: `agent-tag run --proxy` signs every model API request of an
# agent with a key that exists for that launch only, and `agent-tag gateway` accepts a request only
# with a valid proof, ties it to one tag, one owner and one launch, and forwards it. Here the
# "provider" is examples/fake-model-api, which answers with a fixed text and checks nothing, so no
# API key and no network is involved. The agent is examples/sample-agent.
#
# Everything listens on 127.0.0.1 and stops when the script ends.
#
#   examples/04-gateway.sh
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

# listen_address <log file>: the host:port a server printed "listening on http://..." for.
listen_address() {
  sed -n 's|.*listening on http://\([^ ]*\).*|\1|p' "$1" | head -n 1
}

# is_listening <log file>: the server has printed its address.
is_listening() {
  [ -n "$(listen_address "$1")" ]
}

title "1. An owner key and a tag"
agent-tag keygen >/dev/null
echo "created an owner key, trusted on this machine (the gateway reads the same store)"
issue_tag release-bot claude-code "release automation"

title "2. The fake model API (no model, no key, no network)"
background fake-model-api --listen 127.0.0.1:0 >"$WORK/model.log" 2>&1
wait_until 10 is_listening "$WORK/model.log" || die "the fake model API did not start"
MODEL=$(listen_address "$WORK/model.log")
echo "fake-model-api listens on $MODEL"

title "3. The gateway, in require mode: a request without a valid launch proof is refused"
printf '$ agent-tag gateway --listen 127.0.0.1:0 --mode require --route /anthropic/=http://%s/ --route /openai/=http://%s/ --log gateway.jsonl\n' "$MODEL" "$MODEL"
background agent-tag gateway --listen 127.0.0.1:0 --mode require \
  --route "/anthropic/=http://$MODEL/" --route "/openai/=http://$MODEL/" \
  --log "$WORK/gateway.jsonl" >"$WORK/gateway.log" 2>&1
wait_until 10 is_listening "$WORK/gateway.log" || die "the gateway did not start"
GATEWAY=$(listen_address "$WORK/gateway.log")
echo "gateway listens on $GATEWAY"

title "4. An agent launched under the tag reaches the model through the gateway"
echo "run --proxy starts a signing sidecar and points the agent's API base URL at it:"
printf '$ agent-tag run --tag %s --proxy http://%s -- sample-agent\n' "$TAG_ID" "$GATEWAY"
agent-tag run --tag "$TAG_ID" --proxy "http://$GATEWAY" -- sample-agent 2>/dev/null
echo "The same for an agent that speaks the OpenAI API:"
printf '$ agent-tag run --tag %s --proxy http://%s -- sample-agent --api openai\n' "$TAG_ID" "$GATEWAY"
agent-tag run --tag "$TAG_ID" --proxy "http://$GATEWAY" -- sample-agent --api openai 2>/dev/null

title "5. The same agent started by hand carries no proof: refused"
printf '$ ANTHROPIC_BASE_URL=http://%s/anthropic sample-agent\n' "$GATEWAY"
if ANTHROPIC_BASE_URL="http://$GATEWAY/anthropic" sample-agent; then
  die "the gateway accepted a request without a proof"
else
  echo "(exit $?, as expected)"
fi

title "6. What the provider saw: none of the agent-tag fields (the gateway removes them)"
cat "$WORK/model.log"

title "7. What the gateway logged: one JSON line per request"
echo "(decision, status, verdict and path, from gateway.jsonl; every line also names the tag and the launch)"
sed -n 's/.*"decision":"\([a-z]*\)","status":\([0-9]*\),"verdict":"\([a-z-]*\)".*"path":"\([^"]*\)".*/  \1 \2 \3 \4/p' "$WORK/gateway.jsonl"
echo "The launch_id of a request is the join key with the launch log and with the EDR's view of the launch:"
grep -o '"launch_id":"[0-9a-f]*"' "$WORK/gateway.jsonl" | sort -u | sed 's/^/  /'
grep -o '"launch_id":"[0-9a-f]*"' "$AGENT_TAG_LAUNCH_LOG" | sort -u | sed 's/^/  (launch log) /'

echo
echo "Done. With a real EDR, 'agent-tag reconcile --gateway-log gateway.jsonl' joins these requests with the"
echo "EDR's launches on that launch_id (docs/gateway.md). deploy/demo runs the gateway, the fake model API"
echo "and an agent in containers with one command."
