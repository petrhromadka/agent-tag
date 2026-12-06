#!/bin/sh
# Runs once, before the gateway starts: creates the owner key and a tag for the sample agent, and
# makes the gateway trust the owner's public key. Everything lands in the /state volume.
set -eu

GATEWAY_HOME=/state/gateway

echo "demo-setup: creating an owner key (in /state/owner) and trusting it for the gateway"
agent-tag keygen
pub=$(ls "$AGENT_TAG_HOME"/keys/*.pub)
mkdir -p "$GATEWAY_HOME"
agent-tag trust --home "$GATEWAY_HOME" "$pub"

echo "demo-setup: issuing a tag for the sample agent"
agent-tag issue --owner "Demo team" --agent sample-agent --kind claude-code \
  --purpose "agent-tag demo lab" --ttl 1d --json |
  sed -n 's/.*"id": "\(agt2_[0-9a-f_]*\)".*/\1/p' >/state/tag-id
test -s /state/tag-id
echo "demo-setup: tag $(cat /state/tag-id)"
