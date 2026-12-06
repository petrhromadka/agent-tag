#!/bin/sh
# The sample agent, launched the way agent-tag launches a real one: `agent-tag run --proxy`
# verifies the tag, starts the agent and signs each of its model API requests for the gateway. The
# agent calls the Anthropic Messages API once and the OpenAI chat completions API once.
set -eu

tag=$(cat /state/tag-id)
gateway=http://127.0.0.1:8443

echo "demo-agent: launching sample-agent under the tag $tag"
agent-tag run --tag "$tag" --proxy "$gateway" -- sample-agent
agent-tag run --tag "$tag" --proxy "$gateway" -- sample-agent --api openai
echo "demo-agent: done, both requests reached the fake model API through the gateway"
