#!/bin/sh
# The same agent, started without agent-tag: it talks to the gateway directly and carries no launch
# proof. The gateway runs in require mode and must refuse it; this script fails when it does not.
set -eu

echo "demo-rogue: the sample agent again, started by hand, without agent-tag"
if ANTHROPIC_BASE_URL=http://127.0.0.1:8443/anthropic sample-agent; then
  echo "demo-rogue: FAILED: the gateway accepted a request without a launch proof" >&2
  exit 1
fi
echo "demo-rogue: refused, as it should be"
