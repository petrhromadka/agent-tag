#!/bin/sh
# The EDR detection lab, start to end, in one container (deploy/demo/compose.edr.yaml). Elasticsearch
# runs in the other container of the lab; this one is the owner, the endpoint and the SOC in turn.
# It ends when the last step ends, which is what makes
# `docker compose -f deploy/demo/compose.edr.yaml up --build --abort-on-container-exit` stop with
# the lab's exit code.
set -eu
dir=$(dirname "$0")
# shellcheck source=es.sh
. "$dir/es.sh"

# A second run in the same volume starts clean.
rm -rf "${STATE:?}"/* 2>/dev/null || true
mkdir -p "$STATE"
AGENT_TAG_HOME="${AGENT_TAG_HOME:-$STATE/owner}"
export AGENT_TAG_HOME

step() { # step <title> <script>
  say
  say "=== $1"
  sh "$dir/$2"
}

step "1/5 The owner creates a key and a tag" setup.sh
step "2/5 The security team prepares Elasticsearch" provision.sh
step "3/5 The endpoint runs three agents; its sensor ships ECS process events" endpoint.sh
step "4/5 The owner reconciles the events and pushes the verdicts" reconcile.sh
step "5/5 The SOC reads the verdicts and the rule hits" report.sh
