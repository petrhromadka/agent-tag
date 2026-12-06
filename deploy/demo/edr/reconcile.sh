#!/bin/sh
# Step 4, the owner again: `agent-tag reconcile --from es --push es-lookup`. Pulls the process events
# out of Elasticsearch with the read-only API key, rebuilds the process trees, checks every tag claim
# against the owner's keys and the hash of the launcher builds the owner vouches for, and pushes one
# verdict per process to the lookup index agent-tag-verdicts.
set -eu
# shellcheck source=es.sh
. "$(dirname "$0")/es.sh"

sed -e "s|@ES_URL@|$ES_URL|g" -e "s|@STATE@|$STATE|g" "$EDR/connectors.json" >"$STATE/connectors.json"
since=$(date -u -d "@$(($(date +%s) - 3600))" +%Y-%m-%dT%H:%M:%SZ)
until=$(date -u -d "@$(($(date +%s) + 300))" +%Y-%m-%dT%H:%M:%SZ)

say "owner: agent-tag reconcile --from es --push es-lookup --launcher $(command -v agent-tag)"
agent-tag reconcile --connectors "$STATE/connectors.json" --from es --push es-lookup \
  --since "$since" --until "$until" \
  --me "$(cat "$STATE/key-id")" --launcher "$(command -v agent-tag)" \
  --out "$STATE/verdicts"
