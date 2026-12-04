#!/usr/bin/env bash
# Runs the Elastic connectors against a real single-node Elasticsearch: e2e/elastic_test.go
# (TestElasticConnector) indexes the Elastic Defend fixture, runs 'agent-tag reconcile --from es
# --push es-lookup' (ES|QL pull, reconcile, push to the lookup index) and checks that a LOOKUP JOIN
# lists exactly the unverified agents of the scenario.
#
# The script starts the container, waits until the cluster is healthy, runs the test with
# AGENT_TAG_ELASTIC_URL, AGENT_TAG_ELASTIC_PASSWORD and AGENT_TAG_REQUIRE_ELASTIC=1 set, and
# removes the container (also when it fails or is interrupted). The port is published on 127.0.0.1
# only. Extra arguments go to 'go test'.
#
# Needs docker, curl and go. In CI a missing docker fails; elsewhere the script skips.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Elasticsearch 9.5.7, the newest self-managed 9.x on 2026-12-04 (the Elastic blog and discuss.elastic.co
# announced 9.5.7 on 2026-11-23 as the security fix of ESA-2026-r2xp-mvhw; 9.6 was announced for
# serverless only, for self-managed "early December"). The digest is the multi-arch manifest list that
# docker.elastic.co answered for the tag 9.5.7 (GET /v2/elasticsearch/elasticsearch/manifests/9.5.7
# with a token from docker-auth.elastic.co, header Docker-Content-Digest) on 2026-12-04.
image="docker.elastic.co/elasticsearch/elasticsearch:9.5.7@sha256:8aa3b18f6a26880f4c2fa1ffb37a48213e201b0b6a1a47412c66b1f5d533de91"
port="${AGENT_TAG_ELASTIC_PORT:-9200}"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  if [ -n "${CI:-}" ]; then
    echo "validate-elastic: docker is not available (required in CI)" >&2
    exit 1
  fi
  echo "validate-elastic: SKIPPED: docker is not available" >&2
  exit 0
fi
for tool in curl go; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "validate-elastic: $tool is not installed" >&2
    exit 1
  fi
done

name="agent-tag-elastic-$$"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# A throwaway password for the built-in "elastic" user, handed to the container and to the test
# through the environment (docker reads ELASTIC_PASSWORD from this shell, so it is not on a command line).
if [ -z "${AGENT_TAG_ELASTIC_PASSWORD:-}" ]; then
  AGENT_TAG_ELASTIC_PASSWORD="$(head -c 256 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c 24)"
fi
export AGENT_TAG_ELASTIC_PASSWORD
export ELASTIC_PASSWORD="$AGENT_TAG_ELASTIC_PASSWORD"

diagnostics() {
  echo "--- docker ps" >&2
  docker ps -a --filter "name=$name" >&2 2>&1 || true
  echo "--- docker logs (last 80 lines)" >&2
  docker logs --tail 80 "$name" >&2 2>&1 || true
}

for attempt in 1 2 3; do
  if docker pull "$image" >/dev/null; then
    break
  fi
  if [ "$attempt" = 3 ]; then
    echo "validate-elastic: could not pull $image" >&2
    exit 1
  fi
  sleep 10
done

# Security stays on (the connectors authenticate); TLS is off, so the test talks plain http to
# 127.0.0.1, which the connector allows for loopback only. One node, a 1 GB heap, no machine learning,
# no disk watermarks (a CI runner's disk may be nearly full, which would make the indices read-only).
docker run -d --name "$name" \
  -p "127.0.0.1:${port}:9200" \
  -m 2g \
  -e ELASTIC_PASSWORD \
  -e discovery.type=single-node \
  -e xpack.security.enabled=true \
  -e xpack.security.http.ssl.enabled=false \
  -e xpack.security.enrollment.enabled=false \
  -e xpack.ml.enabled=false \
  -e cluster.routing.allocation.disk.threshold_enabled=false \
  -e ES_JAVA_OPTS="-Xms1g -Xmx1g" \
  "$image" >/dev/null

url="http://127.0.0.1:${port}"
auth() { printf 'user = "elastic:%s"\n' "$AGENT_TAG_ELASTIC_PASSWORD" | curl -sS -K - "$@"; }
ready=0
for _ in $(seq 1 90); do
  if auth -f -m 10 -o /dev/null "$url/_cluster/health?wait_for_status=yellow&timeout=5s" 2>/dev/null; then
    ready=1
    break
  fi
  if [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)" != true ]; then
    echo "validate-elastic: the Elasticsearch container stopped" >&2
    diagnostics
    exit 1
  fi
  sleep 3
done
if [ "$ready" != 1 ]; then
  echo "validate-elastic: Elasticsearch was not healthy after 4.5 minutes" >&2
  diagnostics
  exit 1
fi
echo "validate-elastic: Elasticsearch is up ($(auth -f -m 10 "$url" | tr -d '\n ' | head -c 300))"

export AGENT_TAG_ELASTIC_URL="$url"
export AGENT_TAG_REQUIRE_ELASTIC=1
export GOFLAGS="${GOFLAGS:-} -buildvcs=false"
if ! go -C "$root" test ./e2e -run '^TestElasticConnector$' -count=1 -v "$@"; then
  echo "validate-elastic: the connector test failed; the Elasticsearch log follows" >&2
  diagnostics
  exit 1
fi
echo "ok: agent-tag reconcile --from (ES|QL) --push (lookup index) and LOOKUP JOIN list exactly the unverified agents in Elasticsearch 9.5.7"
