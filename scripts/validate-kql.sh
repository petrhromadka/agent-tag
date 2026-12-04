#!/usr/bin/env bash
# Runs every KQL rule under rules/kql in the Azure Data Explorer (Kusto) emulator, against the
# synthetic Defender tables of rules/kql/testdata, and compares the full result of each rule with
# rules/kql/testdata/expected (the test is TestKustoEmulator in rules/kql_test.go).
#
# The script starts the emulator container, waits until it answers, runs the test with
# AGENT_TAG_KUSTO_URL and AGENT_TAG_REQUIRE_KUSTO=1 set, and removes the container.
# Extra arguments go to 'go test', for example: scripts/validate-kql.sh -update-kql
# (rewrites the expected files from what the emulator returns; review the diff).
#
# Needs docker and curl. The image is several GB: the first pull takes minutes. In CI a missing
# docker fails; elsewhere the script skips.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Azure Data Explorer Kusto emulator, mcr.microsoft.com/azuredataexplorer/kustainer-linux. The tag
# is the build that 'latest' pointed to on 2026-12-04 (the registry API, /v2/azuredataexplorer/
# kustainer-linux/manifests/<tag>, answers with this digest for both); the digest is the OCI image
# index (linux/amd64 only, the emulator has no Arm build).
image="mcr.microsoft.com/azuredataexplorer/kustainer-linux:2026.12.04.1029-2648-f1f0d03-master@sha256:2a3b10637a1a9da217854b77a8b5cd157fc816f516cf396ca39644f7fc9da9a3"
port="${AGENT_TAG_KUSTO_PORT:-8080}"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  if [ -n "${CI:-}" ]; then
    echo "validate-kql: docker is not available (required in CI)" >&2
    exit 1
  fi
  echo "validate-kql: SKIPPED: docker is not available" >&2
  exit 0
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "validate-kql: curl is not installed" >&2
  exit 1
fi

name="agent-tag-kusto-$$"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

diagnostics() {
  echo "--- docker ps" >&2
  docker ps -a --filter "name=$name" >&2 2>&1 || true
  echo "--- docker logs (last 80 lines)" >&2
  docker logs --tail 80 "$name" >&2 2>&1 || true
  echo "--- docker stats" >&2
  docker stats --no-stream "$name" >&2 2>&1 || true
}

# The first pull is several GB; retry it, a registry hiccup should not fail the run.
for attempt in 1 2 3; do
  if docker pull "$image" >/dev/null; then
    break
  fi
  if [ "$attempt" = 3 ]; then
    echo "validate-kql: could not pull $image" >&2
    exit 1
  fi
  sleep 10
done

# ACCEPT_EULA=Y accepts Microsoft's license terms for the emulator (a free offering under the
# Microsoft Software License Terms; the image prints "EULA Not Accepted" and exits without it).
# -m 4g: Microsoft recommends 4 GB (2 GB at least). host.docker.internal lets the container read the
# fixture CSVs that the test serves over http on the runner (externaldata).
docker run -d --name "$name" \
  --add-host=host.docker.internal:host-gateway \
  -e ACCEPT_EULA=Y -m 4g \
  -p "127.0.0.1:${port}:8080" \
  "$image" >/dev/null

url="http://127.0.0.1:${port}"
ready=0
for _ in $(seq 1 100); do
  if curl -fsS -m 10 -X POST -H 'Content-Type: application/json' \
    -d '{"csl":".show version"}' "$url/v1/rest/mgmt" >/dev/null 2>&1; then
    ready=1
    break
  fi
  if [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)" != true ]; then
    echo "validate-kql: the emulator container stopped" >&2
    diagnostics
    exit 1
  fi
  sleep 3
done
if [ "$ready" != 1 ]; then
  echo "validate-kql: the emulator did not answer .show version in 5 minutes" >&2
  diagnostics
  exit 1
fi
echo "validate-kql: the emulator is up ($(curl -fsS -m 10 -X POST -H 'Content-Type: application/json' -d '{"csl":".show version"}' "$url/v1/rest/mgmt" | head -c 400))"

export AGENT_TAG_KUSTO_URL="$url"
export AGENT_TAG_REQUIRE_KUSTO=1
export GOFLAGS="${GOFLAGS:-} -buildvcs=false"
if ! go -C "$root" test ./rules -run '^TestKustoEmulator$' -count=1 -v "$@"; then
  echo "validate-kql: a rule did not return its expected rows; the emulator log follows" >&2
  diagnostics
  exit 1
fi
echo "ok: every KQL rule under rules/kql returns exactly its expected rows in the Kusto emulator"
