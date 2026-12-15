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
work="$(mktemp -d)"
chmod 755 "$work"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# A throwaway CA and a server certificate for host.docker.internal (valid for 2 days). The emulator's
# HTTP client spoke TLS to the http URL of externaldata in the first CI run ("TLS error"), so the
# test serves the fixture CSVs over https, and the container is made to trust this CA.
if command -v openssl >/dev/null 2>&1; then
  openssl version
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=agent-tag kql test CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=host.docker.internal" \
    -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
  openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=DNS:host.docker.internal\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n') \
    -out "$work/server.pem" 2>/dev/null
  chmod 644 "$work/ca.pem" "$work/server.pem" "$work/server.key"
  openssl verify -CAfile "$work/ca.pem" "$work/server.pem"
  have_tls=1
else
  echo "validate-kql: openssl is not installed; the fixtures are served over plain http" >&2
  have_tls=0
fi

diagnostics() {
  echo "--- docker ps" >&2
  docker ps -a --filter "name=$name" >&2 2>&1 || true
  echo "--- docker logs (last 80 lines)" >&2
  docker logs --tail 80 "$name" >&2 2>&1 || true
  echo "--- docker stats" >&2
  docker stats --no-stream "$name" >&2 2>&1 || true
}

# The first pull is several GB; retry it, a registry hiccup should not fail the run. A pull that
# stalls (it hung a CI job for six minutes in December 2026) is stopped after three minutes and
# tried again, where `timeout` exists (GNU coreutils; not on a stock macOS).
limit=()
if command -v timeout >/dev/null 2>&1; then limit=(timeout 180); fi
for attempt in 1 2 3; do
  if ${limit[@]+"${limit[@]}"} docker pull "$image" >/dev/null; then
    break
  fi
  echo "validate-kql: pulling $image failed or stalled (attempt $attempt)" >&2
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
tls_args=()
if [ "$have_tls" = 1 ]; then
  # SSL_CERT_FILE and CURL_CA_BUNDLE: OpenSSL (and so .NET and libcurl on Linux) read this file as the
  # trust store. It holds only the test CA, which is all the engine needs here.
  tls_args=(-v "$work/ca.pem:/etc/agent-tag-test-ca.pem:ro" -e SSL_CERT_FILE=/etc/agent-tag-test-ca.pem
    -e CURL_CA_BUNDLE=/etc/agent-tag-test-ca.pem)
fi
docker run -d --name "$name" \
  --add-host=host.docker.internal:host-gateway \
  -e ACCEPT_EULA=Y -m 4g \
  -p "127.0.0.1:${port}:8080" \
  ${tls_args[@]+"${tls_args[@]}"} \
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

if [ "$have_tls" = 1 ]; then
  # What the image is, and make the system store trust the CA too (as root; the engine may read
  # either the file named by SSL_CERT_FILE or the system bundle). Everything is printed for the log.
  echo "--- container: os-release, trust store, environment" >&2
  docker exec -u root "$name" sh -c 'cat /etc/os-release | head -4; id; ls /etc/ssl/certs 2>&1 | head -5; ls -la /etc/agent-tag-test-ca.pem; env | grep -i -E "ssl|curl_ca|dotnet" ; command -v update-ca-certificates openssl curl getent || true' >&2 2>&1 || true
  docker exec -u root "$name" sh -c 'getent hosts host.docker.internal || grep host.docker.internal /etc/hosts' >&2 2>&1 || true
  docker exec -u root "$name" sh -c '
    if command -v update-ca-certificates >/dev/null 2>&1 && [ -d /usr/local/share/ca-certificates ]; then
      cp /etc/agent-tag-test-ca.pem /usr/local/share/ca-certificates/agent-tag-test-ca.crt && update-ca-certificates 2>&1 | tail -3
    elif [ -f /etc/ssl/certs/ca-certificates.crt ]; then
      cat /etc/agent-tag-test-ca.pem >> /etc/ssl/certs/ca-certificates.crt && echo "appended the CA to /etc/ssl/certs/ca-certificates.crt"
    else
      echo "no system CA bundle found to append the CA to"
    fi' >&2 2>&1 || true
  export AGENT_TAG_KUSTO_TLS_CERT="$work/server.pem"
  export AGENT_TAG_KUSTO_TLS_KEY="$work/server.key"
  # With the CA in place the emulator reads externaldata over https (CI, 2026-12-04), so a fall back
  # to datatables would hide a regression: require the real path unless the caller chose a mode.
  export AGENT_TAG_KUSTO_EXTERNALDATA="${AGENT_TAG_KUSTO_EXTERNALDATA:-https}"
fi
export AGENT_TAG_KUSTO_URL="$url"
export AGENT_TAG_REQUIRE_KUSTO=1
export GOFLAGS="${GOFLAGS:-} -buildvcs=false"
if ! go -C "$root" test ./rules -run '^TestKustoEmulator$' -count=1 -v "$@"; then
  echo "validate-kql: a rule did not return its expected rows; the emulator log follows" >&2
  diagnostics
  exit 1
fi
echo "ok: every KQL rule under rules/kql returns exactly its expected rows in the Kusto emulator"
