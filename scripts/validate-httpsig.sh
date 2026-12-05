#!/usr/bin/env bash
# Checks the launch proof of agent-tag with an independent RFC 9421 implementation:
#   - runs the e2e capture test, which sends requests through the real sidecar (run --proxy) and an
#     intercepting hop into the real gateway, in personal and in delegated mode, and writes every signed
#     request it saw (method, target URI, header fields, body, trust material) to a directory;
#   - scripts/httpsig_verify.py then verifies each capture with the Python package
#     http-message-signatures (pyauth) and `cryptography`: the JWS chain, the per-launch key from the
#     launch certificate, the request signature and the Content-Digest, plus the worked example of
#     docs/spec.md section 14.8. The package versions are pinned in the script's PEP 723 metadata.
# This proves that a third-party verifier accepts what the Go signer produces. It does not test the
# gateway's own policy (see e2e/gateway_test.go).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! command -v uv >/dev/null 2>&1; then
  if [ -n "${CI:-}" ]; then
    echo "validate-httpsig: uv is not installed (required in CI)" >&2
    exit 1
  fi
  echo "validate-httpsig: SKIPPED: uv is not installed (install uv from https://docs.astral.sh/uv/)" >&2
  exit 0
fi

dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT

echo "== capture signed requests (go test, TestGatewayHTTPSigCapture)"
(cd "$root" && AGENT_TAG_HTTPSIG_CAPTURE="$dir" go test ./e2e -run '^TestGatewayHTTPSigCapture$' -count=1)

count="$(find "$dir" -maxdepth 1 -name '*.json' | wc -l | tr -d ' ')"
if [ "$count" -lt 3 ]; then
  echo "validate-httpsig: FAILED: the e2e test wrote $count capture file(s) to $dir, want at least 3" >&2
  exit 1
fi

echo "== verify $count captures with http-message-signatures"
uv run --script "$root/scripts/httpsig_verify.py" "$dir"
