#!/usr/bin/env bash
# Checks the Sigma rules in rules/sigma and converts every one of them with pySigma backends:
#   - sigma check (sigma-cli), failing on rule errors and on validation issues;
#   - Kusto (pySigma-backend-kusto): microsoft_xdr, and the Sentinel ASIM DNS table for dns_query;
#   - Splunk (pySigma-backend-splunk): splunk_windows, no pipeline for Linux and macOS rules;
#   - ES|QL (pySigma-backend-elasticsearch, target esql): ecs_windows for Windows rules, the
#     small ECS mapping of scripts/sigma-pipelines/ecs-generic.yml for every other rule.
# A conversion that is unsupported or fails fails the script. The conversions are written to the
# directory given as the first argument (default: a temporary directory), for CI to upload.
# This proves that the rules are valid Sigma that the backends can translate. It does NOT prove
# that a converted query finds anything in a live tenant.
#
# Versions are pinned. pySigma-backend-kusto 1.0.1 (2025-11-28) still needs pySigma 1.x, which
# sigma-cli 4 does not allow, so Kusto runs in its own environment with sigma-cli 3.1.0. The check
# runs in both environments. Pins checked on PyPI on 2026-12-04.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rules="$root/rules/sigma"
pipelines="$root/scripts/sigma-pipelines"

# Current environment (pySigma 2): check, Splunk, ES|QL.
cli_new=(--from sigma-cli==4.1.1 --with pysigma==2.3.0 --with pysigma-backend-splunk==3.0.1 --with pysigma-backend-elasticsearch==2.2.0)
# Legacy environment (pySigma 1): Kusto.
cli_old=(--from sigma-cli==3.1.0 --with pysigma==1.5.1 --with pysigma-backend-kusto==1.0.1)

if ! command -v uvx >/dev/null 2>&1; then
  if [ -n "${CI:-}" ]; then
    echo "validate-sigma: uvx is not installed (required in CI)" >&2
    exit 1
  fi
  echo "validate-sigma: SKIPPED: uvx is not installed (install uv from https://docs.astral.sh/uv/)" >&2
  exit 0
fi

out="${1:-}"
if [ -z "$out" ]; then
  out="$(mktemp -d)"
  trap 'rm -rf "$out"' EXIT
fi
mkdir -p "$out"/{kusto,splunk,esql}

failures=0
fail() {
  echo "validate-sigma: FAILED: $*" >&2
  failures=$((failures + 1))
}

new() { uvx "${cli_new[@]}" sigma "$@"; }
old() { uvx "${cli_old[@]}" sigma "$@"; }

# The rules carry MITRE ATLAS and OWASP ids as tags (atlas.aml.t0074, owasp.agentic2026.asi03; rules/frameworks.json,
# docs/threat-model.md). pySigma allows only the namespaces of the Sigma tag appendix (attack, car, cve, d3fend,
# detection, stp, tlp), so its namespace_tag validator is the one validator left out; the tag format, the ATT&CK
# names and the duplicate tags are still checked.
echo "== sigma check (sigma-cli 4.1.1, pySigma 2.3.0)"
new check --fail-on-error --fail-on-issues --exclude namespace_tag "$rules" || fail "sigma check with sigma-cli 4.1.1"
echo "== sigma check (sigma-cli 3.1.0, pySigma 1.5.1, the Kusto environment)"
old check --fail-on-error --fail-on-issues --exclude namespace_tag "$rules" || fail "sigma check with sigma-cli 3.1.0"

count=0
for rule in "$rules"/*.yml; do
  stem="$(basename "$rule" .yml)"
  product="$(sed -n 's/^    product: \(.*\)$/\1/p' "$rule" | head -n 1)"
  category="$(sed -n 's/^    category: \(.*\)$/\1/p' "$rule" | head -n 1)"
  count=$((count + 1))

  # Kusto
  if [ "$category" = "dns_query" ]; then
    # Defender has no table for this category; use the Sentinel ASIM DNS table.
    kusto_args=(-p sentinel_asim -p "$pipelines/kusto-sentinel-dns.yml")
  else
    kusto_args=(-p microsoft_xdr)
  fi
  old convert -t kusto "${kusto_args[@]}" --fail-unsupported -o "$out/kusto/$stem.kql" "$rule" >/dev/null ||
    fail "Kusto conversion of $stem"

  # Splunk
  case "$product" in
    linux | macos) splunk_args=(--without-pipeline) ;;
    *) splunk_args=(-p splunk_windows) ;;
  esac
  new convert -t splunk "${splunk_args[@]}" --fail-unsupported -o "$out/splunk/$stem.spl" "$rule" >/dev/null ||
    fail "Splunk conversion of $stem"

  # ES|QL
  case "$product" in
    windows) esql_args=(-p ecs_windows) ;;
    *) esql_args=(-p "$pipelines/ecs-generic.yml") ;;
  esac
  new convert -t esql "${esql_args[@]}" --fail-unsupported -o "$out/esql/$stem.esql" "$rule" >/dev/null ||
    fail "ES|QL conversion of $stem"

  for f in "$out/kusto/$stem.kql" "$out/splunk/$stem.spl" "$out/esql/$stem.esql"; do
    if [ ! -s "$f" ]; then
      fail "empty conversion $f"
    fi
  done
done

if [ "$count" -lt 9 ]; then
  fail "found $count Sigma rules, want at least 9"
fi
if [ "$failures" -gt 0 ]; then
  echo "validate-sigma: $failures failure(s)" >&2
  exit 1
fi
echo "ok: $count Sigma rules pass sigma check and convert to Kusto, Splunk and ES|QL (output in $out)"
