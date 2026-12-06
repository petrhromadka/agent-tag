#!/usr/bin/env bash
# Fails when the list of code scanning alerts that it reads holds an open alert of high or critical
# security severity (docs/quality.md#static-analysis).
#
#   scripts/codeql-gate.sh [alerts.json]        (default: standard input)
#
# The input is the response of `GET /repos/{owner}/{repo}/code-scanning/alerts`: one JSON array, or
# several arrays one after the other, which is what `gh api --paginate` prints. The .github/workflows/
# codeql.yml job feeds it the open alerts of the CodeQL tool on the ref it has just analyzed, so an
# alert that a maintainer has dismissed (a false positive, with a reason in the GitHub UI) does not
# fail the job and an alert that is new does. Severity is GitHub's own `security_severity_level`:
# critical is a score of 9.0 or more and high is 7.0 to 8.9; alerts of lower severity, and alerts
# that have no score (code quality findings), report but do not fail.
set -euo pipefail

command -v jq >/dev/null 2>&1 || { echo "codeql-gate: jq is required" >&2; exit 2; }

files=()
if [ "${1:--}" != "-" ]; then
  [ -r "$1" ] || { echo "codeql-gate: cannot read $1" >&2; exit 2; }
  files=("$1")
fi

failing="$(jq -rs '
  [.[] | if type == "array" then .[] else . end]
  | map(select(.state == "open" and (.rule.security_severity_level == "critical" or .rule.security_severity_level == "high")))
  | sort_by(.number)
  | .[]
  | "  #\(.number) \(.rule.security_severity_level) \(.rule.id) \(.most_recent_instance.location.path // "?"):\(.most_recent_instance.location.start_line // 0) \(.html_url // "")"
' ${files[@]+"${files[@]}"})" || { echo "codeql-gate: the input is not the JSON of code scanning alerts" >&2; exit 2; }

if [ -n "$failing" ]; then
  echo "codeql-gate: open code scanning alerts of high or critical severity:" >&2
  echo "$failing" >&2
  echo "Fix the code. A finding that is a false positive is dismissed in the GitHub UI (Security > Code scanning) with its reason." >&2
  exit 1
fi
echo "codeql-gate: no open high or critical CodeQL alerts"
