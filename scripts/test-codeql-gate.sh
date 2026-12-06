#!/usr/bin/env bash
# Tests scripts/codeql-gate.sh against alert lists shaped like the code scanning API's.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
gate="$root/scripts/codeql-gate.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# alert <number> <state> <severity> [<rule id>]: one alert of the API's shape. An empty severity
# is a finding without a security score.
alert() {
  jq -n --argjson n "$1" --arg state "$2" --arg sev "$3" --arg rule "${4:-go/unsafe-quoting}" '
    {number: $n, state: $state, html_url: "https://github.com/o/r/security/code-scanning/\($n)",
     rule: ({id: $rule} + (if $sev == "" then {} else {security_severity_level: $sev} end)),
     most_recent_instance: {location: {path: "internal/passport/passport.go", start_line: 141}}}'
}

fails=0
# expect <name> <want exit code> <file> [<text the output must hold>]
expect() {
  local name="$1" want="$2" file="$3" text="${4:-}" got=0 out
  out="$("$gate" "$file" 2>&1)" || got=$?
  if [ "$got" -ne "$want" ]; then
    echo "FAIL $name: exit $got, want $want: $out" >&2
    fails=$((fails + 1))
  elif [ -n "$text" ] && ! grep -qF -- "$text" <<<"$out"; then
    echo "FAIL $name: output lacks '$text': $out" >&2
    fails=$((fails + 1))
  else
    echo "ok   $name"
  fi
}

echo '[]' >"$work/empty.json"
expect "no alerts" 0 "$work/empty.json" "no open high or critical"

jq -s '.' <(alert 1 open medium) <(alert 2 open low) <(alert 3 open "") <(alert 4 open note) >"$work/low.json"
expect "medium, low, unscored and note alerts do not fail" 0 "$work/low.json"

jq -s '.' <(alert 5 open critical) >"$work/critical.json"
expect "a critical alert fails and is named" 1 "$work/critical.json" "#5 critical go/unsafe-quoting internal/passport/passport.go:141"

jq -s '.' <(alert 6 open high go/clear-text-logging) <(alert 1 open medium) >"$work/high.json"
expect "a high alert fails" 1 "$work/high.json" "#6 high go/clear-text-logging"

jq -s '.' <(alert 7 dismissed critical) <(alert 8 fixed high) <(alert 9 auto_dismissed high) >"$work/closed.json"
expect "dismissed and fixed alerts do not fail" 0 "$work/closed.json"

# gh api --paginate prints one array per page.
{ jq -s '.' <(alert 1 open low); jq -s '.' <(alert 10 open high); } >"$work/pages.json"
expect "a high alert on a later page fails" 1 "$work/pages.json" "#10 high"

echo 'not json' >"$work/bad.json"
expect "input that is not JSON is an error" 2 "$work/bad.json" "not the JSON of code scanning alerts"
expect "a missing file is an error" 2 "$work/missing.json" "cannot read"

if [ "$fails" -ne 0 ]; then
  echo "$fails check(s) failed" >&2
  exit 1
fi
echo "codeql-gate: all checks passed"
