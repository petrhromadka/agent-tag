#!/bin/sh
# Step 5, the SOC: reads what the lab left in Elasticsearch and checks it.
#
#   1. the verdict of every agent process, by ES|QL LOOKUP JOIN of the process events with the
#      lookup index that reconcile pushed;
#   2. the hits of the shipped Elastic rule "agent-tag: process resolves a model API host and has no
#      verified verdict (LOOKUP JOIN)" (rules/elastic/llm-egress.ndjson), run as the same ES|QL text
#      over the DNS events of the endpoint;
#   3. the checks: one verified, one claim-invalid and one untagged agent; the rule hits exactly the
#      two that are not verified.
set -eu
# shellcheck source=es.sh
. "$(dirname "$0")/es.sh"

verdicts='FROM logs-endpoint.events.process-*
| WHERE event.type : "start" AND process.name IN ("claude", "codex")
| LOOKUP JOIN agent-tag-verdicts ON host.name, process.pid
| EVAL parent = process.parent.name, tag = LEFT(tag_id, 17)
| KEEP labels.lab_role, process.name, process.pid, parent, verdict, verdict_reason, tag, owner, mine
| SORT labels.lab_role'

say
say "== The verdict of each agent process (ES|QL: process events LOOKUP JOIN agent-tag-verdicts)"
esql txt "$verdicts"

# The shipped rule, as it is in the repository; only the columns are narrowed to fit a terminal.
rule=$(jq -r 'select(.rule_id == "agent-tag-llm-egress-verdicts") | .query' "$EDR/llm-egress.ndjson")
[ -n "$rule" ] || die "the LOOKUP JOIN rule is not in $EDR/llm-egress.ndjson"
rule_view="$rule
| EVAL tag = LEFT(tag_id, 17)
| KEEP process.name, process.pid, verdict, verdict_reason, dns_names, tag
| SORT process.pid"

say
say "== Rule hits: agent-tag-llm-egress-verdicts (a process asked for a model API host and has no verified verdict)"
esql txt "$rule_view"

say
say "== Checks"
rows=$(esql csv "$verdicts" | sed 1d)
fail=0
check() { # check <role> <verdict> <reason, or empty>
  line=$(printf '%s\n' "$rows" | awk -F, -v role="$1" '$1 == role')
  verdict=$(printf '%s\n' "$line" | cut -d, -f5)
  reason=$(printf '%s\n' "$line" | cut -d, -f6)
  if [ "$verdict" = "$2" ] && [ "$reason" = "$3" ]; then
    say "ok: the $1 agent is $verdict${reason:+ ($reason)}"
  else
    say "FAILED: the $1 agent is \"$verdict\" (reason \"$reason\"), expected \"$2\" (reason \"$3\")"
    fail=1
  fi
}
check tagged verified ""
check impostor claim-invalid launcher-not-genuine
check untagged untagged ""
[ "$(printf '%s\n' "$rows" | grep -c .)" = 3 ] || {
  say "FAILED: expected three agent processes, found: $rows"
  fail=1
}

hits=$(esql csv "$rule_view" | sed 1d | cut -d, -f1,3 | sort | tr '\n' ' ')
if [ "$hits" = "claude,claim-invalid codex,untagged " ]; then
  say "ok: the rule hits the impostor and the untagged agent, and not the verified one"
else
  say "FAILED: the rule hit: $hits"
  fail=1
fi

[ "$fail" = 0 ] || die "a check failed"
say
say "edr lab: verified=1 claim-invalid=1 untagged=1 - all checks passed"
