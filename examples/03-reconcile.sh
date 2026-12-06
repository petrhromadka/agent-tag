#!/bin/sh
# Example 3: reconcile sample EDR telemetry against your tags.
#
# An EDR records process starts, with the command line, the parent, the account and the image hash.
# It cannot check a signature, so a tag id on a command line is only a claim. `agent-tag reconcile`
# joins the telemetry with your signed tags, offline, and gives every agent process one verdict.
#
# The telemetry is examples/data/process-events.ndjson.tmpl, in the normalized event format
# (docs/reconcile.md lists the readers for Defender, Sysmon, Falcon, osquery and Elastic). Four
# agents start on build-1.example.com: a genuine launch, a fake launcher that claims the same tag, a
# launch with a revoked tag, and an agent that nobody launched. The template only gets the tag ids,
# the time and the hash of this agent-tag build filled in.
#
#   examples/03-reconcile.sh
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

title "1. Two tags: the one that is in use and the one that was revoked"
KEYGEN=$(agent-tag keygen)
KID=$(echo "$KEYGEN" | sed -n 's/^  key id: *//p')
echo "created owner key $KID"
issue_tag release-bot claude-code "release automation"
TAG_OK=$TAG_ID
issue_tag old-bot claude-code "retired automation"
TAG_REVOKED=$TAG_ID
show agent-tag revoke "$TAG_REVOKED" --reason "agent retired"

title "2. The telemetry: sample process events of build-1.example.com"
# Tags are judged as of the time a process started, so the events start after the revocation.
sleep 1
NOW=$(date -u +%Y-%m-%dT%H:%M:%S)
LAUNCHER_SHA256=$(sha256_of "$BIN/agent-tag")
EVENTS=$WORK/process-events.ndjson
sed -e "s/@T@/$NOW/g" \
  -e "s/@TAG_OK@/$TAG_OK/g" \
  -e "s/@TAG_REVOKED@/$TAG_REVOKED/g" \
  -e "s/@LAUNCHER_SHA256@/$LAUNCHER_SHA256/g" \
  "$EXAMPLES/data/process-events.ndjson.tmpl" >"$EVENTS"
echo "$(wc -l <"$EVENTS" | tr -d ' ') events, four launches. The command lines the EDR recorded:"
sed -n 's/.*"command_line":"\([^"]*\)".*/  \1/p' "$EVENTS" | grep -v '^  -bash$'

title "3. Reconcile: join the telemetry with the tags"
echo "--launcher names the agent-tag builds you vouch for; a launcher with any other hash is not genuine."
show agent-tag reconcile --input "events:$EVENTS" --launcher "$BIN/agent-tag" --out "$WORK/verdicts"

title "4. The verdicts, one per agent process"
printf '%-6s %-9s %-15s %s\n' PID PROCESS VERDICT REASON
awk -F'|' '
  /^## Claims/ { sec = "claim" }
  /^## Untagged/ { sec = "untagged" }
  /^## Verified/ { sec = "verified" }
  /^\| build/ {
    for (i = 1; i <= NF; i++) gsub(/^ +| +$/, "", $i)
    if (sec == "claim") printf "%-6s %-9s %-15s %s\n", $3, $5, "claim-invalid", $7
    else if (sec == "untagged") printf "%-6s %-9s %-15s\n", $3, $5, "untagged"
    else printf "%-6s %-9s %-15s\n", $3, $5, $7
  }' "$WORK/verdicts/summary.md" | sort -n
echo
echo "summary.md says why, for each claim that does not hold:"
sed -n '/^## Claims that do not hold/,/^## Untagged/p' "$WORK/verdicts/summary.md" |
  awk -F'|' '/^\| build/ { gsub(/^ +| +$/, "", $3); gsub(/^ +| +$/, "", $11); print "  pid " $3 ": " $11 }' | cut -c1-200
echo
echo "lookup.csv holds the same verdicts as a table that an EDR or a SIEM can load as a lookup"
echo "(docs/reconcile.md and docs/connectors.md show how):"
head -n 3 "$WORK/verdicts/lookup.csv" | cut -c1-150

echo
echo "Done. Next: examples/04-gateway.sh ties the model API requests of an agent to its launch."
