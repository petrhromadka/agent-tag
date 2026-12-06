#!/bin/sh
# Example 2: verify a tag, then scan the machine and see which agents are yours.
#
# Issues a tag bound to one executable and to your account, checks it (and shows a binding that
# fails), then starts three agents - one under the tag, one that nobody launched, one other agent -
# and lets `agent-tag scan` give each its verdict from the process table. No EDR is needed.
#
#   examples/02-verify-and-scan.sh
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

title "1. An owner key and a tag bound to this account and to one executable"
KEYGEN=$(agent-tag keygen)
echo '$ agent-tag keygen'
echo "$KEYGEN" | sed -n '1p;3,4p'
KID=$(echo "$KEYGEN" | sed -n 's/^  key id: *//p')
stand_in claude
stand_in codex
issue_tag release-bot claude-code "release automation" --this-user --exe-file "$BIN/claude"

title "2. Verify it: signature, trusted key, validity window, host, revocation"
show agent-tag verify "$TAG_ID"
echo "The binding to the executable is checked against a file: the right one, then another program."
printf '$ agent-tag verify %s --exe %s | grep checked\n' "$TAG_ID" "$BIN/claude"
agent-tag verify "$TAG_ID" --exe "$BIN/claude" | grep checked
show_fails agent-tag verify "$TAG_ID" --exe "$BIN/fake-model-api"

title "3. Three agents run on this machine"
echo "A: claude, started with 'agent-tag run' (tagged)"
echo "B: the same claude binary, started by hand (nobody launched it under the tag)"
echo "C: codex, started by hand"
background agent-tag run --tag "$TAG_ID" -- claude --idle 60s
A=$BGPID
background claude --idle 60s
B=$BGPID
background codex --idle 60s
C=$BGPID
wait_until 20 sh -c "agent-tag scan | grep -Eq 'run by pid $A( |\$)' && agent-tag scan | grep -Eq 'pid $B( |\$)' && agent-tag scan | grep -Eq 'pid $C( |\$)'" ||
  die "the agents did not start"

title "4. Scan: one verdict per agent, from the process table"
echo "A scan lists every agent on the machine; the filter keeps the three started here."
printf '$ agent-tag scan --me %s\n' "$KID"
agent-tag scan --me "$KID" | grep -A2 -E "pid ($B|$C)( |$)|run by pid $A( |$)" | grep -v '^--$'

echo
echo "Done. 'scan --json' gives the same verdicts to scripts, and 'scan --events FILE' writes the"
echo "process snapshot that 'reconcile' reads. Next: examples/03-reconcile.sh checks what an EDR recorded."
