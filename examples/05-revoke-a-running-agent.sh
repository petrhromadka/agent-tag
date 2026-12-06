#!/bin/sh
# Example 5: revoke the tag of an agent that is already running, and watch it end.
#
# Revoking a tag stops new launches (example 1 shows `run` refusing it). An agent that runs under
# the tag keeps running, until something checks it: `agent-tag watch --enforce=stop` scans every
# interval, finds the agent whose tag no longer holds and ends it and the processes it started.
# This example starts a tagged agent that has a child, an agent that nobody tagged, and a watcher
# in report mode; revokes the tag; shows what `top --once` and the launch log say; and then lets
# the watcher end the agent. The untagged agent is not touched.
#
# The script exits non-zero unless the agent stays alive under report mode and its whole process
# tree is gone within the interval and the grace period under stop.
#
#   examples/05-revoke-a-running-agent.sh
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

alive() { kill -0 "$1" 2>/dev/null; }
# gone <pid>: true when the process no longer exists (a zombie that nobody waits for counts as gone).
gone() {
  state=$(ps -o stat= -p "$1" 2>/dev/null | tr -d ' ')
  [ -z "$state" ] || [ "${state#Z}" != "$state" ]
}
# child_of <pid>: the pid of one child of the process.
child_of() { ps -o pid= -o ppid= -A | awk -v p="$1" '$2 == p { print $1; exit }'; }

title "1. An owner key and a tag for a Claude Code agent"
show agent-tag keygen >/dev/null
issue_tag release-bot claude-code "release automation"
TAG=$TAG_ID

title "2. The agent runs under the tag, and starts a child, like a tool call does"
# The stand-in agent "claude" starts a long-running child (the stand-in "sleeper") and idles.
stand_in claude
cp "$BIN/sample-agent" "$BIN/sleeper"
cat >"$BIN/claude-with-child" <<'EOF'
#!/bin/sh
sleeper --idle 120s &
exec claude --idle 120s
EOF
chmod +x "$BIN/claude-with-child"
printf '$ agent-tag run --tag %s -- claude-with-child &\n' "$TAG"
background agent-tag run --tag "$TAG" -- claude-with-child
LAUNCHER=$BGPID
wait_until 10 sh -c 'agent-tag list | grep -q running' || die "the agent did not start"
echo "and an agent that nobody tagged, started by hand:"
printf '$ codex --idle 120s &\n'
stand_in codex
background codex --idle 120s
UNTAGGED=$BGPID
wait_until 10 sh -c 'agent-tag scan | grep -Eq "pid '"$UNTAGGED"'( |\$)"' || die "the untagged agent did not start"
AGENT=$(sed -n 's/.*"event":"start".*"child_pid":\([0-9]*\).*/\1/p' "$AGENT_TAG_LAUNCH_LOG" | head -n 1)
[ -n "$AGENT" ] || die "no agent pid in the launch log"
PIDS="$PIDS $AGENT"
wait_until 10 sh -c "ps -o pid= -o ppid= -A | awk '\$2 == $AGENT { found = 1 } END { exit !found }'" || die "the agent started no child"
CHILD=$(child_of "$AGENT")
PIDS="$PIDS $CHILD"
show agent-tag list
echo "(the agent is pid $AGENT, its child pid $CHILD, the untagged agent pid $UNTAGGED)"

title "3. A watcher in report mode: it checks every running agent against the revocations"
printf '$ agent-tag watch --interval 1s --enforce --json &\n'
background agent-tag watch --interval 1s --enforce --json >"$WORK/watch-report.log"
REPORT_WATCH=$BGPID
wait_until 10 grep -q '"event":"agent-start"' "$AGENT_TAG_LAUNCH_LOG" || die "the watcher logged no agent"

title "4. Revoke the tag while the agent runs"
show agent-tag revoke "$TAG" --reason "agent retired"
wait_until 15 grep -q '"event":"enforced"' "$AGENT_TAG_LAUNCH_LOG" || die "the watcher did not report the revoked tag"
echo "The watcher in report mode logged it and ended nothing:"
grep '"event":"enforced"' "$AGENT_TAG_LAUNCH_LOG" | cut -c1-260
alive "$AGENT" || die "report mode ended the agent"
alive "$CHILD" || die "report mode ended the child"
echo "(the agent, pid $AGENT, and its child, pid $CHILD, are still running)"
kill "$REPORT_WATCH" 2>/dev/null || true
wait "$REPORT_WATCH" 2>/dev/null || true

title "5. top shows the agent as a tag that no longer holds"
echo "(the real command lists every agent of the machine; these are the lines of this example's)"
printf '$ agent-tag top --once\n'
TOP=$(agent-tag top --once)
echo "$TOP" | grep -E "^VERDICT| $AGENT | $UNTAGGED "
echo "$TOP" | grep -q " $AGENT .*" || die "top does not list the agent"
printf '$ agent-tag scan\n'
agent-tag scan | grep -A4 "run by pid $LAUNCHER"

title "6. Stop mode: the watcher ends the agent and the processes it started"
printf '$ agent-tag watch --interval 1s --enforce=stop --grace 2s &\n'
background agent-tag watch --interval 1s --enforce=stop --grace 2s --json >"$WORK/watch-stop.log"
STOP_WATCH=$BGPID
wait_until 20 gone "$AGENT" || die "the agent was not ended within 20 s"
wait_until 20 gone "$CHILD" || die "the child was not ended within 20 s"
echo "agent pid $AGENT and child pid $CHILD: gone"
wait_until 10 grep -q '"outcome":"terminated"' "$AGENT_TAG_LAUNCH_LOG" || die "no terminated record in the launch log"
echo "the launch log, the enforced records (reported, then terminated):"
grep '"event":"enforced"' "$AGENT_TAG_LAUNCH_LOG" |
  sed -n 's/.*"reason":"\([a-z]*\)".*"action":"\([a-z]*\)","outcome":"\([a-z]*\)".*/  reason=\1 action=\2 outcome=\3/p'
alive "$UNTAGGED" || die "the untagged agent was ended"
echo "The untagged agent, pid $UNTAGGED, is not the revocation's to stop: still running."
kill "$STOP_WATCH" 2>/dev/null || true
wait "$STOP_WATCH" 2>/dev/null || true

echo
echo "Done. The revocation reached an agent that was already running. Next: examples/06-human-approval.sh"
