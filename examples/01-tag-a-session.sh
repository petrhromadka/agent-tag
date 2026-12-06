#!/bin/sh
# Example 1: tag a Claude Code (or Codex) session.
#
# Creates an owner key and a signed tag, starts an agent under the tag with `agent-tag run`, and
# shows what that leaves behind for an EDR: the tag id on the launcher's command line, a marker
# file and a launch log. The agent is a stand-in named `claude` (and `codex`) so that the example
# runs anywhere and needs no account; to tag the real thing, run the same `agent-tag run` command
# with the real `claude` or `codex` (README.md of this directory says how).
#
#   examples/01-tag-a-session.sh
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

title "1. An owner key, and a signed tag for a Claude Code agent"
show agent-tag keygen
issue_tag release-bot claude-code "release automation"
CLAUDE_TAG=$TAG_ID

title "2. Start the session under the tag"
stand_in claude
printf '$ agent-tag run --tag %s -- claude --idle 30s &\n' "$CLAUDE_TAG"
background agent-tag run --tag "$CLAUDE_TAG" -- claude --idle 30s
LAUNCHER=$BGPID
wait_until 10 sh -c 'agent-tag list | grep -q running' || die "the agent did not start"

title "3. From another terminal: the running tagged agents"
show agent-tag list

title "4. What the EDR records: the launcher's command line carries the tag id"
printf '$ ps -o pid= -o args= -p %s\n' "$LAUNCHER"
ps -o pid= -o args= -p "$LAUNCHER"
echo "(an EDR records this process, its parent and the agent below it; the tag id is the join key)"

title "5. A marker file and a launch log say the same, for tools without an EDR"
echo "marker file (deleted when the agent exits; mode 0600, no signed tag in it):"
ls "$AGENT_TAG_MARKER_DIR"
echo "launch log, the start line (one JSON object per start, stop and refused launch):"
cut -c1-220 "$AGENT_TAG_LAUNCH_LOG"

title "6. The same for Codex: another tag, another agent"
issue_tag codex-reviewer codex "code review"
CODEX_TAG=$TAG_ID
stand_in codex
printf '$ agent-tag run --tag %s -- codex --idle 1s\n' "$CODEX_TAG"
agent-tag run --tag "$CODEX_TAG" -- codex --idle 1s

title "7. A session that something else starts (an IDE, a desktop app): the agent's own hook"
echo "'run' only tags what it starts. For agents that an IDE or a shell starts, 'attach' runs from the"
echo "agent's session-start hook, and 'integrate' prints the hook configuration for the agent:"
printf '$ agent-tag integrate claude-code --tag %s --bin /usr/local/bin/agent-tag\n' "$CLAUDE_TAG"
echo "(the SessionStart hook of the printed ~/.claude/settings.json; the command also prints the VS Code wrapper and what it can enforce)"
agent-tag integrate claude-code --tag "$CLAUDE_TAG" --bin /usr/local/bin/agent-tag |
  sed -n '/"hooks": {/,/^  }/p'

title "8. Revoke the tag: run refuses it from now on"
show agent-tag revoke "$CLAUDE_TAG" --reason "example finished"
show_fails agent-tag run --tag "$CLAUDE_TAG" -- claude --idle 1s

echo
echo "Done. Next: examples/02-verify-and-scan.sh"
