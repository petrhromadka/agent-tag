#!/bin/sh
# Example 6: a tool call waits for a human, and the record proves who said yes.
#
# `agent-tag integrate --audit` writes the hooks that make an agent call `agent-tag hook` before and
# after every tool call. A rule of the hook policy holds the call that matters (`git push`): the
# hook refuses it with exit status 2 and the command that approves it. A person signs an approval
# of that exact call with a separate approver key, the agent retries, and the call passes. Last, the
# action log is checked (`audit verify`) and sealed into a signed evidence bundle that anyone can
# verify offline (`evidence export`, `evidence verify`).
#
# There is no model and no real Claude Code here: `agent_call` below does what Claude Code does with
# the hooks that `integrate` printed, it runs them with the tool call as JSON on standard input and
# reads the exit status. Nothing is pushed anywhere.
#
# The script exits non-zero unless the push is held, the approval lets it through once, an approval
# does not carry over to another command, and the evidence bundle verifies.
#
#   examples/06-human-approval.sh
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

HOOK_OUT=$WORK/hook.out
HOOK_ERR=$WORK/hook.err

# agent_call <label> <tool> <command>: the agent wants to run a Bash command. It runs the PreToolUse
# hook, and when the hook says yes it "runs" the command and runs the PostToolUse hook. Sets
# CALL_STATUS to the hook's exit status.
agent_call() {
  label=$1 command=$2
  input=$(printf '{"session_id":"demo-session","cwd":"%s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"%s"}}' "$PROJECT" "$command")
  printf '\nagent> %s: Bash(%s)\n' "$label" "$command"
  CALL_STATUS=0
  printf '%s' "$input" | agent-tag hook PreToolUse --agent claude-code --tag "$TAG" >"$HOOK_OUT" 2>"$HOOK_ERR" || CALL_STATUS=$?
  if [ "$CALL_STATUS" = 0 ]; then
    echo "hook> allowed (exit 0): the agent runs the command"
    printf '%s' "$input" | sed 's/PreToolUse/PostToolUse/' |
      agent-tag hook PostToolUse --agent claude-code --tag "$TAG" >/dev/null 2>&1 || true
  else
    echo "hook> refused (exit $CALL_STATUS): the agent is told, and does not run the command"
    sed 's/^/      /' "$HOOK_ERR"
  fi
}

title "1. An owner key, a tag, and an approver key that is not the owner's"
printf '$ agent-tag keygen\n'
agent-tag keygen | sed -n '1p'
issue_tag release-bot claude-code "release automation"
TAG=$TAG_ID
FINGERPRINT=$(echo "$TAG" | sed -n 's/^agt2_\([0-9a-f]*\)_.*/\1/p')
show agent-tag keygen --approver
echo "(on one machine the key is trusted as an approver at once; another machine runs"
echo " 'agent-tag trust --approver FILE'. In production the approver key lives where the agent cannot read it.)"

title "2. The hooks that record every tool call, as 'integrate --audit' writes them"
printf '$ agent-tag integrate claude-code --tag %s --audit --out claude\n' "$TAG"
agent-tag integrate claude-code --tag "$TAG" --audit --out "$WORK/claude" >/dev/null 2>&1 || die "integrate failed"
echo "wrote claude/settings.json; its PreToolUse hook, which Claude Code runs before every tool call:"
grep -A12 '"PreToolUse"' "$WORK/claude/settings.json"

title "3. A rule that holds every git push for a human"
mkdir -p "$AGENT_TAG_HOME"
cat >"$AGENT_TAG_HOME/hook-policy.json" <<'EOF'
{
  "v": 1,
  "mode": "enforce",
  "require_approval": [
    {"id": "git-push", "commands": ["git push"], "message": "Pushes need a human. Ask in #platform."}
  ]
}
EOF
echo "\$AGENT_TAG_HOME/hook-policy.json:"
cat "$AGENT_TAG_HOME/hook-policy.json"

title "4. The agent works: a call no rule holds passes, a push is held"
PROJECT=$WORK/project
mkdir -p "$PROJECT"
agent_call "reads the state of the repository" "git status"
[ "$CALL_STATUS" = 0 ] || die "git status was held"
agent_call "wants to publish its work" "git push origin main"
[ "$CALL_STATUS" = 2 ] || die "the push was not held (hook exit $CALL_STATUS)"
REQUEST=$(sed -n 's/.*request: *\(apr_[0-9a-f]*\).*/\1/p' "$HOOK_ERR" | head -n 1)
[ -n "$REQUEST" ] || die "no request id in the hook's refusal"

title "5. A person approves that call: ten minutes, one use"
echo "(--yes is for a script; on a terminal the command shows the call and asks first)"
show agent-tag approve "$REQUEST" --ttl 10m --once --yes

title "6. The agent retries: the push passes once"
agent_call "retries the same push" "git push origin main"
[ "$CALL_STATUS" = 0 ] || die "the approved push was refused"
agent_call "pushes again" "git push origin main"
[ "$CALL_STATUS" = 2 ] || die "the second push passed on an approval for one use"
grep 'used up' "$HOOK_ERR" >/dev/null || die "the refusal does not say that the approval is used up"

title "7. An approval is for one call: another command needs its own"
agent_call "wants to force-push" "git push --force origin main"
[ "$CALL_STATUS" = 2 ] || die "a different push passed on the first approval"
OTHER=$(sed -n 's/.*request: *\(apr_[0-9a-f]*\).*/\1/p' "$HOOK_ERR" | head -n 1)
[ "$OTHER" != "$REQUEST" ] || die "the force-push has the request id of the first push"
echo "(request $OTHER is not $REQUEST: the digest covers the tag, the tool and the arguments)"
show agent-tag approve --list

title "8. What happened, as records: the action log, sealed and checked"
show agent-tag audit seal
show agent-tag audit verify
ACTIONS=$(dirname "$AGENT_TAG_LAUNCH_LOG")/actions.jsonl
echo "one line per tool call (the log keeps a digest of the arguments, not the arguments):"
printf '  %-4s %-5s %-6s %-9s %s\n' SEQ PHASE ALLOWED APPROVAL REQUEST
grep '"phase"' "$ACTIONS" | while IFS= read -r line; do
  field() { printf '%s' "$line" | sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }
  seq=$(printf '%s' "$line" | sed -n 's/.*"seq":\([0-9]*\).*/\1/p')
  printf '  %-4s %-5s %-6s %-9s %s\n' "$seq" "$(field phase)" "$(field decision)" "$(field approval)" "$(field approval_request)"
done
grep -q '"approval":"granted"' "$ACTIONS" || die "no record says that the push was approved"
grep -q '"approved_by"' "$ACTIONS" || die "no record names who approved"
echo "the record of the approved push names the approver key and the approval:"
grep '"approval":"granted"' "$ACTIONS" | sed -n 's/.*\("approval":"granted".*\)"seq".*/  \1/p'

title "9. A signed evidence bundle of the session, verified on its own"
show agent-tag evidence export --out "$WORK/evidence"
show agent-tag evidence verify "$WORK/evidence" --signer "$FINGERPRINT"

echo "Change one byte of the log inside the bundle (say, an edit that hides the force-push) and it no longer verifies:"
LOGFILE=$(find "$WORK/evidence/logs" -type f | head -n 1)
printf ' ' >>"$LOGFILE"
show_fails agent-tag evidence verify "$WORK/evidence" --signer "$FINGERPRINT"

echo
echo "Done. The hook is the policy point and the log is the proof; 'agent-tag top' tab 4 lists the"
echo "pending requests. Next: examples/07-config-drift.sh"
