# shellcheck shell=bash disable=SC2034
# The shell of the README recordings: what scripts/demo-sandbox.sh runs inside its sandbox, as the
# rc file of bash. $DEMO_MODE says what to set up (the tapes call `exec scripts/demo-sandbox.sh
# <mode>` in the part that is not recorded):
#
#   empty      an account that has never run agent-tag
#   fleet      an owner, a second trusted owner, and six agents running, under tags and not
#   telemetry  sample EDR events (examples/data/process-events.ndjson.tmpl) and the tags they name
#   dashboard  fleet and telemetry, and the reconcile report of the telemetry
#
# Everything lives in /tmp/agent-tag-demo, in the sandbox. The agents are copies of
# examples/sample-agent named after agents of the catalog (gemini, opencode, goose, crush, amp,
# kimi), so that `agent-tag scan` recognizes them.

DEMO=/tmp/agent-tag-demo
mkdir -p "$DEMO/home/.config" "$DEMO/home/.local/state" "$DEMO/bin" "$DEMO/work"
cp "$AGENT_TAG_DEMO_BIN/agent-tag" "$AGENT_TAG_DEMO_BIN/sample-agent" "$DEMO/bin/"

export HOME="$DEMO/home" XDG_CONFIG_HOME="$DEMO/home/.config" XDG_STATE_HOME="$DEMO/home/.local/state"
export AGENT_TAG_HOME="$DEMO/home/.config/agent-tag"
export AGENT_TAG_MARKER_DIR="$DEMO/home/.local/state/agent-tag/active"
export AGENT_TAG_LAUNCH_LOG="$DEMO/home/.local/state/agent-tag/launches.jsonl"
export PATH="$DEMO/bin:$PATH"
unset NO_COLOR
PS1='$ '

# demo_tag <owner> <agent> <kind> <purpose>: issue a tag and print its id.
demo_tag() {
  agent-tag issue --owner "$1" --agent "$2" --kind "$3" --purpose "$4" --ttl 30d --json |
    sed -n 's/.*"id": "\(agt2_[0-9a-f_]*\)".*/\1/p'
}

# demo_start <command>...: run it detached and quiet; it lives as long as the sandbox.
demo_start() {
  ("$@" >/dev/null 2>&1 &)
}

# demo_pick_tag: put the id of the first tag in the store into TAG and clear the screen, for a tape
# that continues with the tag `init` issued.
demo_pick_tag() {
  TAG=$(agent-tag list --tags --json | sed -n 's/.*"id": "\(agt2_[0-9a-f_]*\)".*/\1/p' | head -n 1)
  clear
}

# demo_fleet: a second owner whose registry this machine pulled, and six agents: two under the
# owner's tags, one under the other owner's tag, one behind a launcher that is not an agent-tag
# build of the owner, and two that nobody launched.
demo_fleet() {
  local name release docs etl
  for name in gemini opencode goose crush amp kimi; do cp "$DEMO/bin/sample-agent" "$DEMO/bin/$name"; done
  release=$(demo_tag "Platform team" release-bot gemini-cli "release automation")
  docs=$(demo_tag "Platform team" docs-bot opencode "documentation upkeep")

  AGENT_TAG_HOME="$DEMO/other" agent-tag keygen >/dev/null
  etl=$(AGENT_TAG_HOME="$DEMO/other" demo_tag "Data team" etl-agent goose "nightly data import")
  AGENT_TAG_HOME="$DEMO/other" agent-tag publish --to "$DEMO/other-registry" >/dev/null 2>&1
  agent-tag trust "$DEMO"/other/keys/*.pub >/dev/null
  agent-tag pull "$DEMO/other-registry" >/dev/null 2>&1

  demo_start agent-tag run --tag "$release" -- gemini --idle 900s
  demo_start agent-tag run --tag "$docs" -- opencode --idle 900s
  demo_start agent-tag run --tag "$etl" -- goose --idle 900s
  # The same tag id, claimed by a launcher that is not a build of agent-tag that the owner knows.
  cp "$DEMO/bin/agent-tag" "$DEMO/bin/fake-launcher"
  printf '\n' >>"$DEMO/bin/fake-launcher"
  demo_start "$DEMO/bin/fake-launcher" run --tag "$release" -- crush --idle 900s
  demo_start amp --idle 900s
  demo_start kimi --idle 900s
  sleep 2
}

# demo_telemetry: the sample EDR events of examples/03-reconcile.sh in $DEMO/work/process-events.ndjson,
# with the tags they name (one revoked), and $AT, the agent-tag build that their launches name.
demo_telemetry() {
  local ok revoked
  ok=$(demo_tag "Platform team" ci-bot claude-code "release automation")
  revoked=$(demo_tag "Platform team" old-bot claude-code "retired automation")
  agent-tag revoke "$revoked" --reason "agent retired" >/dev/null 2>&1
  sleep 1
  AT="$DEMO/bin/agent-tag"
  sed -e "s/@T@/$(date -u +%Y-%m-%dT%H:%M:%S)/g" -e "s/@TAG_OK@/$ok/g" -e "s/@TAG_REVOKED@/$revoked/g" \
    -e "s/@LAUNCHER_SHA256@/$(sha256sum "$AT" | cut -d' ' -f1)/g" \
    "$DEMO_ROOT/examples/data/process-events.ndjson.tmpl" >"$DEMO/work/process-events.ndjson"
}

case "${DEMO_MODE:-empty}" in
  empty) ;;
  fleet)
    agent-tag keygen >/dev/null
    demo_fleet
    ;;
  telemetry)
    agent-tag keygen >/dev/null
    demo_telemetry
    cd "$DEMO/work" || exit 1
    ;;
  dashboard)
    agent-tag keygen >/dev/null
    demo_fleet
    demo_telemetry
    agent-tag reconcile --input "events:$DEMO/work/process-events.ndjson" --launcher "$AT" \
      --format json >"$DEMO/work/reconcile.json"
    ;;
esac
[ -t 1 ] && clear
:
