#!/bin/sh
# Step 1, the owner: creates an owner key and a tag for the agent that the lab will run. The tag id
# and the key id land in /state, where the endpoint and the reconcile step read them.
set -eu
# shellcheck source=es.sh
. "$(dirname "$0")/es.sh"

say "owner: creating an owner key (in $AGENT_TAG_HOME)"
agent-tag keygen | sed -n 's/^  key id: *//p' >"$STATE/key-id"
test -s "$STATE/key-id" || die "keygen printed no key id"

say "owner: issuing a tag for the agent"
agent-tag issue --owner "Demo team" --agent claude --kind claude-code \
  --purpose "agent-tag EDR lab" --ttl 1d --json |
  sed -n 's/.*"id": "\(agt2_[0-9a-f_]*\)".*/\1/p' >"$STATE/tag-id"
test -s "$STATE/tag-id" || die "issue printed no tag id"
say "owner: key $(cat "$STATE/key-id"), tag $(cat "$STATE/tag-id")"
