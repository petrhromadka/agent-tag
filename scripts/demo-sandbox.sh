#!/usr/bin/env bash
# Runs a shell, or one command, in a throwaway sandbox for the README recordings and the dashboard
# screenshots (docs/demo.md). Inside it the machine is called build-01, the account is alice, the
# only processes are the ones started there, /tmp is empty and everything else is read-only, so a
# recording never shows the machine it was made on, never touches your keys or your launch log, and
# leaves nothing running: the sandbox ends with its first process. No network namespace is made: the
# dashboard listens on 127.0.0.1 like anywhere else.
#
#   AGENT_TAG_DEMO_BIN=<dir with agent-tag and sample-agent> scripts/demo-sandbox.sh fleet
#   AGENT_TAG_DEMO_BIN=... scripts/demo-sandbox.sh dashboard -- agent-tag dashboard --report ...
#
# The first argument is what docs/assets/tapes/session.sh sets up: empty (an account that never ran
# agent-tag), fleet (agents that run under tags), telemetry (sample EDR events and their tags) or
# dashboard (fleet and telemetry, and a reconcile report). Needs bubblewrap (`bwrap`) and Linux.
# scripts/render-demo.sh sets AGENT_TAG_DEMO_BIN.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mode="${1:-empty}"
[ $# -gt 0 ] && shift
[ "${1:-}" = -- ] && shift

command -v bwrap >/dev/null || { echo "demo-sandbox: bubblewrap (bwrap) is not installed" >&2; exit 1; }
bin="${AGENT_TAG_DEMO_BIN:?demo-sandbox: set AGENT_TAG_DEMO_BIN to a directory with agent-tag and sample-agent}"
for f in agent-tag sample-agent; do
  [ -x "$bin/$f" ] || { echo "demo-sandbox: $bin/$f is missing" >&2; exit 1; }
done

# The account of the sandbox: the user id you run as, under another name and home.
printf 'alice:x:%s:%s:Alice:/tmp/agent-tag-demo/home:/bin/bash\n' "$(id -u)" "$(id -g)" >"$bin/passwd"

args=(
  --unshare-pid --unshare-uts --hostname build-01
  --ro-bind / / --dev-bind /dev /dev --proc /proc --tmpfs /tmp
  # The repository and the binaries may live under /tmp, which is empty in the sandbox.
  --ro-bind "$root" "$root" --ro-bind "$bin" "$bin"
  --ro-bind "$bin/passwd" /etc/passwd
  --setenv DEMO_MODE "$mode" --setenv DEMO_ROOT "$root" --setenv AGENT_TAG_DEMO_BIN "$bin"
  --chdir "$root"
)
if [ $# -gt 0 ]; then
  # A command, for a capture that outlives this script (a dashboard to open in a browser): it ends
  # with the command, or when you stop it.
  # shellcheck disable=SC2016
  exec bwrap "${args[@]}" bash -c 'source "$DEMO_ROOT/docs/assets/tapes/session.sh"; exec "$@"' demo-sandbox "$@"
fi
# A shell: it ends with its terminal, which is what a tape needs.
exec bwrap "${args[@]}" --die-with-parent bash --rcfile "$root/docs/assets/tapes/session.sh" -i
