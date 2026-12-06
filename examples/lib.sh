# shellcheck shell=sh
# Shared by the example scripts. Source it from a script, do not run it:
#
#   . "$(dirname "$0")/lib.sh"
#
# What it does for you:
#   - makes a scratch directory and removes it (and every process a script started with `background`)
#     when the script ends; set AGENT_TAG_EXAMPLE_KEEP=1 to keep the directory and read what the
#     script wrote;
#   - points AGENT_TAG_HOME, AGENT_TAG_MARKER_DIR and AGENT_TAG_LAUNCH_LOG into it, so no example
#     touches your own keys, tags, markers or launch log, and HOME and XDG_CONFIG_HOME too (after
#     the builds), so that none reads or writes the configuration of your agents; the script runs in
#     the scratch directory, where a project of its own can be made;
#   - builds agent-tag and the two helpers (examples/fake-model-api and examples/sample-agent) into
#     it with the Go toolchain and puts them first on PATH. Set AGENT_TAG_BIN to the path of a built
#     agent-tag to use that one instead of building it.
#
# POSIX sh: Linux and macOS (on Windows, use WSL).

set -eu

EXAMPLES=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$EXAMPLES")
WORK=$(mktemp -d "${TMPDIR:-/tmp}/agent-tag-example.XXXXXX")
BIN=$WORK/bin
PIDS=
mkdir -p "$BIN"

cleanup() {
  status=$?
  trap - EXIT
  for pid in $PIDS; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in $PIDS; do
    wait "$pid" 2>/dev/null || true
  done
  if [ "${AGENT_TAG_EXAMPLE_KEEP:-}" = 1 ]; then
    echo "kept: $WORK" >&2
  else
    rm -rf "$WORK"
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

export AGENT_TAG_HOME="$WORK/home"
export AGENT_TAG_MARKER_DIR="$WORK/active"
export AGENT_TAG_LAUNCH_LOG="$WORK/launches.jsonl"
export PATH="$BIN:$PATH"
# Colour only makes a transcript harder to compare; the commands stay the same without it.
export NO_COLOR=1

die() {
  echo "example: $*" >&2
  exit 1
}

build() { # build <name> <package directory under the repository>
  command -v go >/dev/null 2>&1 || die "the Go toolchain is needed to build $1 (https://go.dev/dl/)"
  (cd "$ROOT" && go build -o "$BIN/$1" "./$2") || die "go build $2 failed"
}

if [ -n "${AGENT_TAG_BIN:-}" ]; then
  [ -x "$AGENT_TAG_BIN" ] || die "AGENT_TAG_BIN=$AGENT_TAG_BIN is not an executable file"
  cp "$AGENT_TAG_BIN" "$BIN/agent-tag"
else
  build agent-tag cmd/agent-tag
fi
build sample-agent examples/sample-agent
build fake-model-api examples/fake-model-api

# From here on the agent's own configuration (~/.claude, ~/.codex, ~/.cursor, the user config
# directory) is a scratch directory too: a command that reads it ('inventory', 'scan --inventory',
# the config note of 'run') sees the same machine on every run and never reads yours, and one that
# writes it ('integrate --write') cannot touch it. The builds above ran with the real HOME, which
# the Go toolchain needs for its caches.
export HOME="$WORK/user"
export XDG_CONFIG_HOME="$HOME/.config"
mkdir -p "$HOME"
# The project of a session is the working directory, and the agent's project files (.claude/,
# .mcp.json, AGENTS.md) are read from it: a scratch directory keeps a checkout's own out of it.
cd "$WORK"

# title <text>: a heading in the transcript.
title() {
  printf '\n== %s\n' "$*"
}

# quote_args <arg>...: the arguments as a shell would need them typed.
quote_args() {
  out=
  for a in "$@"; do
    case $a in
      '' | *[!A-Za-z0-9_@%+=:,./-]*) a="'$a'" ;;
    esac
    out="$out $a"
  done
  printf '%s' "${out# }"
}

# show <command>...: print the command as typed, then run it.
show() {
  printf '$ %s\n' "$(quote_args "$@")"
  "$@"
}

# show_fails <command>...: like show, for a command that is supposed to fail; the script stops if
# it succeeds.
show_fails() {
  printf '$ %s\n' "$(quote_args "$@")"
  if "$@"; then
    die "that command was expected to fail and succeeded"
  else
    printf '(exit %s, as expected)\n' "$?"
  fi
}

# issue_tag <agent> <kind> <purpose> [issue flag]...: issue a one day tag of owner "Platform team",
# print the command and the tag id it printed, and set TAG_ID. The signed token that `issue` writes
# to standard output is not shown: it is a replayable credential.
issue_tag() {
  agent=$1 kind=$2 purpose=$3
  shift 3
  printf '$ %s\n' "$(quote_args agent-tag issue --owner "Platform team" --agent "$agent" --kind "$kind" --purpose "$purpose" --ttl 1d "$@")"
  line=$(agent-tag issue --owner "Platform team" --agent "$agent" --kind "$kind" --purpose "$purpose" --ttl 1d "$@" 2>&1 >/dev/null)
  echo "$line"
  TAG_ID=$(echo "$line" | sed -n 's/^issued \(agt2_[0-9a-f_]*\).*/\1/p')
  [ -n "$TAG_ID" ] || die "no tag id in: $line"
}

# background <command>...: start a command in the background, remember it for cleanup and set BGPID.
background() {
  "$@" &
  BGPID=$!
  PIDS="$PIDS $BGPID"
}

# wait_until <seconds> <command>...: run the command every 100 ms until it succeeds.
wait_until() {
  tries=$(($1 * 10))
  shift
  while [ "$tries" -gt 0 ]; do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
    tries=$((tries - 1))
  done
  return 1
}

# stand_in <name>: a file called <name> (claude, codex) that stays alive like the agent does, so
# that `agent-tag scan` finds it by its name. It is the sample agent, copied.
stand_in() {
  cp "$BIN/sample-agent" "$BIN/$1"
}

# sha256_of <file>
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}
