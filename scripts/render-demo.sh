#!/usr/bin/env bash
# Renders the terminal recordings of the README from the tapes in docs/assets/tapes/ with
# charmbracelet/vhs, and refuses a GIF over 1 MB. The recordings are committed: run this only when a
# command's output changed enough to look different, then look at the three GIFs before you commit.
#
#   scripts/render-demo.sh              # init, top and report
#   scripts/render-demo.sh top          # one of them
#
# Needs a Linux machine with vhs (https://github.com/charmbracelet/vhs; it needs ttyd and ffmpeg on
# PATH, and a Chrome or Chromium that vhs finds), bubblewrap and Go. The tapes run their shell in the
# sandbox of scripts/demo-sandbox.sh: a machine called build-01, an account called alice, no other
# process, nothing writable but /tmp, and nothing left running when a tape ends. No network is used.
# See docs/recordings.md.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

[ "$(uname -s)" = Linux ] || { echo "render-demo: the recordings are made on Linux" >&2; exit 1; }
for tool in vhs ttyd ffmpeg bwrap go; do
  command -v "$tool" >/dev/null || { echo "render-demo: $tool is not on PATH (see the header of this script)" >&2; exit 1; }
done

tapes=("$@")
[ "${#tapes[@]}" -gt 0 ] || tapes=(init top report)

bin="$(mktemp -d)"
trap 'rm -rf "$bin"' EXIT

go build -o "$bin/agent-tag" ./cmd/agent-tag
go build -o "$bin/sample-agent" ./examples/sample-agent
export AGENT_TAG_DEMO_BIN="$bin"

for tape in "${tapes[@]}"; do
  [ -f "docs/assets/tapes/$tape.tape" ] || { echo "render-demo: no tape docs/assets/tapes/$tape.tape" >&2; exit 1; }
  echo "== $tape"
  vhs "docs/assets/tapes/$tape.tape"
  # A terminal has few colours and changes little between frames: fewer frames per second, one small
  # palette and rectangle diffs make the file a fraction of what vhs writes.
  ffmpeg -v error -y -i "docs/assets/$tape.gif" \
    -vf "fps=8,split[a][b];[a]palettegen=max_colors=48:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" \
    "$bin/$tape.gif"
  mv "$bin/$tape.gif" "docs/assets/$tape.gif"
  size="$(wc -c <"docs/assets/$tape.gif")"
  echo "docs/assets/$tape.gif: $size bytes"
  if [ "$size" -ge 1000000 ]; then
    echo "render-demo: docs/assets/$tape.gif is over 1 MB: shorten the tape, lower Framerate or the size" >&2
    exit 1
  fi
done
