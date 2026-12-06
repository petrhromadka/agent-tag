#!/bin/sh
# Step 3, the sample endpoint: runs three agents for real, writes what an EDR sensor would record
# about them as ECS process events (Elastic Defend's fields) and ships them to Elasticsearch.
#
#   tagged    agent-tag run --tag <id> -- claude      the genuine launcher, the tag's owner's build
#   impostor  <fake launcher> run --tag <id> -- claude the same tag id on the command line, copied
#                                                     from the tagged agent, and a launcher that is
#                                                     not agent-tag (it does not check anything)
#   untagged  codex                                   an agent that nobody launched
#
# The sensor is this script, not an EDR: it reads /proc, the way an EDR reads the kernel's process
# events, for the facts that a process cannot forge about itself (image path and hash, parent,
# command line, account, start time). It also writes one DNS event per agent, for the model API
# host the agent would use: no name is ever resolved and nothing leaves the container.
set -eu
# shellcheck source=es.sh
. "$(dirname "$0")/es.sh"

HOST=${LAB_HOST:-endpoint-1}
WORK=$STATE/endpoint
IDLE=${LAB_IDLE:-300s}
rm -rf "$WORK"
mkdir -p "$WORK"
TAG=$(cat "$STATE/tag-id")
UID_=$(id -u)
# The lab's user has no entry in /etc/passwd; busybox `id -un` then prints the number and fails.
if ! UNAME=$(id -un 2>/dev/null) || [ "$UNAME" = "$UID_" ]; then
  UNAME=lab
fi
BTIME=$(awk '/^btime/ { print $2 }' /proc/stat)

jstr() { sed 's/\\/\\\\/g; s/"/\\"/g'; }

# start_of <pid>: the start time of a process, from the kernel's clock ticks since boot (100 per
# second on Linux), as an RFC 3339 UTC time with milliseconds, and its epoch second.
start_of() {
  ticks=$(sed 's/^.*) //' "/proc/$1/stat" | cut -d' ' -f20)
  epoch=$((BTIME + ticks / 100))
  printf '%s.%03dZ %s\n' "$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%S)" $((ticks % 100 * 10)) "$epoch"
}

# fields <pid> <prefix>: the process fields of <pid> as JSON members whose keys start with <prefix>.
fields() {
  p=$1
  pre=$2
  info=$(start_of "$p")
  start=${info% *}
  epoch=${info#* }
  exe=$(readlink "/proc/$p/exe" 2>/dev/null || true)
  cmd=$(tr '\0' ' ' <"/proc/$p/cmdline" | sed 's/ *$//' | jstr)
  sha256=$(sha256sum "/proc/$p/exe" 2>/dev/null | cut -d' ' -f1 || true)
  sha1=$(sha1sum "/proc/$p/exe" 2>/dev/null | cut -d' ' -f1 || true)
  printf '"%spid":%s,"%sentity_id":"%s-%s-%s","%sstart":"%s","%sexecutable":"%s","%sname":"%s","%scommand_line":"%s","%shash.sha256":"%s","%shash.sha1":"%s"' \
    "$pre" "$p" "$pre" "$HOST" "$p" "$epoch" "$pre" "$start" "$pre" "$exe" "$pre" "${exe##*/}" \
    "$pre" "$cmd" "$pre" "$sha256" "$pre" "$sha1"
}

# snapshot <file>: "pid ppid" for every process.
snapshot() {
  for d in /proc/[0-9]*; do
    sed -n 's/^\([0-9]*\) (.*) [A-Za-z] \([0-9]*\) .*/\1 \2/p' "$d/stat" 2>/dev/null || true
  done >"$1"
}

# subtree <snapshot> <pid>: the process and all its descendants, oldest first.
subtree() {
  awk -v root="$2" '
    BEGIN { keep[root] = 1 }
    { pid[NR] = $1; ppid[NR] = $2 }
    END {
      do {
        changed = 0
        for (i = 1; i <= NR; i++)
          if (!(pid[i] in keep) && (ppid[i] in keep)) { keep[pid[i]] = 1; changed = 1 }
      } while (changed)
      for (k in keep) print k
    }' "$1" | sort -n
}

# emit <pid> <role>: the process start event of <pid> and, for an agent, its DNS event.
emit() {
  p=$1
  role=$2
  ppid=$(sed 's/^.*) //' "/proc/$p/stat" | cut -d' ' -f2)
  info=$(start_of "$p")
  start=${info% *}
  printf '{"@timestamp":"%s","event.category":["process"],"event.type":["start"],"event.action":"exec","host.name":"%s","labels.lab_role":"%s","process.user.id":"%s","process.user.name":"%s",%s' \
    "$start" "$HOST" "$role" "$UID_" "$UNAME" "$(fields "$p" process.)" >>"$WORK/process.ndjson"
  if [ -r "/proc/$ppid/stat" ]; then
    printf ',%s' "$(fields "$ppid" process.parent.)" >>"$WORK/process.ndjson"
  fi
  printf '}\n' >>"$WORK/process.ndjson"

  exe=$(readlink "/proc/$p/exe" 2>/dev/null || true)
  case "${exe##*/}" in
    claude) dns=api.anthropic.com ;;
    codex) dns=api.openai.com ;;
    *) return 0 ;;
  esac
  now=$(date -u +%Y-%m-%dT%H:%M:%S.000Z)
  printf '{"@timestamp":"%s","event.category":"network","event.action":"lookup_requested","host.name":"%s","user.name":"%s","process.pid":%s,"process.name":"%s","process.executable":"%s","dns.question.name":"%s","labels.lab_role":"%s"}\n' \
    "$now" "$HOST" "$UNAME" "$p" "${exe##*/}" "$exe" "$dns" "$role" >>"$WORK/network.ndjson"
}

# ---------------------------------------------------------------------------------------------
say "endpoint: starting three agents"
agent-tag run --tag "$TAG" -- claude --idle "$IDLE" >"$WORK/tagged.out" 2>&1 &
TAGGED=$!
"$EDR/impostor/agent-tag" run --tag "$TAG" -- claude --idle "$IDLE" >"$WORK/impostor.out" 2>&1 &
IMPOSTOR=$!
codex --idle "$IDLE" >"$WORK/untagged.out" 2>&1 &
UNTAGGED=$!
stop() {
  kill "$TAGGED" "$IMPOSTOR" "$UNTAGGED" 2>/dev/null || true
  for pid in $(cat "$WORK/pids" 2>/dev/null || true); do kill "$pid" 2>/dev/null || true; done
}
trap stop EXIT

# Wait until every agent runs: the launcher has started its child, which has an image of its own.
ready=0
for _ in $(seq 1 30); do
  snapshot "$WORK/snapshot"
  n=0
  for root in $TAGGED $IMPOSTOR $UNTAGGED; do
    for pid in $(subtree "$WORK/snapshot" "$root"); do
      case "$(readlink "/proc/$pid/exe" 2>/dev/null || true)" in */claude | */codex) n=$((n + 1)) ;; esac
    done
  done
  if [ "$n" -ge 3 ]; then
    ready=1
    break
  fi
  sleep 1
done
[ "$ready" = 1 ] || die "the agents did not start: $(cat "$WORK"/*.out)"

: >"$WORK/process.ndjson"
: >"$WORK/network.ndjson"
: >"$WORK/pids"
for entry in "tagged $TAGGED" "impostor $IMPOSTOR" "untagged $UNTAGGED"; do
  role=${entry% *}
  root=${entry#* }
  for pid in $(subtree "$WORK/snapshot" "$root"); do
    echo "$pid" >>"$WORK/pids"
    emit "$pid" "$role"
  done
done
say "endpoint: what the sensor recorded for the agents (the launch of each, as an EDR sees it):"
jq -r '[.["labels.lab_role"], .["process.pid"], .["process.hash.sha256"][0:12], .["process.executable"], .["process.command_line"]] | @tsv' "$WORK/process.ndjson" |
  awk -F'\t' '{ printf "  %-9s pid %-6s sha256 %s  %s\n    $ %s\n", $1, $2, $3, $4, $5 }'

# Ship the events like a sensor does: one _bulk request per data stream, as the sensor's own user.
ship() { # ship <index> <file>
  sed 's/^/{"index":{}}\n/' "$2" >"$2.bulk"
  es_as lab-sensor "$(cat "$STATE/es-sensor-password")" -X POST -H 'Content-Type: application/x-ndjson' \
    --data-binary "@$2.bulk" "$ES_URL/$1/_bulk?refresh=wait_for" >"$2.response"
  grep -q '"errors":false' "$2.response" || die "Elasticsearch refused events for $1: $(cat "$2.response")"
}
ship logs-endpoint.events.process-lab "$WORK/process.ndjson"
ship logs-endpoint.events.network-lab "$WORK/network.ndjson"
say "endpoint: shipped $(wc -l <"$WORK/process.ndjson" | tr -d ' ') process events and $(wc -l <"$WORK/network.ndjson" | tr -d ' ') DNS events to Elasticsearch"
