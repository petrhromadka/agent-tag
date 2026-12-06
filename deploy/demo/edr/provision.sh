#!/bin/sh
# Step 2, the security team: prepares Elasticsearch the way docs/connectors/elastic.md asks. Index
# templates for the endpoint's events, and three least-privilege identities instead of the
# administrator: a sensor user that may write the events, an API key that may only read the process
# events (the reconcile source) and a user that may only manage the verdict lookup index (the
# reconcile target). The key and the password are written to /state with mode 0600.
set -eu
# shellcheck source=es.sh
. "$(dirname "$0")/es.sh"
umask 077

i=0
until es -m 5 -o /dev/null "$ES_URL/_cluster/health?wait_for_status=yellow&timeout=5s" 2>/dev/null; do
  i=$((i + 1))
  [ "$i" -lt 60 ] || die "Elasticsearch at $ES_URL is not healthy after 2 minutes"
  sleep 2
done
say "elasticsearch: $(es -m 10 "$ES_URL" | tr -d '\n ' | sed -n 's/.*"number":"\([^"]*\)".*/version \1/p')"

put() { # put <path> <body file or JSON text>
  case "$2" in
    @*) es -X PUT -H 'Content-Type: application/json' --data-binary "$2" "$ES_URL$1" >/dev/null ;;
    *) printf '%s' "$2" >"$STATE/body.json"
       es -X PUT -H 'Content-Type: application/json' --data-binary "@$STATE/body.json" "$ES_URL$1" >/dev/null ;;
  esac
}

# A second lab run starts from nothing: no event, no verdict of an earlier run.
for index in logs-endpoint.events.process-lab logs-endpoint.events.network-lab agent-tag-verdicts; do
  es -X DELETE -o /dev/null "$ES_URL/$index" 2>/dev/null || true
done

put /_index_template/agent-tag-lab-process "@$EDR/process-template.json"
put /_index_template/agent-tag-lab-network "@$EDR/network-template.json"
say "elasticsearch: index templates for the process and DNS events"

# The sensor of the endpoint: writes events, reads nothing.
password() { head -c 256 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c 24; }
put /_security/role/lab-sensor '{"indices":[{"names":["logs-endpoint.events.*"],"privileges":["create_index","index"]}]}'
sensor_password=$(password)
put /_security/user/lab-sensor "{\"password\":\"$sensor_password\",\"roles\":[\"lab-sensor\"]}"
printf '%s' "$sensor_password" >"$STATE/es-sensor-password"

# The reconcile source: an API key that reads the process events and nothing else.
es -X POST -H 'Content-Type: application/json' "$ES_URL/_security/api_key" -d '{
  "name": "agent-tag-lab-source",
  "expiration": "1d",
  "role_descriptors": {"agent-tag-source": {"indices": [
    {"names": ["logs-endpoint.events.process-*"], "privileges": ["read", "view_index_metadata"]}]}}}' \
  >"$STATE/api-key.json"
sed -n 's/.*"encoded":"\([^"]*\)".*/\1/p' "$STATE/api-key.json" >"$STATE/es-source-key"
rm -f "$STATE/api-key.json"
test -s "$STATE/es-source-key" || die "Elasticsearch returned no API key"

# The reconcile target: a user that manages the lookup index and nothing else.
put /_security/role/agent-tag-lookup '{"indices":[{"names":["agent-tag-verdicts"],"privileges":["create_index","index","delete","read","view_index_metadata","maintenance"]}]}'
lookup_password=$(password)
put /_security/user/agent-tag-lookup "{\"password\":\"$lookup_password\",\"roles\":[\"agent-tag-lookup\"]}"
printf '%s' "$lookup_password" >"$STATE/es-lookup-password"
rm -f "$STATE/body.json"
say "elasticsearch: sensor user, read-only API key for the source, lookup-index user for the target"
