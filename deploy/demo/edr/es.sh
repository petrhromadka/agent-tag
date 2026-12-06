# shellcheck shell=sh
# Shared by the EDR lab scripts (deploy/demo/compose.edr.yaml). Source it, do not run it.
#
#   ES_URL            Elasticsearch, plain http on loopback (the lab shares its network namespace)
#   ELASTIC_PASSWORD  the password of the built-in "elastic" user (compose.edr.yaml sets it)
#   STATE             where the lab keeps what it creates (default /state)
#   EDR               where the lab scripts and fixtures are (default /edr)

ES_URL=${ES_URL:-http://127.0.0.1:9200}
STATE=${STATE:-/state}
EDR=${EDR:-/edr}
export ES_URL STATE EDR

say() { printf '%s\n' "$*"; }

die() {
  printf 'edr lab: %s\n' "$*" >&2
  exit 1
}

# es_as <user> <password> <curl arguments>: one request to Elasticsearch as that user. The
# credentials go to curl on its standard input (a curl config), not on a command line.
es_as() {
  _user=$1
  _pass=$2
  shift 2
  printf 'user = "%s:%s"\n' "$_user" "$_pass" | curl -sS --fail-with-body -K - "$@"
}

# es <curl arguments>: a request as the administrator.
es() {
  es_as elastic "${ELASTIC_PASSWORD:?ELASTIC_PASSWORD is not set}" "$@"
}

# esql <format> <query>: runs an ES|QL query as the administrator and prints the result (format
# txt: a table for people; csv: one line per row, for the checks).
esql() {
  _format=$1
  _query=$2
  printf '%s' "$_query" | jq -Rs '{query: .}' >"$STATE/esql-query.json"
  es -X POST -H 'Content-Type: application/json' --data-binary "@$STATE/esql-query.json" \
    "$ES_URL/_query?format=$_format"
}
