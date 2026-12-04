// Package elastic connects 'agent-tag reconcile' to Elasticsearch: a source
// that pulls process start events with ES|QL, and a target that replaces the
// content of a lookup index with the verdicts of a run.
//
// # Source (type "elastic")
//
// POST /_query runs an ES|QL query over the process data stream of Elastic
// Defend (default index pattern logs-endpoint.events.process-*; Winlogbeat,
// Auditbeat and any other ECS process source work with an index option and
// the filter switched off). The time window [From, To) is the request's
// "filter" (a Query DSL range on @timestamp), so it applies to the source
// documents whatever the query does. The default query keeps process start
// events (event.category process, event.type start) that rules/kql/
// reconcile-export.kql would export: launchers, command lines in the shape of
// a launch claim, catalog agents (by process name, by interpreter and package
// marker, by shim) and the processes they start, and returns the _source of
// each document (FROM ... METADATA _source | KEEP _source), so the fields the
// ECS adapter (internal/telemetry/elastic) reads need no list that an index
// without one of them would fail on (ES|QL fails a KEEP of a name or pattern
// that matches nothing). Rows come back as
// {"columns":[{name,type}],"values":[[...]]}; each row becomes a document with
// dotted keys and goes through the adapter, so the field mapping stays in one
// place.
//
// ES|QL has no pagination and returns at most 10,000 rows per query (the
// cluster settings esql.query.result_truncation_default_size and
// _max_size), however large the LIMIT. A query asks for page_limit + 1 rows;
// a full page splits the time slice in halves (connector.Slicer) until each
// half fits. The response is checked for is_partial (a partial result is an
// error, not a smaller fleet) and Warning headers are logged: ES|QL answers a
// multi-valued field compared with "==" as null and filters the row out,
// with only a warning, which is why the default query uses the match
// operator (:) on event.category and event.type.
//
// Authentication is an API key (header "Authorization: ApiKey <key>", the
// base64 "encoded" value Elasticsearch returns) or basic authentication. An
// API key cannot be refreshed: a 401 is reported as an expired, revoked or
// invalid key and the run stops.
//
// # Target (type "elastic-lookup")
//
// Replaces the documents of the lookup index (default agent-tag-verdicts,
// index.mode lookup, the file rules/elastic/verdicts-index.json) with one
// document per process of the run, for LOOKUP JOIN in ES|QL rules
// (rules/elastic/llm-egress.ndjson). Steps: create the index when it is
// missing (GET /<index>, PUT /<index>), index every row with _bulk (the _id
// is derived from device, pid and start; every document carries the run id),
// refresh, and delete the documents of other runs with _delete_by_query. A
// _bulk response with "errors": true is a partial failure: the error says how
// many items failed and why, and the old rows are kept.
//
// # What it does not do
//
// It does not page with async queries or point in time (ES|QL has no
// cursor), does not use Elastic Cloud IDs (give the Elasticsearch endpoint
// URL), and does not read other indices than the ones named. A custom query
// is the caller's: the connector only adds the window, SORT and LIMIT.
//
// Contract-tested against documented response shapes and integration-tested
// against a single-node Elasticsearch 9.5.7 (scripts/validate-elastic.sh); not
// live-tested against a production deployment.
//
// Sources, read on 2026-12-04:
//   - ES|QL query API (POST /_query: query, filter, params, columnar, format;
//     drop_null_columns; is_partial): https://www.elastic.co/docs/reference/query-languages/esql/esql-rest
//   - ES|QL limitations (1,000 rows by default, 10,000 at most, settings):
//     https://www.elastic.co/docs/reference/query-languages/esql/limitations
//   - ES|QL LOOKUP JOIN (lookup index mode, join on a field list):
//     https://www.elastic.co/docs/reference/query-languages/esql/commands/lookup-join
//   - ES|QL unmapped fields (a query fails on a field no index maps):
//     https://www.elastic.co/docs/reference/query-languages/esql/esql-unmapped-fields
//   - Bulk API (items with status and error), Delete by query, Create API key
//     (privileges, restrictions): https://www.elastic.co/docs/api/doc/elasticsearch/
//   - Elastic Stack 9.5.7 (security fix of 2026-11-23, newest self-managed 9.x
//     read): https://discuss.elastic.co/t/elasticsearch-8-19-26-9-4-10-9-5-7-security-update-esa-2026-r2xp-mvhw/391846
package elastic

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/connector"
)

// Connector types.
const (
	Type       = "elastic"
	LookupType = "elastic-lookup"
)

// access is what the source and the target share: where Elasticsearch is and
// how to authenticate.
type access struct {
	URL      string              `json:"url"`
	APIKey   connector.SecretRef `json:"api_key,omitempty"`
	Username string              `json:"username,omitempty"`
	Password connector.SecretRef `json:"password,omitempty"`
	TLS      connector.TLS       `json:"tls,omitempty"`
}

// client is a configured HTTP access to one Elasticsearch.
type client struct {
	name string
	base string
	http *connector.Client
	auth connector.Auth
	// basic reports basic authentication, for the 401 message.
	basic bool
	env   *connector.Env
}

func (a access) open(env *connector.Env) (*client, error) {
	if a.URL == "" {
		return nil, fmt.Errorf("%s: url: the Elasticsearch endpoint, e.g. https://es.example.com:9200", env.Name)
	}
	u, err := url.Parse(a.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("%s: url: want http(s)://host[:port], got %q", env.Name, connector.SafeURL(a.URL))
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%s: url: no credentials, query or fragment in the URL; use api_key or username and password", env.Name)
	}
	if u.Scheme == "http" && !loopback(u.Hostname()) {
		return nil, fmt.Errorf("%s: url: refusing to send credentials over plain http to %s; use https (tls.ca_file for a private CA)", env.Name, u.Host)
	}
	c := &client{name: env.Name, base: strings.TrimRight(u.String(), "/"), env: env}
	switch {
	case a.APIKey != "" && (a.Username != "" || a.Password != ""):
		return nil, fmt.Errorf("%s: give api_key or username and password, not both", env.Name)
	case a.APIKey != "":
		key, err := env.Secret(a.APIKey, "api_key")
		if err != nil {
			return nil, err
		}
		c.auth = connector.HeaderAuth{Name: "Authorization", Prefix: "ApiKey ", Value: key}
	case a.Username != "" && a.Password != "":
		pw, err := env.Secret(a.Password, "password")
		if err != nil {
			return nil, err
		}
		env.Redactor.AddBasic(a.Username, pw.Reveal())
		c.auth, c.basic = connector.Basic{User: a.Username, Password: pw}, true
	default:
		return nil, fmt.Errorf("%s: no credentials: set api_key, or username and password (secrets as env:NAME or file:PATH)", env.Name)
	}
	if c.http, err = env.Client(a.TLS); err != nil {
		return nil, err
	}
	return c, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// unauthorized turns a 401 into advice; other errors pass through.
func (c *client) explain(err error) error {
	if connector.StatusOf(err) != 401 {
		return err
	}
	if c.basic {
		return fmt.Errorf("%s: Elasticsearch rejected the username or password (HTTP 401): check username and the secret behind password: %w", c.name, err)
	}
	return fmt.Errorf("%s: Elasticsearch rejected the API key (HTTP 401): it is expired, revoked, invalidated or not the \"encoded\" value of the Create API key response. An API key cannot be refreshed: create a new key (POST /_security/api_key) and update the secret behind api_key: %w", c.name, err)
}
