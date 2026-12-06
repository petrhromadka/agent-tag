package elastic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/connector"
	ecs "github.com/petrhromadka/agent-tag/internal/telemetry/elastic"
)

// Defaults of the source.
const (
	// DefaultIndex is the Elastic Defend process data stream.
	DefaultIndex = "logs-endpoint.events.process-*"
	// DefaultSlice is the longest time slice of one query.
	DefaultSlice = time.Hour
	// DefaultPageLimit is the rows a query may return before its slice is
	// split. ES|QL returns at most 10,000 rows by default (the query asks for
	// one more than this, to see that a page is full).
	DefaultPageLimit = 5000
	// maxPageLimit keeps page_limit+1 within the default ES|QL row cap.
	maxPageLimit = 9999
)

// sourceConfig is the configuration of type "elastic".
type sourceConfig struct {
	access
	// Index is the index, data stream or pattern the default query reads
	// (FROM), comma separated for several.
	Index string `json:"index,omitempty"`
	// Query replaces the FROM and WHERE part of the default query.
	Query string `json:"query,omitempty"`
	// Filter says whether the default query keeps only the processes the
	// reconciler needs (launchers, claims, agents and their children), as
	// rules/kql/reconcile-export.kql does; false returns every process start.
	Filter *bool `json:"filter,omitempty"`
	// Slice is the longest time slice of one query, a Go duration.
	Slice string `json:"slice,omitempty"`
	// PageLimit is the rows of a query before its slice is split.
	PageLimit int `json:"page_limit,omitempty"`
}

type source struct {
	c         *client
	query     string // the FROM and WHERE part
	custom    bool   // query is the user's: its columns are the documents
	slice     time.Duration
	pageLimit int
}

// NewSource builds the source of type "elastic".
func NewSource(raw json.RawMessage, env *connector.Env) (connector.Source, error) {
	var cfg sourceConfig
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	s := &source{slice: DefaultSlice, pageLimit: cfg.PageLimit}
	if cfg.Slice != "" {
		d, err := time.ParseDuration(cfg.Slice)
		if err != nil || d < time.Second {
			return nil, fmt.Errorf("%s: slice %q: want a duration of at least 1s, like \"1h\" or \"30m\"", env.Name, cfg.Slice)
		}
		s.slice = d
	}
	if s.pageLimit == 0 {
		s.pageLimit = DefaultPageLimit
	}
	// ES|QL cuts a result at esql.query.result_truncation_max_size (10000 by
	// default) whatever the LIMIT, and says so only in a warning: a larger
	// page could come back cut and look complete, so the query's LIMIT
	// (page_limit+1) must stay within the default cap.
	if s.pageLimit < 1 || s.pageLimit > maxPageLimit {
		return nil, fmt.Errorf("%s: page_limit %d: want 1 to %d (ES|QL returns at most 10000 rows per query by default, and the connector asks for page_limit+1 to see that a page is full)", env.Name, s.pageLimit, maxPageLimit)
	}
	if cfg.Query != "" {
		if cfg.Index != "" || cfg.Filter != nil {
			return nil, fmt.Errorf("%s: query replaces the default query: do not set index or filter with it", env.Name)
		}
		if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(cfg.Query)), "FROM ") {
			return nil, fmt.Errorf("%s: query must start with FROM <index> (the connector adds the window as a filter, then SORT @timestamp and LIMIT; the query must return @timestamp and the fields of the ECS adapter, as columns or as METADATA _source)", env.Name)
		}
		s.query, s.custom = strings.TrimSpace(cfg.Query), true
	} else {
		index := cfg.Index
		if index == "" {
			index = DefaultIndex
		}
		if !indexPattern.MatchString(index) {
			return nil, fmt.Errorf("%s: index %q: want index names or patterns separated by commas", env.Name, index)
		}
		s.query = DefaultQuery(index, catalog.Default(), cfg.Filter == nil || *cfg.Filter)
	}
	var err error
	if s.c, err = cfg.open(env); err != nil {
		return nil, err
	}
	return s, nil
}

var indexPattern = regexp.MustCompile(`^[A-Za-z0-9_.*:+<>{}/-]+(,[A-Za-z0-9_.*:+<>{}/-]+)*$`)

// claimShape is a launch claim on a command line, as in reconcile-export.kql
// ("run", "wrap" or "attach", then --tag or -tag), as a Lucene regular
// expression (anchored, no \s).
const claimShape = `(.* )?(run|wrap|attach) (.* )?-{1,2}tag[ =].*`

// DefaultQuery returns the FROM and WHERE part of the default query. With
// filter it keeps what rules/kql/reconcile-export.kql keeps: launchers and
// catalog agents by process name, interpreters whose command line names an
// agent package, anything whose command line names an agent's shim or has the
// shape of a launch claim, and the processes whose parent is a launcher, an
// agent or has a claim on its command line.
func DefaultQuery(index string, cat *catalog.Catalog, filter bool) string {
	var b strings.Builder
	b.WriteString("FROM " + index + " METADATA _source\n| WHERE event.category : \"process\" AND event.type : \"start\"")
	if !filter {
		return b.String()
	}
	names := map[string]bool{}
	for _, l := range cat.Launchers {
		names[strings.ToLower(l)] = true
	}
	markers := map[string]bool{}
	shims := map[string]bool{}
	for _, a := range cat.Agents {
		for _, n := range a.ProcessNames {
			names[strings.ToLower(n)] = true
		}
		for _, m := range a.CmdlineMarkers {
			markers[strings.ToLower(m)] = true
			markers[strings.ReplaceAll(strings.ToLower(m), "/", `\`)] = true
		}
		for _, s := range a.Shims {
			shims[strings.ToLower(s)] = true
		}
	}
	interps := map[string]bool{}
	for _, i := range cat.Interpreters {
		interps[strings.ToLower(i)] = true
	}
	lower := "TO_LOWER(process.command_line)"
	var terms []string
	terms = append(terms, "TO_LOWER(process.name) IN ("+quoteList(names)+")")
	if len(interps) > 0 && len(markers) > 0 {
		terms = append(terms, "(TO_LOWER(process.name) IN ("+quoteList(interps)+") AND ("+contains(lower, markers)+"))")
	}
	if len(shims) > 0 {
		terms = append(terms, "("+contains(lower, shims)+")")
	}
	terms = append(terms,
		`(CONTAINS(process.command_line, "tag") AND process.command_line RLIKE `+quote(claimShape)+`)`,
		"TO_LOWER(process.parent.name) IN ("+quoteList(names)+")",
		`(CONTAINS(process.parent.command_line, "tag") AND process.parent.command_line RLIKE `+quote(claimShape)+`)`)
	b.WriteString("\n| WHERE " + strings.Join(terms, "\n    OR "))
	return b.String()
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func sorted(set map[string]bool) []string {
	l := make([]string, 0, len(set))
	for k := range set {
		l = append(l, k)
	}
	sort.Strings(l)
	return l
}

func quoteList(set map[string]bool) string {
	var q []string
	for _, k := range sorted(set) {
		q = append(q, quote(k))
	}
	return strings.Join(q, ", ")
}

func contains(expr string, set map[string]bool) string {
	var q []string
	for _, k := range sorted(set) {
		q = append(q, "CONTAINS("+expr+", "+quote(k)+")")
	}
	return strings.Join(q, " OR ")
}

// Pull pulls the window in slices.
func (s *source) Pull(ctx context.Context, w connector.Window, sink connector.Sink) error {
	sl := connector.Slicer{Step: s.slice, Query: s.page}
	return sl.Pull(ctx, w, sink)
}

type esqlResponse struct {
	Columns []struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"columns"`
	Values    [][]any `json:"values"`
	IsPartial bool    `json:"is_partial"`
}

// bound formats a window bound for the range filter. Records have
// millisecond times, so rounding both bounds up keeps the half-open window
// exact: a record at t is in [From, To) if and only if it is in
// [ceil(From), ceil(To)).
func bound(t time.Time) string {
	t = t.UTC()
	if t.Nanosecond()%int(time.Millisecond) != 0 {
		t = t.Truncate(time.Millisecond).Add(time.Millisecond)
	}
	return t.Format("2006-01-02T15:04:05.000Z")
}

// statement is the whole query: the FROM and WHERE part, then the order and
// the row limit; the default query keeps only the _source of each document.
// Fingerprint is the whole query, which the default builds from the agent
// catalog, so a new catalog starts the checkpoint over.
func (s *source) Fingerprint() string { return s.statement() }

func (s *source) statement() string {
	q := s.query + "\n| SORT @timestamp ASC\n| LIMIT " + strconv.Itoa(s.pageLimit+1)
	if !s.custom {
		q += "\n| KEEP _source"
	}
	return q
}

// page reads one slice.
func (s *source) page(ctx context.Context, w connector.Window) (connector.Page, error) {
	body, _ := json.Marshal(map[string]any{
		"query": s.statement(),
		"filter": map[string]any{"range": map[string]any{"@timestamp": map[string]any{
			"gte": bound(w.From), "lt": bound(w.To), "format": "strict_date_optional_time"}}},
	})
	q := url.Values{"drop_null_columns": {"true"}}
	resp, err := s.c.http.Do(ctx, &connector.Request{
		Method: http.MethodPost, URL: s.c.base + "/_query?" + q.Encode(),
		Header: http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}},
		Body:   body, Auth: s.c.auth, Idempotent: true,
	})
	if err != nil {
		err = s.c.explain(err)
		if connector.StatusOf(err) == http.StatusBadRequest && strings.Contains(err.Error(), "nknown ") {
			err = fmt.Errorf("%w (a field the query names is not mapped in the index: check index, or set filter to false, or give your own query)", err)
		}
		return connector.Page{}, fmt.Errorf("%s: ES|QL query for %s: %w", s.c.name, w, err)
	}
	for i, h := range resp.Header.Values("Warning") {
		if i == 5 {
			s.c.env.Log("more ES|QL warnings not shown")
			break
		}
		s.c.env.Log("ES|QL warning (rows may be missing): %s", h)
	}
	dec := json.NewDecoder(bytes.NewReader(resp.Body))
	dec.UseNumber()
	var r esqlResponse
	if err := dec.Decode(&r); err != nil {
		return connector.Page{}, fmt.Errorf("%s: ES|QL query for %s: unreadable response: %w", s.c.name, w, err)
	}
	if r.IsPartial {
		return connector.Page{}, fmt.Errorf("%s: ES|QL query for %s: Elasticsearch returned a partial result (is_partial: shards failed or the query timed out); rows are missing, so the slice is not used", s.c.name, w)
	}
	if len(r.Values) > s.pageLimit {
		return connector.Page{Full: true}, nil
	}
	var ndjson bytes.Buffer
	for _, row := range r.Values {
		doc := make(map[string]any, len(row))
		for i, v := range row { // the documents' own fields first, then named columns over them
			if obj, ok := v.(map[string]any); ok && i < len(r.Columns) && r.Columns[i].Type == "_source" {
				for k, f := range obj {
					doc[k] = f
				}
			}
		}
		for i, v := range row {
			if v != nil && i < len(r.Columns) && r.Columns[i].Type != "_source" {
				doc[r.Columns[i].Name] = v
			}
		}
		line, err := json.Marshal(doc) // keys sorted: the same rows give the same bytes
		if err != nil {
			return connector.Page{}, err
		}
		ndjson.Write(line)
		ndjson.WriteByte('\n')
	}
	var page connector.Page
	if err := ecs.Read(&ndjson, connector.Collect(&page.Events)); err != nil {
		return connector.Page{}, fmt.Errorf("%s: ES|QL query for %s: %w", s.c.name, w, err)
	}
	return page, nil
}
