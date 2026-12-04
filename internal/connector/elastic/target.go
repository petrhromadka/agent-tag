package elastic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/rules"
)

// Defaults of the target.
const (
	// DefaultLookupIndex is the lookup index the LOOKUP JOIN rule of
	// rules/elastic/llm-egress.ndjson reads.
	DefaultLookupIndex = "agent-tag-verdicts"
	// DefaultBulkSize is the documents of one _bulk request.
	DefaultBulkSize = 5000
)

// lookupConfig is the configuration of type "elastic-lookup".
type lookupConfig struct {
	access
	// Index is the lookup index.
	Index string `json:"index,omitempty"`
	// BulkSize is the documents of one _bulk request.
	BulkSize int `json:"bulk_size,omitempty"`
}

type lookup struct {
	c     *client
	index string
	bulk  int
}

var lookupName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)

// NewLookupTarget builds the target of type "elastic-lookup".
func NewLookupTarget(raw json.RawMessage, env *connector.Env) (connector.Target, error) {
	var cfg lookupConfig
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	t := &lookup{index: cfg.Index, bulk: cfg.BulkSize}
	if t.index == "" {
		t.index = DefaultLookupIndex
	}
	if !lookupName.MatchString(t.index) {
		return nil, fmt.Errorf("%s: index %q: want one lower case index name (a lookup index is one index, no pattern)", env.Name, t.index)
	}
	if t.bulk == 0 {
		t.bulk = DefaultBulkSize
	}
	if t.bulk < 1 || t.bulk > 100_000 {
		return nil, fmt.Errorf("%s: bulk_size %d: want 1 to 100000", env.Name, t.bulk)
	}
	var err error
	if t.c, err = cfg.access.open(env); err != nil {
		return nil, err
	}
	return t, nil
}

// docID derives the document id of a process, so a process that is in two
// runs is one document, overwritten by the later run.
func docID(device string, pid, start string) string {
	sum := sha256.Sum256([]byte(device + "\x00" + pid + "\x00" + start))
	return hex.EncodeToString(sum[:16])
}

// document is one row of lookup.csv as a document of the lookup index; empty
// fields are left out, so they are null for ES|QL.
func document(header, row []string, runID string) (id string, doc map[string]any, err error) {
	col := map[string]string{}
	for i, h := range header {
		if i < len(row) {
			col[h] = row[i]
		}
	}
	pid, err := strconv.ParseInt(col["pid"], 10, 64)
	if err != nil || col["device"] == "" {
		return "", nil, fmt.Errorf("row %q: no device or pid", strings.Join(row, ","))
	}
	doc = map[string]any{"host.name": col["device"], "process.pid": pid, "run_id": runID, "mine": col["mine"] == "true"}
	for _, f := range [][2]string{{"start", "verdict_start"}, {"verdict", "verdict"}, {"reason", "verdict_reason"},
		{"tag_id", "tag_id"}, {"owner", "owner"}, {"agent", "agent"}, {"purpose", "purpose"}} {
		if v := col[f[0]]; v != "" {
			doc[f[1]] = v
		}
	}
	return docID(col["device"], col["pid"], col["start"]), doc, nil
}

// Push replaces the content of the lookup index with the run's rows.
func (t *lookup) Push(ctx context.Context, v *connector.Verdicts) error {
	rows, err := csv.NewReader(bytes.NewReader(v.CSV)).ReadAll()
	if err != nil || len(rows) == 0 {
		return fmt.Errorf("%s: the verdicts are not a lookup.csv: %v", t.c.name, err)
	}
	header, rows := rows[0], rows[1:]
	if err := t.ensureIndex(ctx); err != nil {
		return err
	}
	failed, total, first := 0, 0, ""
	for from := 0; from < len(rows); from += t.bulk {
		end := min(from+t.bulk, len(rows))
		var body bytes.Buffer
		for _, row := range rows[from:end] {
			id, doc, err := document(header, row, v.RunID)
			if err != nil {
				return fmt.Errorf("%s: %w", t.c.name, err)
			}
			action, _ := json.Marshal(map[string]any{"index": map[string]any{"_id": id}})
			src, _ := json.Marshal(doc)
			body.Write(action)
			body.WriteByte('\n')
			body.Write(src)
			body.WriteByte('\n')
		}
		f, why, err := t.bulkRequest(ctx, body.Bytes(), end-from)
		if err != nil {
			return err
		}
		total += end - from
		failed += f
		if first == "" {
			first = why
		}
	}
	if failed > 0 {
		return fmt.Errorf("%s: _bulk into %s: %d of %d rows were not indexed (first reason: %s); the rows of earlier runs were kept, so the lookup holds a mix of runs until the next successful run",
			t.c.name, t.index, failed, total, first)
	}
	if _, err := t.do(ctx, http.MethodPost, "/"+t.index+"/_refresh", nil, "refresh "+t.index); err != nil {
		return err
	}
	removed, err := t.removeOtherRuns(ctx, v.RunID)
	if err != nil {
		return err
	}
	t.c.env.Log("%s: %d verdicts indexed, %d rows of earlier runs removed", t.index, total, removed)
	return nil
}

func (t *lookup) do(ctx context.Context, method, path string, body []byte, what string, ok ...int) (*connector.Response, error) {
	h := http.Header{"Accept": {"application/json"}}
	if body != nil {
		h.Set("Content-Type", "application/json")
	}
	resp, err := t.c.http.Do(ctx, &connector.Request{Method: method, URL: t.c.base + path, Header: h, Body: body, Auth: t.c.auth, OK: ok, Idempotent: true})
	if err != nil {
		return nil, fmt.Errorf("%s: %s: %w", t.c.name, what, t.c.explain(err))
	}
	return resp, nil
}

// ensureIndex creates the lookup index from rules/elastic/verdicts-index.json
// when it does not exist.
func (t *lookup) ensureIndex(ctx context.Context) error {
	resp, err := t.do(ctx, http.MethodGet, "/"+t.index+"?filter_path=*.settings.index.mode", nil, "look for index "+t.index, 200, 404)
	if err != nil {
		return err
	}
	if resp.Status == 200 {
		var got map[string]struct {
			Settings struct {
				Index struct {
					Mode string `json:"mode"`
				} `json:"index"`
			} `json:"settings"`
		}
		if json.Unmarshal(resp.Body, &got) == nil {
			for name, idx := range got {
				if idx.Settings.Index.Mode != "lookup" {
					return fmt.Errorf("%s: index %s exists but is not a lookup index (index.mode %q): LOOKUP JOIN cannot use it; delete it and let the connector create it, or choose another index", t.c.name, name, idx.Settings.Index.Mode)
				}
			}
		}
		return nil
	}
	if _, err := t.do(ctx, http.MethodPut, "/"+t.index, rules.File("elastic/verdicts-index.json"), "create index "+t.index); err != nil {
		return err
	}
	t.c.env.Log("created lookup index %s", t.index)
	return nil
}

// bulkRequest sends one _bulk request and counts the items that failed.
func (t *lookup) bulkRequest(ctx context.Context, body []byte, n int) (failed int, first string, err error) {
	resp, err := t.c.http.Do(ctx, &connector.Request{
		Method: http.MethodPost, URL: t.c.base + "/" + t.index + "/_bulk",
		Header: http.Header{"Content-Type": {"application/x-ndjson"}, "Accept": {"application/json"}},
		Body:   body, Auth: t.c.auth,
		Idempotent: true, // the _id is fixed: sending a document again overwrites it
	})
	if err != nil {
		return 0, "", fmt.Errorf("%s: _bulk into %s: %w", t.c.name, t.index, t.c.explain(err))
	}
	var r struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Status int `json:"status"`
			Error  *struct {
				Type   string `json:"type"`
				Reason string `json:"reason"`
			} `json:"error"`
		} `json:"items"`
	}
	if err := json.Unmarshal(resp.Body, &r); err != nil {
		return 0, "", fmt.Errorf("%s: _bulk into %s: unreadable response: %v", t.c.name, t.index, err)
	}
	if len(r.Items) != n {
		return 0, "", fmt.Errorf("%s: _bulk into %s: %d items answered for %d documents", t.c.name, t.index, len(r.Items), n)
	}
	for _, item := range r.Items {
		for _, res := range item {
			if res.Error != nil || res.Status >= 300 {
				failed++
				if first == "" {
					first = "HTTP " + strconv.Itoa(res.Status)
					if res.Error != nil {
						first = res.Error.Type + ": " + res.Error.Reason
					}
					first = t.c.env.Redactor.Redact(first)
				}
			}
		}
	}
	if failed == 0 && r.Errors {
		return 0, "", fmt.Errorf("%s: _bulk into %s: the response says errors but no item failed", t.c.name, t.index)
	}
	return failed, first, nil
}

// removeOtherRuns deletes the documents that are not of this run and returns
// how many it deleted.
func (t *lookup) removeOtherRuns(ctx context.Context, runID string) (int, error) {
	body, _ := json.Marshal(map[string]any{"query": map[string]any{"bool": map[string]any{
		"must_not": map[string]any{"term": map[string]any{"run_id": runID}}}}})
	q := url.Values{"conflicts": {"proceed"}, "refresh": {"true"}}
	resp, err := t.do(ctx, http.MethodPost, "/"+t.index+"/_delete_by_query?"+q.Encode(), body, "remove the rows of other runs from "+t.index)
	if err != nil {
		return 0, err
	}
	var r struct {
		Deleted          int               `json:"deleted"`
		VersionConflicts int               `json:"version_conflicts"`
		Failures         []json.RawMessage `json:"failures"`
		TimedOut         bool              `json:"timed_out"`
	}
	if err := json.Unmarshal(resp.Body, &r); err != nil {
		return 0, fmt.Errorf("%s: remove old rows: unreadable response: %v", t.c.name, err)
	}
	if len(r.Failures) > 0 || r.TimedOut {
		reason := "timed out"
		if len(r.Failures) > 0 {
			reason = t.c.env.Redactor.Redact(string(r.Failures[0]))
		}
		return r.Deleted, fmt.Errorf("%s: remove the rows of other runs from %s: %d failures, timed out %v (first: %s); the lookup holds a mix of runs", t.c.name, t.index, len(r.Failures), r.TimedOut, reason)
	}
	return r.Deleted, nil
}
