// Package falcon connects 'agent-tag reconcile' to CrowdStrike Falcon: a
// source that pulls ProcessRollup2 and SyntheticProcessRollup2 events with a
// query job of Falcon Next-Gen SIEM (or of a standalone Falcon LogScale
// cluster), and a target that uploads the reconcile verdicts as a lookup file
// the Falcon detection queries read with match().
//
// # Source, type "falcon"
//
// The query is the LogScale export query of rules/crowdstrike/reconcile-export.txt
// (Option 1, without its example ComputerName filter, or a host_filter of the
// configuration, or a query of your own), run over the window as a query job:
//
//	POST   <base>/humio/api/v1/repositories/<repo>/queryjobs      {"queryString":..., "start":<ms>, "end":<ms>, "isLive":false}
//	GET    <base>/humio/api/v1/repositories/<repo>/queryjobs/<id>  until "done":true; {"done":..,"events":[..],"metaData":{"pollAfter":..}}
//	DELETE <base>/humio/api/v1/repositories/<repo>/queryjobs/<id>
//
// <base> is the CrowdStrike cloud (https://api.crowdstrike.com, api.us-2,
// api.eu-1, api.laggar.gcw), signed in with an OAuth 2.0 client credentials
// token from <base>/oauth2/token (scopes NGSIEM: READ for the poll, NGSIEM:
// WRITE for the create and the delete), or a LogScale cluster, where the path
// has no /humio prefix and the credential is an API token sent as a Bearer
// token. The window [From, To) is the job's start and end in epoch
// milliseconds, matched against @timestamp. The events of the job are written
// as NDJSON and read by internal/telemetry/falcon, which owns the field
// mapping.
//
// A query job returns what the query yields up to a row limit (a filter query
// without an aggregate gets tail(200) added by LogScale), so the connector
// ends the query with head(limit=page_limit), which returns the oldest events
// first. A job that returns page_limit events is taken for truncated: its
// slice is halved and queried again, until every slice fits. page_limit must
// not exceed what the cluster returns for one query (QueryResultRowCountLimit
// and StateRowLimit, 200000 rows by default; the documented limit of head(),
// tail() and sort() on LogScale Cloud is 20000 events), or events are cut
// without notice; the default of 10000 stays below both. A job is polled
// after the "pollAfter" milliseconds the server asks for (a job that is not
// polled for 90 seconds is deleted by LogScale), and always deleted at the
// end. 429 answers are waited out by the shared HTTP client: CrowdStrike
// names the wait as the epoch second in X-RateLimit-RetryAfter, LogScale
// with Retry-After.
//
// # Target, type "falcon-lookup"
//
// The CSV of the verdicts (lookup.csv: device,pid,start,verdict,reason,
// tag_id,owner,agent,purpose,mine) is uploaded as a lookup file, by default
// named agent-tag-lookup.csv, the name rules/crowdstrike/llm-egress.txt reads
// with match(). Uploading a file with the name of an existing one replaces it,
// so the lookup is the state of the last run. Three ways to deliver:
//
//   - "lookup-files" (the default with api_url): the Next-Gen SIEM content API,
//     POST /ngsiem-content/entities/lookupfiles/v1 (multipart: search_domain,
//     filename, file), scope NGSIEM Lookup Files: WRITE. When the file exists
//     and the server answers 409, PATCH on the same path replaces it.
//   - "repository": POST /humio/api/v1/repositories/<repo>/files (the
//     LogScale files API under the CrowdStrike API, scope NGSIEM: WRITE) or
//     POST /api/v1/repositories/<repo>/files on a LogScale cluster (the only
//     way there); multipart with one part "file" whose file name is the lookup
//     name.
//   - "file": write the CSV to a local path for a manual upload (Next-Gen
//     SIEM, Data connectors... Lookup files), for tenants whose API client
//     cannot have the scope.
//
// The CSV may be up to 200 MB (MaxCsvFileUploadSizeBytes); a larger one is
// refused before it is sent. LogScale allows a lookup file to be uploaded
// about five times in 30 seconds; one run uploads once.
//
// # What is not known
//
// The paths, fields and scopes are those of CrowdStrike's published API
// reference and of falconpy's NGSIEM collection; the behaviour of a real
// tenant is not known: whether "search-all" accepts a file upload, whether a
// create of an existing name replaces it (CrowdStrike's lookup-files skill
// says it does, silently) or answers 409, whether the content API takes a
// start and end as numbers on the query job (the LogScale documentation does,
// falconpy's swagger types them as strings), and the row limit the tenant
// applies. The connector is contract-tested against httptest servers
// replaying the documented response shapes, not live-tested.
//
// Sources (read 2026-12-04):
//
//   - https://library.humio.com/logscale-api/api-search-query-create.html,
//     api-search-query-poll.html (Query Jobs; QueryJobInput, QueryResult, done,
//     events, metaData, the 90 second poll rule) and api-lookup.html (file
//     upload: multipart part "file", same name replaces, CSV line endings).
//   - https://library.humio.com/falcon-logscale-cloud/configuration-dynamic-config-settingdetails-query_result_row_count_limit.html
//     and .../limits.html (result row and lookup file limits).
//   - https://github.com/CrowdStrike/falconpy src/falconpy/_endpoint/_ngsiem.py
//     and ngsiem.py (paths StartSearchV1, GetSearchStatusV1, StopSearchV1,
//     UploadLookupV1, CreateLookupFile, UpdateLookupFile; search_domain values).
//   - https://developer.crowdstrike.com/api-reference/collections/ngsiem/
//     (scopes NGSIEM: READ/WRITE, NGSIEM Lookup Files: WRITE).
//   - https://github.com/CrowdStrike/fusion-skills skills/lookup-files/SKILL.md
//     (create overwrites silently, update is content-only, upload rate limit).
//   - https://github.com/CrowdStrike/logscale-community-content
//     Misc/queryjobs-pagination (pollAfter, the 200 event buffer, DELETE).
//   - https://github.com/CrowdStrike/gofalcon falcon/api_client.go and the
//     CrowdStrike API rate limit descriptions (X-RateLimit-Limit, -Remaining,
//     -RetryAfter as an epoch time; 6000 requests per minute per CID).
package falcon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	pr2 "github.com/petrhromadka/agent-tag/internal/telemetry/falcon"
	"github.com/petrhromadka/agent-tag/rules"
)

// Defaults of a source.
const (
	defaultPageLimit    = 10000
	maxPageLimit        = 200000
	defaultSlice        = time.Hour
	defaultPollInterval = time.Second
	defaultJobTimeout   = 10 * time.Minute
	// maxPollWait keeps a job polled well within LogScale's 90 seconds.
	maxPollWait = 30 * time.Second
	// maxPollBackoff caps the growth of the wait when the server names none.
	maxPollBackoff = 10 * time.Second
)

// sourceConfig is the configuration of a "falcon" source.
type sourceConfig struct {
	Endpoint
	// Query is the LogScale query to run; QueryFile reads it from a file.
	// Without either, the export query of rules/crowdstrike/reconcile-export.txt
	// is run. The connector appends the head() that limits a page.
	Query     string `json:"query,omitempty"`
	QueryFile string `json:"query_file,omitempty"`
	// HostFilter is a filter expression added to the default query, e.g.
	// ComputerName=/^BUILD-/i. Not with query or query_file.
	HostFilter string `json:"host_filter,omitempty"`
	// Slice is the longest time range of one query job (a Go duration, default 1h).
	Slice string `json:"slice,omitempty"`
	// PageLimit is the number of events one job may return (default 10000).
	PageLimit int `json:"page_limit,omitempty"`
	// PollInterval is the first wait between polls of a job (default 1s), used
	// when the server names none; it doubles up to 10s.
	PollInterval string `json:"poll_interval,omitempty"`
	// JobTimeout is how long a job may run before the connector gives up on it
	// (default 10m).
	JobTimeout string `json:"job_timeout,omitempty"`
}

type source struct {
	name    string
	log     func(format string, args ...any)
	ep      *resolved
	query   string
	step    time.Duration
	limit   int
	poll    time.Duration
	timeout time.Duration
}

// NewSource builds a source of type "falcon".
func NewSource(raw json.RawMessage, env *connector.Env) (connector.Source, error) {
	var cfg sourceConfig
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	s := &source{name: env.Name, log: env.Log, limit: cfg.PageLimit}
	var err error
	if s.step, err = duration(env.Name, "slice", cfg.Slice, defaultSlice); err != nil {
		return nil, err
	}
	if s.poll, err = duration(env.Name, "poll_interval", cfg.PollInterval, defaultPollInterval); err != nil {
		return nil, err
	}
	if s.timeout, err = duration(env.Name, "job_timeout", cfg.JobTimeout, defaultJobTimeout); err != nil {
		return nil, err
	}
	if s.limit == 0 {
		s.limit = defaultPageLimit
	}
	if s.limit < 2 || s.limit > maxPageLimit {
		return nil, fmt.Errorf("%s: page_limit %d is outside 2 .. %d", env.Name, s.limit, maxPageLimit)
	}
	q, err := baseQuery(env, cfg)
	if err != nil {
		return nil, err
	}
	s.query = q + fmt.Sprintf("\n| head(limit=%d)", s.limit)
	if s.ep, err = cfg.Endpoint.resolve(env); err != nil {
		return nil, err
	}
	return s, nil
}

func duration(name, field, v string, def time.Duration) (time.Duration, error) {
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s: %s %q is not a positive duration such as 30s or 1h", name, field, v)
	}
	return d, nil
}

// baseQuery returns the query without its page limit.
func baseQuery(env *connector.Env, cfg sourceConfig) (string, error) {
	switch {
	case cfg.Query != "" && cfg.QueryFile != "":
		return "", fmt.Errorf("%s: set query or query_file, not both", env.Name)
	case cfg.HostFilter != "" && (cfg.Query != "" || cfg.QueryFile != ""):
		return "", fmt.Errorf("%s: host_filter changes the default query; put the filter into your own query instead", env.Name)
	case cfg.QueryFile != "":
		b, err := os.ReadFile(env.Path(cfg.QueryFile))
		if err != nil {
			return "", fmt.Errorf("%s: query_file: %w", env.Name, err)
		}
		cfg.Query = string(b)
	}
	if q := strings.TrimSpace(cfg.Query); q != "" {
		return q, nil
	}
	q, err := DefaultQuery(cfg.HostFilter)
	if err != nil {
		return "", fmt.Errorf("%s: %w", env.Name, err)
	}
	return q, nil
}

// DefaultQuery returns the Option 1 query of the embedded
// rules/crowdstrike/reconcile-export.txt without its example ComputerName
// filter and its comments, with hostFilter (when not empty) as a filter after
// the event selection.
func DefaultQuery(hostFilter string) (string, error) {
	var out []string
	started := false
	for _, line := range strings.Split(string(rules.File("crowdstrike/reconcile-export.txt")), "\n") {
		t := strings.TrimSpace(line)
		switch {
		case !started && strings.HasPrefix(t, "(#event_simpleName"):
			started = true
			out = append(out, t)
			if f := strings.TrimSpace(hostFilter); f != "" {
				out = append(out, "| "+strings.TrimPrefix(f, "| "))
			}
		case !started:
		case t == "" || strings.HasPrefix(t, "// Option 2"):
			return strings.Join(out, "\n"), nil
		case strings.HasPrefix(t, "//") || strings.HasPrefix(t, "| ComputerName="):
		default:
			out = append(out, t)
		}
	}
	if !started || len(out) < 2 {
		return "", errors.New("the embedded reconcile-export.txt has no Option 1 query")
	}
	return strings.Join(out, "\n"), nil
}

// Fingerprint is the query, so a changed query file or a new shipped query
// starts the checkpoint over.
func (s *source) Fingerprint() string { return s.query }

// Pull reads the window in slices.
func (s *source) Pull(ctx context.Context, w connector.Window, sink connector.Sink) error {
	sl := &connector.Slicer{Step: s.step, Query: s.querySlice}
	if err := sl.Pull(ctx, w, sink); err != nil {
		return s.wrap(err)
	}
	return nil
}

func (s *source) wrap(err error) error {
	if strings.HasPrefix(err.Error(), s.name+":") {
		return err
	}
	return fmt.Errorf("%s: %w", s.name, err)
}

// epochMs returns t in epoch milliseconds, rounded up (records carry whole
// milliseconds, so a record is at or after t exactly when it is at or after
// the rounded value), for both ends of a window, so that the end of one
// slice is the start of the next one.
func epochMs(t time.Time) int64 {
	ms := t.UnixMilli()
	if time.UnixMilli(ms).Before(t) {
		ms++
	}
	return ms
}

// querySlice runs one query job over the slice.
func (s *source) querySlice(ctx context.Context, w connector.Window) (connector.Page, error) {
	events, err := s.job(ctx, w)
	if err != nil {
		return connector.Page{}, s.wrap(fmt.Errorf("query job for %s: %w", w, err))
	}
	var nd bytes.Buffer
	for i, ev := range events {
		var c bytes.Buffer
		if err := json.Compact(&c, ev); err != nil || c.Len() == 0 || c.Bytes()[0] != '{' {
			return connector.Page{}, s.wrap(fmt.Errorf("query job for %s: event %d is not a JSON object", w, i+1))
		}
		nd.Write(c.Bytes())
		nd.WriteByte('\n')
	}
	var out []telemetry.ProcessEvent
	if err := pr2.Read(&nd, connector.Collect(&out)); err != nil {
		return connector.Page{}, s.wrap(fmt.Errorf("query job for %s: %w (the query must return the fields listed in rules/crowdstrike/reconcile-export.txt)", w, err))
	}
	return connector.Page{Events: out, Full: len(events) >= s.limit}, nil
}

// poll is the part of a job's poll response that is read.
type pollResult struct {
	Done      bool              `json:"done"`
	Cancelled bool              `json:"cancelled"`
	Events    []json.RawMessage `json:"events"`
	MetaData  struct {
		PollAfter int64 `json:"pollAfter"`
	} `json:"metaData"`
}

var jsonHeader = http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}}

// job creates a query job for the window, polls it until it is done, returns
// its events and deletes it.
func (s *source) job(ctx context.Context, w connector.Window) ([]json.RawMessage, error) {
	body, err := json.Marshal(map[string]any{
		"queryString": s.query,
		"start":       epochMs(w.From),
		"end":         epochMs(w.To),
		"isLive":      false,
	})
	if err != nil {
		return nil, err
	}
	jobs := s.ep.reposPath() + "/queryjobs"
	resp, err := s.ep.client.Do(ctx, &connector.Request{
		Method: http.MethodPost, URL: jobs, Header: jsonHeader, Body: body, Auth: s.ep.auth,
		Idempotent: true, // a search: a second job after a lost answer is harmless
	})
	if err != nil {
		return nil, fmt.Errorf("create: %w", err)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(resp.Body, &created); err != nil || created.ID == "" {
		return nil, errors.New("create: the answer has no job id")
	}
	jobURL := jobs + "/" + url.PathEscape(created.ID)
	defer s.deleteJob(ctx, jobURL)

	wait, waited := s.poll, time.Duration(0)
	for {
		resp, err := s.ep.client.Do(ctx, &connector.Request{Method: http.MethodGet, URL: jobURL, Header: jsonHeader, Auth: s.ep.auth})
		if err != nil {
			if connector.StatusOf(err) == http.StatusNotFound {
				return nil, fmt.Errorf("poll: the job is gone (LogScale deletes a job that is not polled for 90 seconds): %w", err)
			}
			return nil, fmt.Errorf("poll: %w", err)
		}
		var pr pollResult
		if err := json.Unmarshal(resp.Body, &pr); err != nil {
			return nil, fmt.Errorf("poll: the answer is not a query result: %v", err)
		}
		switch {
		case pr.Cancelled:
			return nil, errors.New("poll: the job was cancelled by the server")
		case pr.Done:
			return pr.Events, nil
		}
		d := wait
		if pr.MetaData.PollAfter > 0 {
			d = time.Duration(pr.MetaData.PollAfter) * time.Millisecond
		} else {
			wait = min(wait*2, maxPollBackoff)
		}
		d = min(d, maxPollWait)
		if waited += d; waited > s.timeout {
			return nil, fmt.Errorf("poll: the job is not done after %s (raise job_timeout, or narrow slice or the query)", s.timeout)
		}
		if err := s.ep.client.Sleep(ctx, d); err != nil {
			return nil, err
		}
	}
}

// deleteJob frees the job on the server; a failure only costs the server a
// job that expires by itself.
func (s *source) deleteJob(ctx context.Context, jobURL string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_, err := s.ep.client.Do(ctx, &connector.Request{
		Method: http.MethodDelete, URL: jobURL, Header: jsonHeader, Auth: s.ep.auth,
		OK: []int{http.StatusOK, http.StatusNoContent, http.StatusAccepted, http.StatusNotFound},
	})
	if err != nil {
		s.log("could not delete the query job: %v", err)
	}
}
