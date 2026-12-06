// Package wazuh connects 'agent-tag reconcile' to Wazuh: the "wazuh" source
// pulls Sysmon process creations and agent-tag launch log records from the
// Wazuh indexer, and the "wazuh-cdb" target uploads the verdicts of a run to
// the Wazuh server as a CDB list the rules in rules/wazuh/ look up.
//
// # Source "wazuh"
//
// The Wazuh indexer is OpenSearch (Wazuh 4.14 ships OpenSearch 2.19.3). The
// source creates a point in time on the index pattern (POST
// /<index>/_search/point_in_time?keep_alive=2m), pages with search_after
// through POST /_search (sorted by timestamp, alert id and agent id, which
// is a stable total order; OpenSearch has no _shard_doc tiebreaker) and
// deletes the point in time at the end. The window [From, To) is applied to
// the document's "timestamp", the time the manager raised the alert or
// archived the event, not to the time of the event on the endpoint.
//
// Two kinds of documents are selected, and converted to the forms the
// adapters of internal/telemetry read:
//
//   - Windows Sysmon event 1 collected through the eventchannel
//     (data.win.system.providerName Microsoft-Windows-Sysmon, eventID 1).
//     Wazuh camel-cases the event data names (ProcessGuid becomes
//     data.win.eventdata.processGuid), so putting the first letter back in
//     upper case restores Sysmon's own names; the record is written in the
//     evtx_dump JSON form {"Event":{"System":...,"EventData":...}} and read
//     by internal/telemetry/sysmon. The device is the Computer name of the
//     event (as in any Sysmon export), or agent.name when the event has none.
//   - agent-tag launch log records (start, refused, attach) decoded by
//     Wazuh's JSON decoder (data.v, data.event, data.launch_id, ...). The
//     record is taken from full_log when that is the original line, else
//     rebuilt from the decoded data (Wazuh may turn numbers into strings),
//     and read by internal/telemetry/launches. The device is the record's
//     host, or agent.name when the record has none.
//
// What the default ruleset stores matters. Rule 61603 ("Sysmon - Event 1:
// Process creation") has level 0 in every Wazuh release read, and analysisd
// writes alerts only from level 3 (log_alert_level), so wazuh-alerts-4.x-*
// holds a Sysmon process creation only when some other rule of at least level
// 3 matched it. Point "index" at wazuh-archives-4.x-* (logall_json) to see
// every one. Launch log records of the rules of rules/wazuh/ have level 3 or
// more for start, attach and refused, so the alerts index holds them.
//
// Not read: Linux auditd process records (EXECVE/SYSCALL), whose arguments
// are split over several records, and Sysmon for Linux (not an eventchannel
// source). Events 3, 5 and 11 of Sysmon are not selected.
//
// # Target "wazuh-cdb"
//
// POST /security/user/authenticate?raw=true with basic authentication
// returns a JWT (valid auth_token_exp_timeout seconds, default 900; cached,
// refreshed on 401). PUT /lists/files/<name>?overwrite=true with the content
// type application/octet-stream replaces etc/lists/<name>. The API validates
// every line against (?:^"([\w\-: ]+?)"|^[^:"\s]+):(?:"([\w\-: ]*?)"$|[^:\"]*$):
// a key or value with a colon must be in double quotes, and a quoted one
// may hold only letters, digits, underscore, hyphen, colon and space. The
// list maps the launch id to the verdict, and for claim-invalid to
// "claim-invalid:<reason>" (quoted, because the reason may hold a colon). A
// manager loads a changed list when analysisd reloads (PUT
// /manager/analysisd/reload) or restarts (PUT /manager/restart); the option
// "reload" sends one of them after the upload.
//
// Sources followed (read 2026-12-04):
//
//   - https://documentation.wazuh.com/current/user-manual/api/reference.html
//     and the API specification api/api/spec/spec.yaml of wazuh/wazuh v4.14.0
//     (authenticate, PUT /lists/files/{filename}, analysisd reload, restart).
//   - framework/wazuh/core/cdb_list.py and api/api/validator.py of wazuh/wazuh
//     v4.14.0 (CDB line regex, file name regex ^[\-\w]+$).
//   - https://documentation.wazuh.com/current/user-manual/api/rbac/reference.html
//     (lists:update, lists:delete, manager:restart).
//   - ruleset/rules/0595-win-sysmon_rules.xml of wazuh/wazuh v4.14.11 (rule
//     61603 level 0) and extensions/elasticsearch/7.x/wazuh-template.json
//     v4.14.0 (strings are keywords; timestamp is a date; alert id is a
//     keyword).
//   - https://docs.opensearch.org/latest/api-reference/search-apis/point-in-time-api/
//     and gradle/libs.versions.toml of wazuh/wazuh-indexer v4.14.0
//     (OpenSearch 2.19.3).
//
// The connector is contract-tested against these documented response shapes,
// not live-tested against a Wazuh deployment; the CDB list format and the
// rules that read it are validated by scripts/validate-wazuh.sh in a
// wazuh-manager container.
package wazuh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
	"github.com/petrhromadka/agent-tag/internal/telemetry/sysmon"
)

// Defaults of the source.
const (
	DefaultIndex    = "wazuh-alerts-4.x-*"
	DefaultPageSize = 1000
	// maxPageSize is index.max_result_window, the most rows a search page
	// can return.
	maxPageSize = 10000
	// pitKeepAlive is how long the indexer keeps the point in time between
	// two page requests.
	pitKeepAlive = "2m"
)

// SourceConfig is the configuration of a "wazuh" source.
type SourceConfig struct {
	// URL is the indexer's address, https://<host>:9200; the port defaults
	// to 9200.
	URL      string              `json:"url"`
	Username string              `json:"username"`
	Password connector.SecretRef `json:"password"`
	// Index is the index pattern to search, wazuh-alerts-4.x-* by default
	// (wazuh-archives-4.x-* for events no rule raised an alert for).
	Index    string        `json:"index,omitempty"`
	PageSize int           `json:"page_size,omitempty"`
	TLS      connector.TLS `json:"tls,omitempty"`
}

var indexPattern = regexp.MustCompile(`^[a-z0-9_.*,+-]+$`)

type source struct {
	name   string
	base   string
	index  string
	size   int
	client *connector.Client
	auth   connector.Basic
	logf   func(string, ...any)
}

// NewSource builds a "wazuh" source.
func NewSource(raw json.RawMessage, env *connector.Env) (connector.Source, error) {
	var cfg SourceConfig
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	base, err := baseURL(cfg.URL, "9200")
	if err != nil {
		return nil, fmt.Errorf("%s: url: %w", env.Name, err)
	}
	if cfg.Username == "" {
		return nil, fmt.Errorf("%s: username: missing", env.Name)
	}
	pw, err := env.Secret(cfg.Password, "password")
	if err != nil {
		return nil, err
	}
	if cfg.Index == "" {
		cfg.Index = DefaultIndex
	}
	if !indexPattern.MatchString(cfg.Index) {
		return nil, fmt.Errorf("%s: index %q: want lower case index names or patterns, separated by commas", env.Name, cfg.Index)
	}
	if cfg.PageSize == 0 {
		cfg.PageSize = DefaultPageSize
	}
	if cfg.PageSize < 1 || cfg.PageSize > maxPageSize {
		return nil, fmt.Errorf("%s: page_size %d: want 1 to %d (the indexer's index.max_result_window)", env.Name, cfg.PageSize, maxPageSize)
	}
	cl, err := env.Client(cfg.TLS)
	if err != nil {
		return nil, err
	}
	env.Redactor.AddBasic(cfg.Username, pw.Reveal())
	return &source{
		name: env.Name, base: base, index: cfg.Index, size: cfg.PageSize, client: cl,
		auth: connector.Basic{User: cfg.Username, Password: pw}, logf: env.Log,
	}, nil
}

// baseURL checks an http(s) address and adds the default port.
func baseURL(raw, port string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return "", errors.New(`want an address like "https://host:` + port + `"`)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("no credentials, query or fragment in the address")
	}
	if u.Port() == "" {
		u.Host = u.Host + ":" + port
		if strings.Contains(u.Hostname(), ":") { // IPv6 literal
			u.Host = "[" + u.Hostname() + "]:" + port
		}
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// Sort of every page: the alert time, then the alert id and the agent id,
// which together identify a document.
var pageSort = []any{
	map[string]any{"timestamp": map[string]any{"order": "asc"}},
	map[string]any{"id": map[string]any{"order": "asc", "unmapped_type": "keyword"}},
	map[string]any{"agent.id": map[string]any{"order": "asc", "unmapped_type": "keyword"}},
}

// launchEvents are the launch log records that describe a launch claim.
var launchEvents = []string{launchlog.Start, launchlog.Refused, launchlog.Attach}

// ceilMilli is t in whole milliseconds since the epoch, rounded up: the
// first millisecond not before t.
func ceilMilli(t time.Time) int64 {
	ms := t.UnixMilli()
	if time.UnixMilli(ms).Before(t) {
		ms++
	}
	return ms
}

// Fingerprint is the query without its window, so a version of agent-tag
// that selects other records starts the checkpoint over.
func (s *source) Fingerprint() string {
	b, _ := json.Marshal(s.query(connector.Window{}))
	return string(b)
}

func (s *source) query(w connector.Window) map[string]any {
	return map[string]any{"bool": map[string]any{"filter": []any{
		map[string]any{"range": map[string]any{"timestamp": map[string]any{
			"gte": ceilMilli(w.From), "lt": ceilMilli(w.To), "format": "epoch_millis",
		}}},
		map[string]any{"bool": map[string]any{"minimum_should_match": 1, "should": []any{
			map[string]any{"bool": map[string]any{"filter": []any{
				map[string]any{"term": map[string]any{"data.win.system.eventID": "1"}},
				map[string]any{"term": map[string]any{"data.win.system.providerName": "Microsoft-Windows-Sysmon"}},
			}}},
			map[string]any{"bool": map[string]any{"filter": []any{
				map[string]any{"terms": map[string]any{"data.event": launchEvents}},
				map[string]any{"exists": map[string]any{"field": "data.v"}},
				map[string]any{"exists": map[string]any{"field": "data.time"}},
			}}},
		}}},
	}}}
}

type pitResponse struct {
	PitID string `json:"pit_id"`
}

type searchResponse struct {
	PitID    string `json:"pit_id"`
	TimedOut bool   `json:"timed_out"`
	Shards   struct {
		Total    int `json:"total"`
		Failed   int `json:"failed"`
		Failures []struct {
			Reason struct {
				Type   string `json:"type"`
				Reason string `json:"reason"`
			} `json:"reason"`
		} `json:"failures"`
	} `json:"_shards"`
	Hits struct {
		Hits []hit `json:"hits"`
	} `json:"hits"`
}

type hit struct {
	ID     string            `json:"_id"`
	Index  string            `json:"_index"`
	Source json.RawMessage   `json:"_source"`
	Sort   []json.RawMessage `json:"sort"`
}

func (s *source) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	req := &connector.Request{
		Method: method, URL: s.base + path, Auth: s.auth, Idempotent: true,
		Header: map[string][]string{"Accept": {"application/json"}},
	}
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		req.Body = b
		req.Header["Content-Type"] = []string{"application/json"}
	}
	resp, err := s.client.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// Pull pulls the window.
func (s *source) Pull(ctx context.Context, w connector.Window, sink connector.Sink) error {
	b, err := s.do(ctx, "POST", "/"+s.index+"/_search/point_in_time?keep_alive="+pitKeepAlive, nil)
	if err != nil {
		return fmt.Errorf("wazuh %s: creating a point in time on %s: %w", s.name, s.index, err)
	}
	var pit pitResponse
	if err := json.Unmarshal(b, &pit); err != nil || pit.PitID == "" {
		return fmt.Errorf("wazuh %s: the point in time response has no pit_id", s.name)
	}
	defer func() {
		// Best effort: the indexer drops the point in time by itself after
		// the keep-alive.
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if _, err := s.do(dctx, "DELETE", "/_search/point_in_time", map[string]any{"pit_id": []string{pit.PitID}}); err != nil {
			s.logf("deleting the point in time: %v", err)
		}
	}()

	query := s.query(w)
	var after []json.RawMessage
	var through time.Time
	for page := 1; ; page++ {
		body := map[string]any{
			"size": s.size, "query": query, "sort": pageSort, "track_total_hits": false,
			"pit":     map[string]any{"id": pit.PitID, "keep_alive": pitKeepAlive},
			"_source": []string{"timestamp", "id", "agent.id", "agent.name", "full_log", "data"},
		}
		if after != nil {
			body["search_after"] = after
		}
		b, err := s.do(ctx, "POST", "/_search", body)
		if err != nil {
			return fmt.Errorf("wazuh %s: search page %d of %s: %w", s.name, page, w, err)
		}
		var res searchResponse
		if err := json.Unmarshal(b, &res); err != nil {
			return fmt.Errorf("wazuh %s: search page %d: not a search response: %w", s.name, page, err)
		}
		if res.TimedOut || res.Shards.Failed > 0 {
			msg := ""
			if len(res.Shards.Failures) > 0 {
				msg = ": " + res.Shards.Failures[0].Reason.Type + " " + res.Shards.Failures[0].Reason.Reason
			}
			return fmt.Errorf("wazuh %s: search page %d is incomplete (%d of %d shards failed, timed out %v)%s", s.name, page, res.Shards.Failed, res.Shards.Total, res.TimedOut, msg)
		}
		if res.PitID != "" {
			pit.PitID = res.PitID // the indexer may hand out a new id
		}
		hits := res.Hits.Hits
		for _, h := range hits {
			if err := s.deliver(h, sink); err != nil {
				return fmt.Errorf("wazuh %s: document %s of %s: %w", s.name, h.ID, h.Index, err)
			}
		}
		if len(hits) > 0 {
			last := hits[len(hits)-1]
			if len(last.Sort) != len(pageSort) {
				return fmt.Errorf("wazuh %s: document %s has %d sort values, want %d", s.name, last.ID, len(last.Sort), len(pageSort))
			}
			after = last.Sort
			// The sort puts every earlier document before this one: all
			// documents with a timestamp before the last one's are delivered.
			var ms float64
			if err := json.Unmarshal(last.Sort[0], &ms); err != nil {
				return fmt.Errorf("wazuh %s: document %s: sort value %s is not a time", s.name, last.ID, last.Sort[0])
			}
			if t := time.UnixMilli(int64(ms)).UTC(); t.After(through) && t.After(w.From) && t.Before(w.To) {
				sink.Through(t)
				through = t
			}
		}
		if len(hits) < s.size {
			return nil
		}
	}
}

// alert is the part of a Wazuh alert or archive document that is read.
type alert struct {
	Timestamp string `json:"timestamp"`
	FullLog   string `json:"full_log"`
	Agent     struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"agent"`
	Data map[string]json.RawMessage `json:"data"`
}

// deliver converts one document and hands its events to the sink.
func (s *source) deliver(h hit, sink connector.Sink) error {
	var a alert
	if err := json.Unmarshal(h.Source, &a); err != nil {
		return fmt.Errorf("not an alert document: %w", err)
	}
	emit := sink.Event
	if win, ok := a.Data["win"]; ok {
		line, err := sysmonRecord(win, a.Agent.Name)
		if err != nil {
			return err
		}
		if line == nil {
			return nil // not Sysmon event 1
		}
		return sysmon.Read(bytes.NewReader(line), emit)
	}
	rec, err := launchRecord(a)
	if err != nil {
		return err
	}
	for _, e := range launches.Events(rec) {
		if err := emit(e); err != nil {
			return err
		}
	}
	return nil
}

// sysmonRecord writes a data.win object of an eventchannel alert in the
// evtx_dump JSON form the sysmon adapter reads. It returns nil for another
// event than Sysmon event 1.
func sysmonRecord(win json.RawMessage, agentName string) ([]byte, error) {
	var w struct {
		System    map[string]any `json:"system"`
		EventData map[string]any `json:"eventdata"`
	}
	dec := json.NewDecoder(bytes.NewReader(win))
	dec.UseNumber()
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("data.win: %w", err)
	}
	if str(w.System["eventID"]) != "1" || str(w.System["providerName"]) != "Microsoft-Windows-Sysmon" {
		return nil, nil
	}
	computer := str(w.System["computer"])
	if computer == "" {
		computer = agentName
	}
	data := make(map[string]string, len(w.EventData))
	for k, v := range w.EventData {
		if k == "" {
			continue
		}
		// Wazuh turns Sysmon's ProcessGuid into processGuid.
		data[strings.ToUpper(k[:1])+k[1:]] = str(v)
	}
	ev := map[string]any{"Event": map[string]any{
		"System": map[string]any{
			"Provider":    map[string]any{"#attributes": map[string]string{"Name": str(w.System["providerName"])}},
			"EventID":     1,
			"TimeCreated": map[string]any{"#attributes": map[string]string{"SystemTime": str(w.System["systemTime"])}},
			"Computer":    computer,
		},
		"EventData": data,
	}}
	b, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// str is the text of a decoded JSON scalar.
func str(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

// Members of a launch log record that are numbers or booleans: Wazuh's JSON
// decoder may hand them over as text.
var (
	intMembers  = []string{"v", "launcher_pid", "child_pid", "agent_pid", "exit_code"}
	boolMembers = []string{"mine"}
)

// launchRecord returns the launch log record of an alert: the original line
// when full_log holds it, else the decoded data.
func launchRecord(a alert) (launchlog.Record, error) {
	if line := strings.TrimSpace(a.FullLog); strings.HasPrefix(line, "{") {
		if rec, err := launches.Decode([]byte(line)); err == nil && rec.Event != "" {
			return withHost(rec, a), nil
		}
	}
	m := map[string]any{}
	for k, raw := range a.Data {
		var v any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return launchlog.Record{}, fmt.Errorf("data.%s: %w", k, err)
		}
		m[k] = v
	}
	for _, k := range intMembers {
		if s, ok := m[k].(string); ok {
			if _, err := strconv.ParseInt(s, 10, 64); err == nil {
				m[k] = json.Number(s)
			}
		}
	}
	for _, k := range boolMembers {
		if s, ok := m[k].(string); ok {
			if b, err := strconv.ParseBool(s); err == nil {
				m[k] = b
			}
		}
	}
	line, err := json.Marshal(m)
	if err != nil {
		return launchlog.Record{}, err
	}
	rec, err := launches.Decode(line)
	if err != nil {
		return rec, fmt.Errorf("data of an agent-tag launch log alert: %w", err)
	}
	return withHost(rec, a), nil
}

// withHost names the device after the Wazuh agent when the record names none.
func withHost(rec launchlog.Record, a alert) launchlog.Record {
	if rec.Host == "" {
		rec.Host = a.Agent.Name
	}
	return rec
}
