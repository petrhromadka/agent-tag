package e2e

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Environment of TestElasticConnector, set by scripts/validate-elastic.sh:
//
//	AGENT_TAG_ELASTIC_URL       the Elasticsearch URL, e.g. http://127.0.0.1:9200
//	AGENT_TAG_ELASTIC_USER      an administrator (default "elastic")
//	AGENT_TAG_ELASTIC_PASSWORD  its password
//	AGENT_TAG_REQUIRE_ELASTIC=1 fail instead of skipping when the URL is not set
const (
	esProcessIndex = "agent-tag-e2e-process"
	esLookupIndex  = "agent-tag-verdicts"
)

type esAdmin struct {
	t             *testing.T
	url, user, pw string
}

// call sends a request as the administrator and returns the status and body.
func (a *esAdmin) call(method, path string, body any) (int, []byte) {
	a.t.Helper()
	var rd io.Reader
	ctype := "application/json"
	switch b := body.(type) {
	case nil:
	case []byte:
		rd, ctype = bytes.NewReader(b), "application/x-ndjson"
	default:
		j, err := json.Marshal(b)
		if err != nil {
			a.t.Fatal(err)
		}
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequest(method, a.url+path, rd)
	if err != nil {
		a.t.Fatal(err)
	}
	req.SetBasicAuth(a.user, a.pw)
	req.Header.Set("Content-Type", ctype)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func (a *esAdmin) must(method, path string, body any) []byte {
	a.t.Helper()
	code, data := a.call(method, path, body)
	if code >= 300 {
		a.t.Fatalf("%s %s: HTTP %d: %s", method, path, code, data)
	}
	return data
}

// esql runs an ES|QL query and returns its rows as strings.
func (a *esAdmin) esql(query string) [][]string {
	a.t.Helper()
	var r struct {
		Values [][]any `json:"values"`
	}
	if err := json.Unmarshal(a.must("POST", "/_query", map[string]any{"query": query}), &r); err != nil {
		a.t.Fatal(err)
	}
	var rows [][]string
	for _, v := range r.Values {
		var row []string
		for _, c := range v {
			if c == nil {
				row = append(row, "")
			} else if f, ok := c.(float64); ok {
				row = append(row, fmt.Sprintf("%.0f", f))
			} else {
				row = append(row, fmt.Sprint(c))
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// processMapping is the explicit ECS mapping of the fields the connector
// reads, as the Elastic Defend process data stream maps them (command lines
// are wildcard fields there).
func processMapping() map[string]any {
	kw := map[string]any{"type": "keyword"}
	wild := map[string]any{"type": "wildcard"}
	date := map[string]any{"type": "date"}
	long := map[string]any{"type": "long"}
	user := map[string]any{"properties": map[string]any{"id": kw, "name": kw, "domain": kw}}
	process := func() map[string]any {
		p := map[string]any{
			"pid": long, "entity_id": kw, "start": date, "executable": kw, "name": kw,
			"command_line": wild, "args": kw, "user": user,
			"hash": map[string]any{"properties": map[string]any{"sha1": kw, "sha256": kw}},
		}
		return p
	}
	proc := process()
	proc["parent"] = map[string]any{"properties": process()}
	return map[string]any{"mappings": map[string]any{"properties": map[string]any{
		"@timestamp": date,
		"host":       map[string]any{"properties": map[string]any{"name": kw, "hostname": kw, "id": kw}},
		"event":      map[string]any{"properties": map[string]any{"category": kw, "type": kw}},
		"user":       user,
		"process":    map[string]any{"properties": proc},
	}}}
}

// TestElasticConnector runs the Elastic connectors against a real
// Elasticsearch: the fixture of Elastic Defend on Linux is indexed, the binary
// pulls it through ES|QL with a least-privilege API key, reconciles it with
// the scenario's keys, tags and revocations, pushes the verdicts to the
// lookup index as a least-privilege user, and a LOOKUP JOIN over the agent
// processes lists exactly the unverified agents. Then the API key is
// invalidated and a run must fail with advice, not with an empty fleet.
func TestElasticConnector(t *testing.T) {
	url := os.Getenv("AGENT_TAG_ELASTIC_URL")
	if url == "" {
		if os.Getenv("AGENT_TAG_REQUIRE_ELASTIC") == "1" {
			t.Fatal("AGENT_TAG_REQUIRE_ELASTIC=1 but AGENT_TAG_ELASTIC_URL is not set")
		}
		t.Skip("AGENT_TAG_ELASTIC_URL is not set (scripts/validate-elastic.sh starts Elasticsearch)")
	}
	user := os.Getenv("AGENT_TAG_ELASTIC_USER")
	if user == "" {
		user = "elastic"
	}
	es := &esAdmin{t: t, url: strings.TrimRight(url, "/"), user: user, pw: os.Getenv("AGENT_TAG_ELASTIC_PASSWORD")}
	bin := buildBinary(t)

	// Elasticsearch: the process index, the least-privilege identities.
	for _, idx := range []string{esProcessIndex, esLookupIndex} {
		es.call("DELETE", "/"+idx, nil)
	}
	es.must("PUT", "/"+esProcessIndex, processMapping())
	fixture := readFile(t, "../internal/telemetry/elastic/testdata/defend-linux.ndjson")
	var bulk bytes.Buffer
	for _, line := range bytes.Split(bytes.TrimSpace(fixture), []byte("\n")) {
		bulk.WriteString(`{"index":{}}` + "\n")
		bulk.Write(line)
		bulk.WriteByte('\n')
	}
	var br struct {
		Errors bool `json:"errors"`
	}
	if err := json.Unmarshal(es.must("POST", "/"+esProcessIndex+"/_bulk?refresh=true", bulk.Bytes()), &br); err != nil || br.Errors {
		t.Fatalf("indexing the fixture: errors=%v err=%v", br.Errors, err)
	}

	// The source's API key: read the process index and nothing else.
	var key struct {
		ID      string `json:"id"`
		Encoded string `json:"encoded"`
	}
	if err := json.Unmarshal(es.must("POST", "/_security/api_key", map[string]any{
		"name": "agent-tag-e2e-source",
		"role_descriptors": map[string]any{"agent-tag-source": map[string]any{
			"indices": []map[string]any{{"names": []string{esProcessIndex}, "privileges": []string{"read", "view_index_metadata"}}},
		}},
	}), &key); err != nil || key.Encoded == "" {
		t.Fatalf("creating the API key: %v", err)
	}
	// The target's user: manage the lookup index and nothing else.
	es.must("PUT", "/_security/role/agent-tag-e2e-lookup", map[string]any{
		"indices": []map[string]any{{"names": []string{esLookupIndex},
			"privileges": []string{"create_index", "index", "delete", "read", "view_index_metadata", "maintenance"}}},
	})
	es.must("PUT", "/_security/user/agent-tag-e2e", map[string]any{"password": "e2e-lookup-password-1", "roles": []string{"agent-tag-e2e-lookup"}})

	// The trust material of the scenario, in a home like a user's.
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(filepath.Join(home, "tags"), 0o700); err != nil {
		t.Fatal(err)
	}
	for id, tok := range scenario.Tags() {
		if err := os.WriteFile(filepath.Join(home, "tags", id+".tag"), []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	var pubs []string
	for name, k := range map[string]ed25519.PrivateKey{"mine": scenario.Mine, "other": scenario.Other} {
		p := filepath.Join(dir, name+".pub")
		if err := os.WriteFile(p, []byte(tag.EncodePublicKey(k.Public().(ed25519.PublicKey))), 0o644); err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, "--pub", p)
	}
	revs := filepath.Join(dir, "revocations.jws")
	if err := os.WriteFile(revs, []byte(scenario.RevocationList()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	conf := map[string]any{"v": 1,
		"sources": map[string]any{"es": map[string]any{
			"type": "elastic", "url": es.url, "api_key": "env:AGENT_TAG_E2E_ES_KEY", "index": esProcessIndex, "slice": "6h"}},
		"targets": map[string]any{"es-lookup": map[string]any{
			"type": "elastic-lookup", "url": es.url, "username": "agent-tag-e2e", "password": "env:AGENT_TAG_E2E_ES_PASSWORD"}},
	}
	connectors := filepath.Join(dir, "connectors.json")
	cj, _ := json.MarshalIndent(conf, "", "  ")
	if err := os.WriteFile(connectors, cj, 0o600); err != nil {
		t.Fatal(err)
	}

	owner := newEnv(t, bin)
	owner.extra = []string{"AGENT_TAG_E2E_ES_KEY=" + key.Encoded, "AGENT_TAG_E2E_ES_PASSWORD=e2e-lookup-password-1"}
	args := append([]string{"reconcile", "--connectors", connectors, "--from", "es", "--push", "es-lookup",
		"--since", "2026-12-01T00:00:00Z", "--until", "2026-12-02T00:00:00Z",
		"--revocations", revs,
		"--launcher", "sha256:" + scenario.LauncherSHA256, "--launcher", "sha256:" + scenario.OldLauncherSHA256,
		"--me", tag.Fingerprint(scenario.Mine.Public().(ed25519.PublicKey)), "--home", home}, pubs...)
	stdout, stderr, code := owner.do(args...)
	if code != 0 {
		t.Fatalf("reconcile exited %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	for _, secret := range []string{key.Encoded, "e2e-lookup-password-1"} {
		if strings.Contains(stdout+stderr, secret) {
			t.Errorf("a secret is in the output of reconcile")
		}
	}

	// The unverified agents, by LOOKUP JOIN: a process the lookup has no
	// row for, or whose verdict is not verified or other-owner (the Defender
	// rules accept other-owner by default).
	query := `FROM ` + esProcessIndex + `
| WHERE event.category : "process" AND event.type : "start"
| WHERE TO_LOWER(process.name) IN ("claude", "codex") OR (process.name == "node" AND CONTAINS(process.command_line, "@anthropic-ai/claude-code"))
| LOOKUP JOIN ` + esLookupIndex + ` ON host.name, process.pid
| WHERE verdict IS NULL OR NOT verdict IN ("verified", "other-owner")
| STATS n = COUNT(*) BY host.name, process.pid, verdict, verdict_reason
| KEEP host.name, process.pid, verdict, verdict_reason
| SORT host.name, process.pid`
	var want [][]string
	for _, c := range scenario.Cases {
		if c.Verdict == reconcile.Verified || c.Verdict == reconcile.OtherOwner {
			continue
		}
		dev := scenario.Device
		if c.N == 5 {
			dev = scenario.Device2
		}
		want = append(want, []string{dev, strconv.Itoa(1000*c.N + 2), c.Verdict, c.Reason})
	}
	sort.Slice(want, func(i, j int) bool {
		if want[i][0] != want[j][0] {
			return want[i][0] < want[j][0]
		}
		return len(want[i][1]) < len(want[j][1]) || (len(want[i][1]) == len(want[j][1]) && want[i][1] < want[j][1])
	})
	got := es.esql(query)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("LOOKUP JOIN returned\n%v\nwant\n%v\nreconcile printed:\n%s", got, want, stdout)
	}
	// The verified agent and the other owner's are in the lookup.
	if rows := es.esql(`FROM ` + esLookupIndex + ` | WHERE verdict IN ("verified", "other-owner") AND process.pid IN (1002, 10002) | KEEP process.pid, verdict | SORT process.pid`); fmt.Sprint(rows) != "[[1002 verified] [10002 other-owner]]" {
		t.Errorf("lookup rows of cases 1 and 10: %v", rows)
	}

	// A second run replaces the rows: a row it does not produce (a process
	// an earlier run saw) is removed, and every row carries the new run id.
	count := func() string {
		return fmt.Sprint(es.esql(`FROM ` + esLookupIndex + ` | STATS rows = COUNT(*), runs = COUNT_DISTINCT(run_id)`))
	}
	runIDs := func() string {
		return fmt.Sprint(es.esql(`FROM ` + esLookupIndex + ` | STATS n = COUNT(*) BY run_id | KEEP run_id`))
	}
	first, firstRun := count(), runIDs()
	if !strings.HasSuffix(first, " 1]]") {
		t.Fatalf("after the first run the lookup holds %s, want one run id", first)
	}
	es.must("PUT", "/"+esLookupIndex+"/_doc/stale-row?refresh=true", map[string]any{
		"host.name": scenario.Device, "process.pid": 999999, "verdict": "verified", "run_id": "20261201T000000Z-000000000000"})
	if stdout, stderr, code := owner.do(args...); code != 0 {
		t.Fatalf("second reconcile exited %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if second := count(); second != first {
		t.Errorf("after the second run the lookup holds %s, want %s (the stale row removed, one run id)", second, first)
	}
	if secondRun := runIDs(); secondRun == firstRun {
		t.Errorf("the second run left the run id of the first, %s", secondRun)
	}

	// An invalidated API key stops the run and says what to do.
	es.must("DELETE", "/_security/api_key", map[string]any{"ids": []string{key.ID}})
	stdout, stderr, code = owner.do(args...)
	if code == 0 {
		t.Fatalf("reconcile with an invalidated API key exited 0\nstdout: %s", stdout)
	}
	if !strings.Contains(stderr, "API key") || !strings.Contains(stderr, "create a new key") || strings.Contains(stderr, key.Encoded) {
		t.Errorf("the error for an invalidated API key does not help:\n%s", stderr)
	}
}
