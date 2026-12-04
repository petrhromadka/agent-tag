package wazuh

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// Defaults and values of the "wazuh-cdb" target.
const (
	DefaultList = "agent-tag-verdicts"
	// EmptyKey is the only entry of a list with no verdict: the API refuses
	// an empty list, and the old verdicts must not stay.
	EmptyKey = "agent-tag-empty"

	ReloadNone     = "none"
	ReloadAnalysis = "analysisd"
	ReloadRestart  = "restart"
)

// TargetConfig is the configuration of a "wazuh-cdb" target.
type TargetConfig struct {
	// URL is the server API's address, https://<host>:55000; the port
	// defaults to 55000.
	URL      string              `json:"url"`
	Username string              `json:"username"`
	Password connector.SecretRef `json:"password"`
	// List is the name of the list file under etc/lists, agent-tag-verdicts
	// by default.
	List string `json:"list,omitempty"`
	// Reload says what the manager does after the upload so that analysisd
	// reads the new list: "none" (default; the list is read at the next
	// reload or restart), "analysisd" (PUT /manager/analysisd/reload) or
	// "restart" (PUT /manager/restart).
	Reload string `json:"reload,omitempty"`
	// Cluster sends the reload or restart to every node of a Wazuh cluster
	// (/cluster/...) instead of the node that serves the API.
	Cluster bool          `json:"cluster,omitempty"`
	TLS     connector.TLS `json:"tls,omitempty"`
}

var listName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

type target struct {
	name    string
	base    string
	list    string
	reload  string
	cluster bool
	client  *connector.Client
	bearer  *connector.Bearer
	log     func(string, ...any)
	now     func() time.Time
}

// NewCDBTarget builds a "wazuh-cdb" target.
func NewCDBTarget(raw json.RawMessage, env *connector.Env) (connector.Target, error) {
	var cfg TargetConfig
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	base, err := baseURL(cfg.URL, "55000")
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
	if cfg.List == "" {
		cfg.List = DefaultList
	}
	if !listName.MatchString(cfg.List) {
		return nil, fmt.Errorf("%s: list %q: the Wazuh API accepts letters, digits, - and _ in a list name", env.Name, cfg.List)
	}
	switch cfg.Reload {
	case "":
		cfg.Reload = ReloadNone
	case ReloadNone, ReloadAnalysis, ReloadRestart:
	default:
		return nil, fmt.Errorf("%s: reload %q: want none, analysisd or restart", env.Name, cfg.Reload)
	}
	cl, err := env.Client(cfg.TLS)
	if err != nil {
		return nil, err
	}
	env.Redactor.AddBasic(cfg.Username, pw.Reveal())
	t := &target{
		name: env.Name, base: base, list: cfg.List, reload: cfg.Reload, cluster: cfg.Cluster,
		client: cl, log: env.Log, now: env.Clock,
	}
	basic := connector.Basic{User: cfg.Username, Password: pw}
	t.bearer = &connector.Bearer{
		Redactor: env.Redactor, Now: env.Now,
		Fetch: func(ctx context.Context) (connector.Token, error) {
			resp, err := cl.Do(ctx, &connector.Request{
				Method: "POST", URL: t.base + "/security/user/authenticate?raw=true", Auth: basic, Idempotent: true,
				Header: map[string][]string{"Accept": {"text/plain"}},
			})
			if err != nil {
				return connector.Token{}, fmt.Errorf("authenticate: %w", err)
			}
			tok := strings.TrimSpace(string(resp.Body))
			if strings.HasPrefix(tok, "{") { // a server that ignores raw=true
				var j struct {
					Data struct {
						Token string `json:"token"`
					} `json:"data"`
				}
				if err := json.Unmarshal(resp.Body, &j); err != nil {
					return connector.Token{}, fmt.Errorf("authenticate: not a token response: %v", err)
				}
				tok = j.Data.Token
			}
			return connector.Token{Value: tok, ExpiresIn: jwtLifetime(tok, t.now())}, nil
		},
	}
	return t, nil
}

// jwtLifetime reads how long a JWT is valid from its exp claim; zero when it
// cannot (the token is then used until the API answers 401).
func jwtLifetime(tok string, now time.Time) time.Duration {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return 0
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return 0
	}
	var c struct {
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(b, &c) != nil || c.Exp <= 0 {
		return 0
	}
	d := time.Unix(int64(c.Exp), 0).Sub(now)
	if d <= 0 {
		return 0
	}
	return d
}

// ListStats says what went into a list.
type ListStats struct {
	Entries int
	// NoLaunchID counts verdict rows that have no launch id and cannot be
	// keyed.
	NoLaunchID int
}

// verdictRank orders verdicts when several rows share a launch id: the worst
// is kept.
var verdictRank = map[string]int{
	reconcile.ClaimInvalid: 4, reconcile.Untagged: 3, reconcile.OtherOwner: 2, reconcile.Verified: 1,
}

var (
	keyOK    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	valueBad = regexp.MustCompile(`[^A-Za-z0-9_ :-]`)
)

// ListBody renders the verdicts as the content of a CDB list, one
// "<launch id>:<value>" line per launch, ordered by launch id. The value is
// the verdict, and for claim-invalid "claim-invalid:<reason>", in double
// quotes because the colon requires them (the Wazuh API accepts only
// letters, digits, underscore, hyphen, colon and space inside quotes, so
// other characters of a reason become underscores). A list with no entry
// holds EmptyKey, because the API refuses an empty list.
func ListBody(rows []reconcile.Row) ([]byte, ListStats) {
	type entry struct{ verdict, reason string }
	best := map[string]entry{}
	var st ListStats
	for _, r := range rows {
		if !keyOK.MatchString(r.LaunchID) {
			st.NoLaunchID++
			continue
		}
		if verdictRank[r.Verdict] == 0 {
			continue
		}
		e := entry{r.Verdict, ""}
		if r.Verdict == reconcile.ClaimInvalid {
			e.reason = r.Reason
		}
		old, ok := best[r.LaunchID]
		if !ok || verdictRank[e.verdict] > verdictRank[old.verdict] ||
			(e.verdict == old.verdict && e.reason < old.reason) {
			best[r.LaunchID] = e
		}
	}
	keys := make([]string, 0, len(best))
	for k := range best {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	for _, k := range keys {
		e := best[k]
		v := e.verdict
		if e.reason != "" {
			v += ":" + valueBad.ReplaceAllString(e.reason, "_")
		}
		if strings.Contains(v, ":") {
			v = `"` + v + `"`
		}
		b.WriteString(k + ":" + v + "\n")
	}
	st.Entries = len(keys)
	if len(keys) == 0 {
		b.WriteString(EmptyKey + ":none\n")
	}
	return b.Bytes(), st
}

// apiResult is the part of a Wazuh API answer that says what failed.
type apiResult struct {
	Data struct {
		Affected    json.RawMessage `json:"affected_items"`
		TotalFailed int             `json:"total_failed_items"`
		Failed      []struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
			ID json.RawMessage `json:"id"`
		} `json:"failed_items"`
	} `json:"data"`
	Message string `json:"message"`
	Error   int    `json:"error"`
	Title   string `json:"title"`
	Detail  string `json:"detail"`
}

// check turns a 2xx answer that reports failures into an error.
func (r apiResult) check() error {
	if r.Error == 0 && r.Data.TotalFailed == 0 && len(r.Data.Failed) == 0 {
		return nil
	}
	msg := r.Message
	if msg == "" {
		msg = r.Title + " " + r.Detail
	}
	n := max(r.Data.TotalFailed, len(r.Data.Failed))
	if len(r.Data.Failed) > 0 && r.Data.Failed[0].Error.Message != "" {
		msg += ": " + r.Data.Failed[0].Error.Message
	}
	return fmt.Errorf("the API reports error %d and %d failed items: %s", r.Error, n, strings.TrimSpace(msg))
}

func (t *target) put(ctx context.Context, path string, body []byte, ctype string) error {
	req := &connector.Request{Method: "PUT", URL: t.base + path, Auth: t.bearer, Body: body, Header: map[string][]string{"Accept": {"application/json"}}}
	if body != nil {
		req.Header["Content-Type"] = []string{ctype}
	}
	resp, err := t.client.Do(ctx, req)
	if err != nil {
		return err
	}
	var res apiResult
	if err := json.Unmarshal(resp.Body, &res); err != nil {
		return fmt.Errorf("not a Wazuh API answer: %v", err)
	}
	return res.check()
}

// Push replaces the list with the verdicts of this run.
func (t *target) Push(ctx context.Context, v *connector.Verdicts) error {
	var rows []reconcile.Row
	if v != nil && v.Report != nil {
		rows = v.Report.Processes
	}
	body, st := ListBody(rows)
	q := url.Values{"overwrite": {"true"}, "wait_for_complete": {"true"}}
	if err := t.put(ctx, "/lists/files/"+t.list+"?"+q.Encode(), body, "application/octet-stream"); err != nil {
		return fmt.Errorf("wazuh-cdb %s: uploading the list %s (%d entries): %w", t.name, t.list, st.Entries, err)
	}
	t.log("list %s uploaded: %d launch ids with a verdict", t.list, st.Entries)
	if st.NoLaunchID > 0 {
		t.log("%d verdict rows have no launch id (untagged agents, descendants, telemetry the launch log did not join) and are not in the list", st.NoLaunchID)
	}
	scope := "manager"
	if t.cluster {
		scope = "cluster"
	}
	var err error
	switch t.reload {
	case ReloadAnalysis:
		err = t.put(ctx, "/"+scope+"/analysisd/reload?wait_for_complete=true", nil, "")
	case ReloadRestart:
		err = t.put(ctx, "/"+scope+"/restart", nil, "")
	}
	if err != nil {
		return fmt.Errorf("wazuh-cdb %s: the list %s is uploaded but the %s request failed, so analysisd still has the old list until its next reload: %w", t.name, t.list, t.reload, err)
	}
	return nil
}
