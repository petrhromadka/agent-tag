// Package github reads the audit log export of a GitHub enterprise or
// organisation and turns the events of agents into telemetry.CloudEvent.
//
// The export is what GitHub documents: the REST audit log (GET
// /orgs/{org}/audit-log and the enterprise one, which 'gh api' prints as a
// JSON array per page, or all pages as concatenated arrays or as one array
// of arrays with --slurp), the JSON export of the audit log page (an array)
// and the streamed form (one event per line). The members an agent event
// carries are those of GitHub's documentation of the audit log events for
// agents: actor_is_agent, which is always true for them, agent_session_id,
// which is on the events that are the result of an agent session, and user,
// the person who initiated the event (see docs/cloud-agents.md for the
// sources).
//
// Every other member of a record is ignored. Records that cannot be about an
// agent (no agent flag, no bot flag, no session id) are counted and dropped
// here, so that a large export never has to be held in memory.
package github

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// maxText bounds every string taken from a record.
const maxText = 300

// maxDepth is how deeply arrays may nest: a page is an array of events, and
// --slurp makes an array of pages.
const maxDepth = 3

// Read reads an audit log export and calls emit for the events that can be
// about an agent. It returns an error for input that is not an export at all;
// a record that is not an object, or that has no action, is counted as
// skipped.
func Read(r io.Reader, emit func(telemetry.CloudEvent) error) (telemetry.CloudStats, error) {
	var st telemetry.CloudStats
	br := bufio.NewReader(r)
	if b, _ := br.Peek(3); bytes.Equal(b, []byte("\xef\xbb\xbf")) {
		_, _ = br.Discard(3)
	}
	dec := json.NewDecoder(br)
	for first := true; ; first = false {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				if first {
					return st, errors.New("empty input: want the JSON or NDJSON of an audit log export")
				}
				return st, nil
			}
			return st, fmt.Errorf("not an audit log export: %w", err)
		}
		if err := walk(raw, 0, &st, emit); err != nil {
			return st, err
		}
	}
}

// walk handles one JSON value: an event, or an array of them (or of arrays).
func walk(raw json.RawMessage, depth int, st *telemetry.CloudStats, emit func(telemetry.CloudEvent) error) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	if raw[0] == '[' {
		if depth >= maxDepth {
			return errors.New("arrays nest too deeply for an audit log export")
		}
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return fmt.Errorf("not an audit log export: %w", err)
		}
		for _, it := range items {
			if err := walk(it, depth+1, st, emit); err != nil {
				return err
			}
		}
		return nil
	}
	st.Records++
	ev, relevant, err := parse(raw)
	if err != nil {
		st.Skipped++
		if st.SkippedWhy == "" {
			st.SkippedWhy = err.Error()
		}
		return nil
	}
	if !relevant {
		return nil
	}
	return emit(ev)
}

// flexString reads a JSON string or number as text.
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case len(b) == 0 || string(b) == "null":
		return nil
	case b[0] == '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexString(s)
	case b[0] == '{' || b[0] == '[':
		return nil // not a scalar: not what the member should be, left empty
	default:
		*f = flexString(b)
	}
	return nil
}

// flexBool reads a JSON boolean, or the strings "true" and "false", which a
// CSV-minded exporter writes.
type flexBool bool

func (f *flexBool) UnmarshalJSON(b []byte) error {
	switch strings.ToLower(strings.Trim(strings.TrimSpace(string(b)), `"`)) {
	case "true":
		*f = true
	case "false", "null", "":
		*f = false
	default:
		*f = false
	}
	return nil
}

// record is the part of an audit log record the reader looks at.
type record struct {
	Timestamp    json.RawMessage `json:"@timestamp"`
	CreatedAt    json.RawMessage `json:"created_at"`
	DocumentID   flexString      `json:"_document_id"`
	Action       flexString      `json:"action"`
	Actor        flexString      `json:"actor"`
	ActorIsAgent flexBool        `json:"actor_is_agent"`
	ActorIsBot   flexBool        `json:"actor_is_bot"`
	Session      flexString      `json:"agent_session_id"`
	User         flexString      `json:"user"`
	Org          flexString      `json:"org"`
	Repo         flexString      `json:"repo"`
	Repository   flexString      `json:"repository"`
	TokenScopes  json.RawMessage `json:"token_scopes"`
	AccessType   flexString      `json:"programmatic_access_type"`
}

func parse(raw json.RawMessage) (ev telemetry.CloudEvent, relevant bool, err error) {
	if raw[0] != '{' {
		return ev, false, errors.New("a record that is not an object")
	}
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return ev, false, errors.New("a record that is not valid JSON")
	}
	if r.Action == "" {
		return ev, false, errors.New("a record without an action")
	}
	ev = telemetry.CloudEvent{
		Source: telemetry.SourceGitHubAudit, ID: clip(string(r.DocumentID)),
		Time: parseTime(r.Timestamp, r.CreatedAt), Action: clip(string(r.Action)),
		Actor: clip(string(r.Actor)), ActorIsAgent: bool(r.ActorIsAgent), ActorIsBot: bool(r.ActorIsBot),
		AgentSession: clip(string(r.Session)), Requester: clip(string(r.User)), Org: clip(string(r.Org)),
		AccessType: clip(string(r.AccessType)),
	}
	ev.Repo = clip(string(r.Repo))
	if ev.Repo == "" {
		ev.Repo = clip(string(r.Repository))
	}
	if ev.Action == "" {
		// an action of blanks and control characters is no action
		return telemetry.CloudEvent{}, false, errors.New("a record without an action")
	}
	ev.TokenScopes = clip(scopesText(r.TokenScopes))
	ev.WorkflowWrite = GrantsWorkflowWrite(ev.TokenScopes)
	// An event can be about an agent when the platform flags its actor as an
	// agent or a bot, or ties it to an agent session. The catalog and the tags
	// decide later which of the bots are agents.
	relevant = ev.ActorIsAgent || ev.ActorIsBot || ev.AgentSession != ""
	return ev, relevant, nil
}

// scopesText reads token_scopes: a string of scopes separated by commas, or
// an array of them.
func scopesText(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] == 'n' {
		return ""
	}
	if raw[0] == '[' {
		var items []string
		if json.Unmarshal(raw, &items) == nil {
			return strings.Join(items, ",")
		}
		return ""
	}
	var s flexString
	_ = json.Unmarshal(raw, &s)
	return string(s)
}

// GrantsWorkflowWrite reports whether the token scopes of an event show the
// permission to write workflow files: the classic "workflow" scope, or a
// "workflows" write permission as a fine-grained token or an App states it.
func GrantsWorkflowWrite(scopes string) bool {
	for _, s := range strings.FieldsFunc(strings.ToLower(scopes), func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	}) {
		switch strings.Trim(s, `"'`) {
		case "workflow", "workflows:write", "workflows=write", "workflows.write", "workflows_write":
			return true
		}
	}
	return false
}

// parseTime reads the time of a record: "@timestamp" or "created_at", which
// the audit log gives as milliseconds since the epoch; an RFC 3339 string is
// accepted too.
func parseTime(candidates ...json.RawMessage) time.Time {
	for _, raw := range candidates {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || raw[0] == 'n' {
			continue
		}
		s := strings.Trim(string(raw), `"`)
		if n, err := strconv.ParseFloat(s, 64); err == nil && n > 0 {
			if n > 1e11 { // milliseconds
				return time.UnixMilli(int64(n)).UTC()
			}
			return time.Unix(int64(n), 0).UTC()
		}
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// clip bounds a string from a record and drops control and bidirectional
// control characters, so that it is safe in a table, a terminal and Markdown.
func clip(s string) string {
	if len(s) > maxText*4 {
		s = s[:maxText*4]
	}
	n := 0
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			r = ' '
		case r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			continue
		}
		if n++; n > maxText {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
