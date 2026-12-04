package e2e

import (
	"encoding/csv"
	"encoding/json"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// csvHeader is the header that the Defender externaldata query in rules/kql
// reads from 'list --revoked --format csv'. Do not change it.
const csvHeader = "tag_id,kid,revoked_at,reason"

// TestListRevokedFormats runs 'agent-tag list --revoked' in every format the
// revoked-id detection content reads, for a real key, two real tags and one
// revocation: the CSV for Defender externaldata and SIEM lookups, the command
// line regex for a Falcon Custom IOA rule and the bulk request lines for the
// Elastic indicator index.
func TestListRevokedFormats(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	kid := e.keygen()
	revoked, _ := e.issue("--kind", "custom", "--purpose", "e2e revoked", "--ttl", "1h")
	other, _ := e.issue("--kind", "custom", "--purpose", "e2e kept", "--ttl", "1h")
	const reason = `key leaked, rotated "now"`
	e.mustDo("revoke", revoked, "--reason", reason)

	t.Run("csv", func(t *testing.T) {
		out := e.mustDo("list", "--revoked", "--format", "csv")
		if first, _, _ := strings.Cut(out, "\n"); first != csvHeader {
			t.Fatalf("CSV header %q, want %q", first, csvHeader)
		}
		rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
		if err != nil {
			t.Fatalf("CSV does not parse: %v\n%s", err, out)
		}
		if len(rows) != 2 {
			t.Fatalf("CSV has %d rows, want the header and one revoked id:\n%s", len(rows), out)
		}
		row := rows[1]
		if row[0] != revoked || row[1] != kid || row[3] != reason {
			t.Errorf("CSV row %q, want id %s, kid %s, reason %q", row, revoked, kid, reason)
		}
		at, err := time.Parse(time.RFC3339, row[2])
		if err != nil || !strings.HasSuffix(row[2], "Z") || time.Since(at) > time.Minute || at.After(time.Now().Add(time.Minute)) {
			t.Errorf("revoked_at %q is not a recent RFC 3339 UTC time (%v)", row[2], err)
		}
		if strings.Contains(out, other) {
			t.Errorf("CSV lists the tag that was not revoked:\n%s", out)
		}
	})

	t.Run("falcon regex", func(t *testing.T) {
		out := e.mustDo("list", "--revoked", "--format", "falcon")
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) != 1 {
			t.Fatalf("want one regex, got %d lines:\n%s", len(lines), out)
		}
		// Custom IOA matches the whole command line, so anchor like Falcon.
		re, err := regexp.Compile(`^(?:` + lines[0] + `)$`)
		if err != nil {
			t.Fatalf("the regex does not compile: %v\n%s", err, lines[0])
		}
		for _, cl := range []string{
			"agent-tag run --tag " + revoked + " -- claude",
			"agent-tag run --tag=" + revoked + " -- claude",
			`"C:\Program Files\agent-tag\agent-tag.exe" run --tag ` + revoked + ` -- claude.exe --resume`,
		} {
			if !re.MatchString(cl) {
				t.Errorf("the regex does not match %q:\n%s", cl, lines[0])
			}
		}
		for _, cl := range []string{
			"agent-tag run --tag " + other + " -- claude",
			"agent-tag run --tag=" + other + " -- claude",
			"agent-tag run -- claude",
		} {
			if re.MatchString(cl) {
				t.Errorf("the regex matches %q, which names no revoked tag", cl)
			}
		}
	})

	t.Run("elastic bulk lines", func(t *testing.T) {
		out := e.mustDo("list", "--revoked", "--format", "elastic")
		if !strings.HasSuffix(out, "\n") {
			t.Error("the bulk body must end with a newline")
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		if len(lines) != 2 {
			t.Fatalf("want an action line and a document, got %d lines:\n%s", len(lines), out)
		}
		var action struct {
			Index struct {
				Index string `json:"_index"`
				ID    string `json:"_id"`
			} `json:"index"`
		}
		if err := json.Unmarshal([]byte(lines[0]), &action); err != nil {
			t.Fatalf("action line: %v\n%s", err, lines[0])
		}
		if action.Index.Index != "agent-tag-revoked" || action.Index.ID != revoked {
			t.Errorf("action line %s, want index agent-tag-revoked and _id %s", lines[0], revoked)
		}
		var doc struct {
			Timestamp string `json:"@timestamp"`
			Event     struct {
				Kind     string   `json:"kind"`
				Category []string `json:"category"`
				Type     []string `json:"type"`
				Dataset  string   `json:"dataset"`
			} `json:"event"`
			Threat struct {
				Indicator struct {
					Type        string `json:"type"`
					Name        string `json:"name"`
					Provider    string `json:"provider"`
					FirstSeen   string `json:"first_seen"`
					Description string `json:"description"`
				} `json:"indicator"`
			} `json:"threat"`
			AgentTag struct {
				TagID     string `json:"tag_id"`
				TagArg    string `json:"tag_arg"`
				KID       string `json:"kid"`
				RevokedAt string `json:"revoked_at"`
				Reason    string `json:"reason"`
			} `json:"agent_tag"`
		}
		if err := json.Unmarshal([]byte(lines[1]), &doc); err != nil {
			t.Fatalf("document line: %v\n%s", err, lines[1])
		}
		at := doc.AgentTag
		if at.TagID != revoked || at.TagArg != "--tag="+revoked || at.KID != kid || at.Reason != reason {
			t.Errorf("agent_tag fields wrong: %+v", at)
		}
		if _, err := time.Parse(time.RFC3339, at.RevokedAt); err != nil || doc.Timestamp != at.RevokedAt || doc.Threat.Indicator.FirstSeen != at.RevokedAt {
			t.Errorf("times: @timestamp %q, first_seen %q, revoked_at %q", doc.Timestamp, doc.Threat.Indicator.FirstSeen, at.RevokedAt)
		}
		if doc.Event.Kind != "enrichment" || !reflect.DeepEqual(doc.Event.Type, []string{"indicator"}) || !reflect.DeepEqual(doc.Event.Category, []string{"threat"}) || doc.Event.Dataset != "agent_tag.revoked" {
			t.Errorf("event fields wrong: %+v", doc.Event)
		}
		ind := doc.Threat.Indicator
		if ind.Type != "process" || ind.Name != revoked || ind.Provider != "agent-tag" || ind.Description != reason {
			t.Errorf("threat.indicator fields wrong: %+v", ind)
		}
		if strings.Contains(out, other) {
			t.Errorf("the bulk body names the tag that was not revoked:\n%s", out)
		}
	})

	t.Run("existing formats and flag errors", func(t *testing.T) {
		if out := e.mustDo("list", "--revoked", "--cdb"); out != revoked+":revoked\n" {
			t.Errorf("--cdb printed %q", out)
		}
		var listed []struct {
			ID, KID, RevokedAt, Reason string
		}
		if err := json.Unmarshal([]byte(e.mustDo("list", "--revoked", "--json")), &listed); err != nil || len(listed) != 1 || listed[0].ID != revoked {
			t.Errorf("--json printed %+v (%v)", listed, err)
		}
		if out := e.mustDo("list", "--revoked"); !strings.Contains(out, revoked) || !strings.Contains(out, "TAG ID") {
			t.Errorf("the table lacks the revoked id:\n%s", out)
		}
		if out := e.mustDo("list", "--revoked", "--format", "text"); !strings.Contains(out, revoked) {
			t.Errorf("--format text lacks the revoked id:\n%s", out)
		}
		for _, args := range [][]string{
			{"list", "--revoked", "--format", "csv", "--json"},
			{"list", "--revoked", "--format", "csv", "--cdb"},
			{"list", "--format", "csv"},
			{"list", "--revoked", "--format", "xml"},
			{"list", "--revoked", "--format", "falcon", "--max-pattern", "10"},
		} {
			if _, errs, code := e.do(args...); code != 2 || errs == "" {
				t.Errorf("agent-tag %v exited %d (want 2) with %q", args, code, errs)
			}
		}
	})
}

// TestListRevokedEmpty checks the formats when nothing is revoked: the CSV is
// just its header, and the Falcon and Elastic formats print nothing on stdout
// (an empty regex alternation would match every command line) and say why on
// stderr, with exit 0 as before.
func TestListRevokedEmpty(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	if out := e.mustDo("list", "--revoked", "--format", "csv"); out != csvHeader+"\n" {
		t.Errorf("empty CSV is %q", out)
	}
	for _, f := range []string{"falcon", "elastic", "cdb"} {
		out, _, code := e.do("list", "--revoked", "--format", f)
		if f == "cdb" {
			// --cdb is a flag, not a --format value, and takes the same path.
			out, _, code = e.do("list", "--revoked", "--cdb")
		}
		if code != 0 || out != "" {
			t.Errorf("empty %s: exit %d, stdout %q", f, code, out)
		}
	}
	for _, f := range []string{"falcon", "elastic"} {
		if _, errs, _ := e.do("list", "--revoked", "--format", f); !strings.Contains(errs, "no revoked tags") {
			t.Errorf("empty %s: stderr %q lacks the message", f, errs)
		}
	}
	if _, errs, code := e.do("list", "--revoked"); code != 0 || !strings.Contains(errs, "no revoked tags") {
		t.Errorf("empty table: exit %d, stderr %q", code, errs)
	}
}

// TestListRevokedLongList revokes enough tags that the Falcon regex has to be
// split: every line stays within --max-pattern, no id is lost or split, and
// each line is a regex of its own.
func TestListRevokedLongList(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	var ids []string
	for i := 0; i < 12; i++ {
		id, _ := e.issue("--kind", "custom", "--purpose", "e2e long list", "--ttl", "1h")
		e.mustDo("revoke", id)
		ids = append(ids, id)
	}
	sort.Strings(ids)

	const limit = 200
	out := e.mustDo("list", "--revoked", "--format", "falcon", "--max-pattern", "200")
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("12 ids fit one regex of %d characters?\n%s", limit, out)
	}
	var res []*regexp.Regexp
	for _, l := range lines {
		if len(l) > limit {
			t.Errorf("a regex is %d characters, over --max-pattern %d: %s", len(l), limit, l)
		}
		re, err := regexp.Compile(`^(?:` + l + `)$`)
		if err != nil {
			t.Fatalf("regex does not compile: %v\n%s", err, l)
		}
		res = append(res, re)
	}
	for _, id := range ids {
		hits := 0
		for _, re := range res {
			if re.MatchString("agent-tag run --tag " + id + " -- claude") {
				hits++
			}
		}
		if hits != 1 {
			t.Errorf("tag %s matches %d of the %d regexes, want exactly one", id, hits, len(res))
		}
	}
	if one := e.mustDo("list", "--revoked", "--format", "falcon"); strings.Count(one, "\n") != 1 {
		t.Errorf("with the default limit 12 ids should fit one regex:\n%s", one)
	}
	// The default order is the sorted id order, for the CSV too.
	rows, err := csv.NewReader(strings.NewReader(e.mustDo("list", "--revoked", "--format", "csv"))).ReadAll()
	if err != nil || len(rows) != len(ids)+1 {
		t.Fatalf("CSV: %d rows (%v), want %d", len(rows), err, len(ids)+1)
	}
	for i, id := range ids {
		if rows[i+1][0] != id {
			t.Errorf("CSV row %d is %s, want %s", i+1, rows[i+1][0], id)
		}
	}
}
