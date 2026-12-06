package wazuhdash

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const committed = "../../deploy/wazuh/dashboard/agent-tag.ndjson"

// The committed file is what Build returns. WAZUHDASH_UPDATE=1 go test ./internal/wazuhdash rewrites it.
func TestCommittedFileIsCurrent(t *testing.T) {
	want := Build()
	if os.Getenv("WAZUHDASH_UPDATE") != "" {
		if err := os.MkdirAll(filepath.Dir(committed), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(committed, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(committed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("deploy/wazuh/dashboard/agent-tag.ndjson is out of date: run WAZUHDASH_UPDATE=1 go test ./internal/wazuhdash")
	}
}

type saved struct {
	ID         string                     `json:"id"`
	Type       string                     `json:"type"`
	Attributes map[string]json.RawMessage `json:"attributes"`
	References []struct {
		Name, Type, ID string
	} `json:"references"`
}

// Every line is a saved object whose embedded JSON parses, every reference resolves inside the file or to the
// index pattern of Wazuh, and every query names only rule groups the rules file defines.
func TestStructure(t *testing.T) {
	lines := strings.Split(strings.TrimRight(string(Build()), "\n"), "\n")
	ids := map[string]string{}
	var objs []saved
	for i, l := range lines[:len(lines)-1] {
		var o saved
		if err := json.Unmarshal([]byte(l), &o); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		if _, dup := ids[o.ID]; dup || o.ID == "" {
			t.Errorf("line %d: id %q is empty or used twice", i+1, o.ID)
		}
		ids[o.ID] = o.Type
		objs = append(objs, o)
	}
	var summary struct{ ExportedCount int }
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &summary); err != nil || summary.ExportedCount != len(objs) {
		t.Errorf("summary line %q does not count %d objects", lines[len(lines)-1], len(objs))
	}

	rules, err := os.ReadFile("../../rules/wazuh/agent-tag_rules.xml")
	if err != nil {
		t.Fatal(err)
	}
	groupRe := regexp.MustCompile(`rule\.groups:(\w+)`)
	embedded := func(o saved, path ...string) json.RawMessage {
		raw := o.Attributes[path[0]]
		for _, p := range path[1:] {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatalf("%s: %s: %v", o.ID, p, err)
			}
			raw = m[p]
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("%s: %v does not hold a string: %v", o.ID, path, err)
		}
		if !json.Valid([]byte(s)) {
			t.Fatalf("%s: %v holds no JSON: %s", o.ID, path, s)
		}
		return json.RawMessage(s)
	}
	for _, o := range objs {
		for _, r := range o.References {
			switch {
			case r.Type == "index-pattern" && r.ID == IndexPattern:
			case ids[r.ID] == r.Type:
			default:
				t.Errorf("%s: reference %s %q resolves to nothing", o.ID, r.Type, r.ID)
			}
		}
		switch o.Type {
		case "visualization":
			embedded(o, "visState")
			embedded(o, "uiStateJSON")
		case "dashboard":
			var panels []struct{ PanelRefName string }
			if err := json.Unmarshal(embedded(o, "panelsJSON"), &panels); err != nil || len(panels) == 0 {
				t.Errorf("%s: panelsJSON: %v", o.ID, err)
			}
			for _, p := range panels {
				found := false
				for _, r := range o.References {
					found = found || r.Name == p.PanelRefName
				}
				if !found {
					t.Errorf("%s: panel %s has no reference", o.ID, p.PanelRefName)
				}
			}
		}
		if _, ok := o.Attributes["kibanaSavedObjectMeta"]; !ok {
			continue
		}
		src := embedded(o, "kibanaSavedObjectMeta", "searchSourceJSON")
		for _, m := range groupRe.FindAllStringSubmatch(string(src), -1) {
			if m[1] != "agent_tag" && !strings.Contains(string(rules), m[1]) {
				t.Errorf("%s: the query names the rule group %q that no rule has", o.ID, m[1])
			}
		}
	}
	if len(objs) == 0 || objs[len(objs)-1].Type != "dashboard" {
		t.Error("the file does not end with the dashboard")
	}
}
