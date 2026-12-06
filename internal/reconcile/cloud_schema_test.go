package reconcile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// docs/schema/reconcile.schema.json documents the cloud member, so it must
// name exactly the members the Go types write.
func TestCloudSchemaMatchesTypes(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "schema", "reconcile.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	type obj struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	type list struct {
		Items obj `json:"items"`
	}
	var schema struct {
		Properties struct {
			Cloud struct {
				Properties struct {
					Counts   obj  `json:"counts"`
					Sessions list `json:"sessions"`
					Commits  list `json:"commits"`
					Repos    list `json:"repos"`
					Findings list `json:"findings"`
				} `json:"properties"`
			} `json:"cloud"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	members := func(v any) []string {
		var out []string
		typ := reflect.TypeOf(v)
		for i := range typ.NumField() {
			out = append(out, strings.Split(typ.Field(i).Tag.Get("json"), ",")[0])
		}
		sort.Strings(out)
		return out
	}
	keys := func(m map[string]json.RawMessage) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	p := schema.Properties.Cloud.Properties
	for name, c := range map[string]struct {
		got  []string
		want any
	}{
		"counts":   {keys(p.Counts.Properties), CloudCounts{}},
		"sessions": {keys(p.Sessions.Items.Properties), CloudSession{}},
		"commits":  {keys(p.Commits.Items.Properties), CloudCommit{}},
		"repos":    {keys(p.Repos.Items.Properties), CloudRepo{}},
		"findings": {keys(p.Findings.Items.Properties), CloudFinding{}},
	} {
		if want := members(c.want); !reflect.DeepEqual(c.got, want) {
			t.Errorf("the schema documents the %s members %v, the Go type writes %v", name, c.got, want)
		}
	}
	var top map[string]json.RawMessage
	var doc struct {
		Properties struct {
			Cloud struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"cloud"`
		} `json:"properties"`
	}
	_ = json.Unmarshal(data, &doc)
	top = doc.Properties.Cloud.Properties
	if got, want := keys(top), members(Cloud{}); !reflect.DeepEqual(got, want) {
		t.Errorf("the schema documents the cloud members %v, Cloud writes %v", got, want)
	}
}

// docs/schema/reconcile.schema.json documents the egress member too.
func TestEgressSchemaMatchesTypes(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "schema", "reconcile.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	type obj struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	type list struct {
		Items obj `json:"items"`
	}
	var schema struct {
		Properties struct {
			Egress struct {
				Properties struct {
					Counts   obj  `json:"counts"`
					Hosts    list `json:"hosts"`
					Findings list `json:"findings"`
				} `json:"properties"`
			} `json:"egress"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	members := func(v any) []string {
		var out []string
		typ := reflect.TypeOf(v)
		for i := range typ.NumField() {
			out = append(out, strings.Split(typ.Field(i).Tag.Get("json"), ",")[0])
		}
		sort.Strings(out)
		return out
	}
	keys := func(m map[string]json.RawMessage) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	p := schema.Properties.Egress.Properties
	for name, c := range map[string]struct {
		got  []string
		want any
	}{
		"counts":   {keys(p.Counts.Properties), EgressCounts{}},
		"hosts":    {keys(p.Hosts.Items.Properties), EgressHost{}},
		"findings": {keys(p.Findings.Items.Properties), EgressFinding{}},
	} {
		if want := members(c.want); !reflect.DeepEqual(c.got, want) {
			t.Errorf("the schema documents the %s members %v, the Go type writes %v", name, c.got, want)
		}
	}
}
