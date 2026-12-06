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

// docs/schema/reconcile.schema.json documents the actions member, so it must
// name exactly the members the Go types write.
func TestActionsSchemaMatchesTypes(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "schema", "reconcile.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties struct {
			Actions struct {
				Properties struct {
					Launches struct {
						Items struct {
							Properties map[string]json.RawMessage `json:"properties"`
						} `json:"items"`
					} `json:"launches"`
					Findings struct {
						Items struct {
							Properties map[string]json.RawMessage `json:"properties"`
						} `json:"items"`
					} `json:"findings"`
				} `json:"properties"`
			} `json:"actions"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	members := func(v any) []string {
		var out []string
		typ := reflect.TypeOf(v)
		for i := 0; i < typ.NumField(); i++ {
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
	if got, want := keys(schema.Properties.Actions.Properties.Launches.Items.Properties), members(ActionLaunch{}); !reflect.DeepEqual(got, want) {
		t.Errorf("the schema documents the launch members %v, ActionLaunch writes %v", got, want)
	}
	if got, want := keys(schema.Properties.Actions.Properties.Findings.Items.Properties), members(ActionFinding{}); !reflect.DeepEqual(got, want) {
		t.Errorf("the schema documents the finding members %v, ActionFinding writes %v", got, want)
	}
}
