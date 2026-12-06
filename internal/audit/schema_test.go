package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The schema in docs/schema documents the record, so it must name exactly the
// members of Record, the same enumerations and the same limits: no validator
// is a dependency of the project, so this test compares them.
func TestSchemaMatchesRecord(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "schema", "action-record.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		AdditionalProperties bool                       `json:"additionalProperties"`
		Required             []string                   `json:"required"`
		Properties           map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	var members []string
	typ := reflect.TypeOf(Record{})
	for i := range typ.NumField() {
		members = append(members, strings.Split(typ.Field(i).Tag.Get("json"), ",")[0])
	}
	var documented []string
	for k := range schema.Properties {
		documented = append(documented, k)
	}
	sort.Strings(members)
	sort.Strings(documented)
	if !reflect.DeepEqual(members, documented) {
		t.Errorf("Record has the members %v, the schema documents %v", members, documented)
	}
	if schema.AdditionalProperties {
		t.Error("the schema allows members that Record does not have")
	}
	if !reflect.DeepEqual(schema.Required, []string{"v", "time", "phase", "tool", "decision"}) {
		t.Errorf("required members %v: Decode refuses a record without v, time, phase, tool and decision", schema.Required)
	}
	enum := func(name string) []string {
		var p struct {
			Enum  []string `json:"enum"`
			Items struct {
				Enum []string `json:"enum"`
			} `json:"items"`
		}
		if err := json.Unmarshal(schema.Properties[name], &p); err != nil {
			t.Fatal(err)
		}
		return append(p.Enum, p.Items.Enum...)
	}
	for name, want := range map[string][]string{
		"phase":      {Pre, Post},
		"decision":   {Allow, Deny, DeniedScope, DeniedRule, DeniedHalt, DeniedAuthZEN, Ask},
		"authzen":    {AuthZENAllow, AuthZENDeny, AuthZENWouldDeny, AuthZENError},
		"scope":      {ScopeDenied, ScopeWouldDeny, ScopeCannotTell},
		"approval":   {ApprovalRequired, ApprovalGranted},
		"status":     {StatusOK, StatusError, StatusUnknown},
		"tool_class": {ClassShell, ClassFile, ClassMCP, ClassWeb, ClassOther, ClassPrompt},
		"source":     {SourceHook, SourceOTel},
		"truncated":  {NoteInput, NoteArgs, NoteSummary, NoteTool, NoteDigestRaw},
	} {
		if got := enum(name); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the schema lists %v, the code %v", name, got, want)
		}
	}
	limit := func(name string) int {
		var p struct {
			MaxLength int `json:"maxLength"`
		}
		_ = json.Unmarshal(schema.Properties[name], &p)
		return p.MaxLength
	}
	for name, want := range map[string]int{"tool": MaxTool, "mcp_server": MaxTool, "mcp_tool": MaxTool, "event": MaxTool,
		"summary": MaxSummary, "session_id": MaxID, "call_id": MaxID, "args": MaxArgs, "approval_rule": MaxTool,
		"scope_by": MaxTool, "scope_matcher": MaxTool, "scope_detail": MaxSummary, "authzen_reason": MaxSummary} {
		if got := limit(name); got != want {
			t.Errorf("%s: the schema limits it to %d bytes, the code to %d", name, got, want)
		}
	}
}
