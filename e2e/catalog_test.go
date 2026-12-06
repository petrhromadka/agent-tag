package e2e

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/catalog"
)

// catalogRow is one agent of 'agent-tag catalog --json'.
type catalogRow struct {
	Kind         string   `json:"kind"`
	Name         string   `json:"name"`
	Class        string   `json:"class"`
	ProcessNames []string `json:"process_names"`
	LLMDomains   []string `json:"llm_domains"`
	Executables  []struct {
		OS   string `json:"os"`
		Path string `json:"path"`
	} `json:"executables"`
	Attach struct {
		Mechanism   string   `json:"mechanism"`
		Integrate   string   `json:"integrate"`
		Enforcement string   `json:"enforcement"`
		FailClosed  bool     `json:"fail_closed"`
		Bypass      []string `json:"bypass"`
	} `json:"attach"`
}

// TestCatalogCommand runs 'agent-tag catalog' the way a person and a script
// do: the table, --json, search with several terms, show, and the failures.
func TestCatalogCommand(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	want := catalog.Default()

	t.Run("table", func(t *testing.T) {
		e.t = t
		out := e.mustDo("catalog")
		lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
		if !strings.HasPrefix(lines[0], "KIND") || !strings.Contains(lines[0], "ATTACH") {
			t.Errorf("header %q", lines[0])
		}
		for _, a := range want.Agents {
			if !strings.Contains(out, a.Kind) || !strings.Contains(out, a.Name) {
				t.Errorf("the table does not list %s (%s)", a.Kind, a.Name)
			}
		}
		if !strings.Contains(out, "agent-tag catalog show <kind>") {
			t.Errorf("the table has no pointer to 'show':\n%s", out)
		}
	})

	t.Run("json", func(t *testing.T) {
		e.t = t
		var rows []catalogRow
		if err := json.Unmarshal([]byte(e.mustDo("catalog", "--json")), &rows); err != nil {
			t.Fatal(err)
		}
		if len(rows) != len(want.Agents) {
			t.Fatalf("%d agents in the JSON, %d in the catalog", len(rows), len(want.Agents))
		}
		for i, r := range rows {
			a := want.Agents[i]
			if r.Kind != a.Kind || r.Name != a.Name || r.Class != a.ClassOf() {
				t.Errorf("row %d: %+v, want %s %s %s", i, r, a.Kind, a.Name, a.ClassOf())
			}
			if r.Attach.Mechanism == "" || r.Attach.Enforcement == "" {
				t.Errorf("%s: no attach support stated: %+v", r.Kind, r.Attach)
			}
			if r.Attach.Integrate != "" && len(r.Attach.Bypass) == 0 {
				t.Errorf("%s: a hook with no word on how it can be bypassed", r.Kind)
			}
		}
	})

	t.Run("search", func(t *testing.T) {
		e.t = t
		var rows []catalogRow
		if err := json.Unmarshal([]byte(e.mustDo("catalog", "search", "anthropic", "--json")), &rows); err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 || rows[0].Kind != "claude-code" {
			t.Errorf("search anthropic: %+v", rows)
		}
		// every term must match, in any field
		both := e.mustDo("catalog", "search", "cli", "chatgpt.com", "--json")
		if err := json.Unmarshal([]byte(both), &rows); err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].Kind != "codex" {
			t.Errorf("search cli chatgpt.com: %+v, want only codex", rows)
		}
		out, errs, code := e.do("catalog", "search", "no-such-agent-anywhere")
		if code != 1 || out != "" || !strings.Contains(errs, "no agent in the catalog matches") {
			t.Errorf("a search without a match: exit %d, stdout %q, stderr %q", code, out, errs)
		}
		out, _, code = e.do("catalog", "search", "no-such-agent-anywhere", "--json")
		if code != 1 || strings.TrimSpace(out) != "[]" {
			t.Errorf("a JSON search without a match: exit %d, stdout %q (want [] and status 1)", code, out)
		}
	})

	t.Run("filters", func(t *testing.T) {
		e.t = t
		var rows []catalogRow
		if err := json.Unmarshal([]byte(e.mustDo("catalog", "--attach", "--json")), &rows); err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			t.Fatal("--attach lists nothing")
		}
		for _, r := range rows {
			if r.Attach.Integrate == "" {
				t.Errorf("--attach lists %s, which has no hook", r.Kind)
			}
		}
		_, errs, code := e.do("catalog", "--class", "toaster")
		if code != 2 || !strings.Contains(errs, "--class must be") {
			t.Errorf("a bad class: exit %d, stderr %q", code, errs)
		}
	})

	t.Run("show", func(t *testing.T) {
		e.t = t
		out := e.mustDo("catalog", "show", "claude-code")
		for _, s := range []string{"Claude Code (claude-code)", "processes", "claude, claude.exe", "api.anthropic.com", "attach", "agent-tag integrate claude-code", "bypass", "sources"} {
			if !strings.Contains(out, s) {
				t.Errorf("show claude-code lacks %q:\n%s", s, out)
			}
		}
		var one catalogRow
		if err := json.Unmarshal([]byte(e.mustDo("catalog", "show", "codex", "--json")), &one); err != nil || one.Kind != "codex" {
			t.Errorf("show --json: %+v (%v)", one, err)
		}
		_, errs, code := e.do("catalog", "show", "no-such-agent")
		if code != 127 || !strings.Contains(errs, "no agent with kind") {
			t.Errorf("show of an unknown kind: exit %d, stderr %q", code, errs)
		}
		if _, _, code := e.do("catalog", "show"); code != 2 {
			t.Errorf("show without a kind: exit %d, want 2", code)
		}
	})

	t.Run("custom catalog", func(t *testing.T) {
		e.t = t
		path := t.TempDir() + "/c.json"
		writeFile(t, path, `{"v":2,"agents":[{"kind":"mine","name":"My Agent","process_names":["mine"],"cmdline_markers":[],"shims":[],"signers":[],"llm_domains":[]}],"launchers":[],"interpreters":[],"script_hosts":[],"llm_api_domains":[],"browsers":[],"editors":[]}`)
		out := e.mustDo("catalog", "--catalog", path)
		if !strings.Contains(out, "mine") || strings.Contains(out, "claude-code") {
			t.Errorf("--catalog did not replace the built-in catalog:\n%s", out)
		}
		if !strings.Contains(out, "none (run, wrap)") {
			t.Errorf("an agent without a statement about attach must say none:\n%s", out)
		}
	})
}
