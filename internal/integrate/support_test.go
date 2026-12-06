package integrate

import (
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/catalog"
)

const testTag = "agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef"

func supportOptions(agent, osName string, managed bool) Options {
	o := Options{Agent: agent, TagID: testTag, KID: "56475aa75463474c0285df5dbf2bcab7", Bin: "/usr/local/bin/agent-tag", OS: osName, Managed: managed}
	if osName == "windows" {
		o.Bin = `C:\Program Files\agent-tag\agent-tag.exe`
	}
	return o
}

// Every catalog agent has a statement about how it can be attached, in
// catalog order, and nothing else does: adding an agent to catalog/agents.json
// forces a decision here, and an agent that leaves the catalog leaves this
// table.
func TestSupportCoversTheCatalog(t *testing.T) {
	cat, err := catalog.Load("../../catalog/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	sup := Supports()
	if len(sup) != len(cat.Agents) {
		t.Fatalf("support.go has %d entries, the catalog %d agents", len(sup), len(cat.Agents))
	}
	for i, a := range cat.Agents {
		s := sup[i]
		if s.Kind != a.Kind {
			t.Errorf("entry %d is %s, the catalog's agent %d is %s (keep the catalog's order)", i+1, s.Kind, i+1, a.Kind)
		}
		if (s.Mechanism == MechNone) != (s.Integrate == "") {
			t.Errorf("%s: mechanism %q with integrate %q", s.Kind, s.Mechanism, s.Integrate)
		}
		if s.Mechanism == MechNone && (s.Enforcement != NotApplicable || s.Note == "") {
			t.Errorf("%s: an agent without a hook has enforcement %q and note %q: want %q and a note", s.Kind, s.Enforcement, s.Note, NotApplicable)
		}
		if s.Hooked() && (s.Event == "" || len(s.Bypass) == 0) {
			t.Errorf("%s: a hook needs its event and the ways around it", s.Kind)
		}
		if s.Enforcement == EnforcedManaged && !s.Machine {
			t.Errorf("%s: enforced without a machine-wide level", s.Kind)
		}
		// A class "extension" or "editor" has no process of its own to attach to.
		if (a.Class == catalog.ClassExtension || a.Class == catalog.ClassEditor) && s.Hooked() {
			t.Errorf("%s: class %s has no process of its own, so it cannot have an attach hook", s.Kind, a.Class)
		}
	}
}

// Support, Agents() and the plans agree: every integrate name has a support
// entry and the other way round, --managed works exactly where the agent has
// a machine-wide level, Plan.Enforced is true exactly for the agents the
// table calls enforced, and --fail-closed is accepted exactly where the table
// says it blocks something.
func TestSupportMatchesPlans(t *testing.T) {
	names := map[string]bool{}
	for _, a := range Agents() {
		names[a] = true
		if _, ok := SupportFor(a); !ok {
			t.Errorf("integrate agent %s has no entry in support.go", a)
		}
	}
	for _, s := range Supports() {
		if s.Integrate != "" && !names[s.Integrate] {
			t.Errorf("%s: integrate name %s is not in Agents()", s.Kind, s.Integrate)
		}
		if s.Integrate == "" {
			continue
		}
		user, err := Generate(supportOptions(s.Integrate, "linux", false))
		if err != nil {
			t.Errorf("%s: user plan: %v", s.Kind, err)
			continue
		}
		if user.Enforced {
			t.Errorf("%s: a per-user plan must never be enforced", s.Kind)
		}
		managed, err := Generate(supportOptions(s.Integrate, "linux", true))
		switch {
		case s.Machine && err != nil:
			t.Errorf("%s: has a machine-wide level but --managed fails: %v", s.Kind, err)
		case !s.Machine && (err == nil || !strings.Contains(err.Error(), "no administrator-owned location")):
			t.Errorf("%s: has no machine-wide level, so --managed must be refused with that reason, got %v", s.Kind, err)
		case s.Machine && managed.Enforced != (s.Enforcement == EnforcedManaged):
			t.Errorf("%s: support says %q but the managed plan has Enforced=%v", s.Kind, s.Enforcement, managed.Enforced)
		}
		o := supportOptions(s.Integrate, "linux", false)
		o.FailClosed = true
		_, err = Generate(o)
		if (err == nil) != s.FailClosed {
			t.Errorf("%s: support says fail-closed=%v, --fail-closed gave %v", s.Kind, s.FailClosed, err)
		}
	}
	// Crush's system-wide file exists on Unix only.
	if _, err := Generate(supportOptions(Crush, "windows", true)); err == nil {
		t.Error("crush --managed --os windows must be refused")
	}
}

// Every plan names the files it generates uniquely (they are written into
// one --out directory), puts the tag and the attach command in the hook, and
// ends its enforcement paragraph with the honest status line.
func TestPlansAreComplete(t *testing.T) {
	for _, agent := range Agents() {
		for _, osName := range []string{"linux", "darwin", "windows"} {
			p, err := Generate(supportOptions(agent, osName, false))
			if err != nil {
				t.Errorf("%s %s: %v", agent, osName, err)
				continue
			}
			names := map[string]bool{}
			joined := ""
			var joinedSb120 strings.Builder
			for _, f := range p.Files {
				if names[f.Name] {
					t.Errorf("%s %s: two files named %s", agent, osName, f.Name)
				}
				names[f.Name] = true
				if f.Dest == "" || f.Note == "" {
					t.Errorf("%s %s: file %s lacks its destination or install note", agent, osName, f.Name)
				}
				joinedSb120.WriteString(string(f.Content))
			}
			joined += joinedSb120.String()
			if !strings.Contains(joined, testTag) || !strings.Contains(joined, "attach") {
				t.Errorf("%s %s: no attach command with the tag in the generated files", agent, osName)
			}
			if !strings.Contains(p.Enforcement, "live installation") {
				t.Errorf("%s %s: the enforcement text does not say it is untested", agent, osName)
			}
			if len(p.Notes) == 0 {
				t.Errorf("%s %s: no notes", agent, osName)
			}
		}
	}
}

// Every catalog agent states whether it has tool-call hooks: an agent that has
// them names the vendor documentation and the events, an agent that has none
// says why, and an agent without any hook or plugin cannot have tool hooks
// generated for it.
func TestToolHooksTable(t *testing.T) {
	supported := 0
	for _, s := range Supports() {
		tl := s.Tools
		switch {
		case tl.Supported():
			supported++
			if !s.Hooked() {
				t.Errorf("%s: tool hooks without an attach hook to generate them next to", s.Kind)
			}
			if !strings.HasPrefix(tl.Source, "https://") || tl.Note == "" || len(tl.Post) == 0 {
				t.Errorf("%s: tool hooks need a documentation URL, their limits and an after-tool event: %+v", s.Kind, tl)
			}
			seen := map[string]bool{}
			for _, e := range tl.Events() {
				if seen[e] || e == "" {
					t.Errorf("%s: event %q is empty or listed twice", s.Kind, e)
				}
				seen[e] = true
			}
		default:
			if tl.Note == "" || tl.Source != "" || tl.Pre != "" || len(tl.Post) > 0 {
				t.Errorf("%s: an agent without tool hooks says why, and nothing else: %+v", s.Kind, tl)
			}
			if s.Hooked() {
				t.Errorf("%s: has an attach hook and no tool hooks: say what its documentation lacks, or add them", s.Kind)
			}
		}
	}
	if supported != 17 {
		t.Errorf("%d agents have tool hooks, want 17 (every hooked agent)", supported)
	}
}

// 'integrate --audit' puts one command per tool event into the generated
// files, with the tag, the agent and (only on request) --record-args, for
// every agent that has tool hooks, and refuses the others; without --audit
// nothing of it is generated.
func TestAuditPlans(t *testing.T) {
	for _, s := range Supports() {
		if s.Integrate == "" {
			o := supportOptions(ClaudeCode, "linux", false)
			o.Agent, o.Audit = s.Kind, true
			if _, err := Generate(o); err == nil {
				t.Errorf("%s: --audit for an agent without a hook was accepted", s.Kind)
			}
			continue
		}
		for _, osName := range []string{"linux", "darwin", "windows"} {
			for _, record := range []bool{false, true} {
				o := supportOptions(s.Integrate, osName, false)
				o.Audit, o.RecordArgs = true, record
				plan, err := Generate(o)
				if err != nil {
					t.Errorf("%s %s: %v", s.Integrate, osName, err)
					continue
				}
				var joined strings.Builder
				for _, f := range plan.Files {
					joined.Write(f.Content)
				}
				text := joined.String()
				for _, e := range s.Tools.Events() {
					if !strings.Contains(text, e) {
						t.Errorf("%s %s: the event %s is not in the generated files", s.Integrate, osName, e)
					}
				}
				if strings.Count(text, "hook") < len(s.Tools.Events()) || !strings.Contains(text, testTag) {
					t.Errorf("%s %s: too few tool hook commands, or no tag", s.Integrate, osName)
				}
				if got := strings.Contains(text, "--record-args"); got != record {
					t.Errorf("%s %s: --record-args in the files is %v, want %v", s.Integrate, osName, got, record)
				}
				if !strings.Contains(strings.Join(plan.Notes, "\n"), "Tool hooks (--audit)") {
					t.Errorf("%s %s: no note about the tool hooks", s.Integrate, osName)
				}
				plain, _ := Generate(supportOptions(s.Integrate, osName, false))
				for _, f := range plain.Files {
					if strings.Contains(string(f.Content), "ToolUse") || strings.Contains(string(f.Content), "BeforeTool") || strings.Contains(string(f.Content), "tool.") {
						t.Errorf("%s %s: tool hooks in a plan that did not ask for --audit", s.Integrate, osName)
					}
				}
				if sup := supportOptions(s.Integrate, osName, true); s.Machine && !(s.Integrate == Crush && osName == "windows") {
					sup.Audit = true
					if _, err := Generate(sup); err != nil {
						t.Errorf("%s %s managed: %v", s.Integrate, osName, err)
					}
				}
			}
		}
	}
	o := supportOptions(ClaudeCode, "linux", false)
	o.RecordArgs = true
	if _, err := Generate(o); err == nil || !strings.Contains(err.Error(), "--record-args needs --audit") {
		t.Errorf("--record-args without --audit: %v", err)
	}
}
