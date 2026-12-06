package rulegen

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/framework"
)

func TestSigmaTag(t *testing.T) {
	for id, want := range map[string]string{
		"AML.T0074":     "atlas.aml.t0074",
		"AML.T0034.002": "atlas.aml.t0034.002",
		"AML.M0013":     "atlas.aml.m0013",
		"ASI03":         "owasp.agentic2026.asi03",
		"LLM06:2025":    "owasp.llm2025.llm06",
		"NHI10:2025":    "owasp.nhi2025.nhi10",
	} {
		if got := SigmaTag(id); got != want {
			t.Errorf("SigmaTag(%q) = %q, want %q", id, got, want)
		}
	}
}

// TestElasticThreat: a rule gets a MITRE ATLAS threat entry per tactic, the
// OWASP ids and the mitigations as tags, its other members untouched and in
// their order, and a second run changes nothing.
func TestElasticThreat(t *testing.T) {
	fw := framework.Default()
	line := `{"rule_id":"agent-tag-revoked-tag-launch","name":"n","description":"has \"quotes\" and <angle> & more","tags":["agent-tag","Use Case: Threat Detection","OWASP LLM: LLM01:2025"],"risk_score":73}`
	out, err := rewriteElasticFrameworks("elastic/revoked-tag.ndjson", line+"\n", fw)
	if err != nil {
		t.Fatal(err)
	}
	out = strings.TrimSuffix(out, "\n")
	var rule struct {
		Name   string   `json:"name"`
		Tags   []string `json:"tags"`
		Threat []struct {
			Framework string `json:"framework"`
			Tactic    struct{ ID, Name, Reference string }
			Technique []struct{ ID, Name, Reference string }
		} `json:"threat"`
	}
	if err := json.Unmarshal([]byte(out), &rule); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(rule.Threat) != 3 || rule.Threat[0].Framework != "MITRE ATLAS" || rule.Threat[0].Tactic.ID != "AML.TA0004" || rule.Threat[0].Technique[0].ID != "AML.T0012" ||
		rule.Threat[0].Technique[0].Reference != "https://atlas.mitre.org/techniques/AML.T0012" {
		t.Errorf("threat = %+v", rule.Threat)
	}
	joined := strings.Join(rule.Tags, "|")
	for _, want := range []string{"agent-tag", "Use Case: Threat Detection", "MITRE ATLAS Mitigation: AML.M0026", "OWASP Agentic: ASI03", "OWASP NHI: NHI1:2025"} {
		if !strings.Contains(joined, want) {
			t.Errorf("tags %v lack %q", rule.Tags, want)
		}
	}
	if strings.Contains(joined, "LLM01:2025") {
		t.Errorf("a stale OWASP tag stayed: %v", rule.Tags)
	}
	if !strings.Contains(out, `"description":"has \"quotes\" and <angle> & more"`) || !strings.HasSuffix(out, `"risk_score":73}`) {
		t.Errorf("another member changed: %s", out)
	}
	if again, err := rewriteElasticFrameworks("elastic/revoked-tag.ndjson", out+"\n", fw); err != nil || strings.TrimSuffix(again, "\n") != out {
		t.Errorf("a second run changed the rule (%v):\n%s\n%s", err, out, again)
	}
	if _, err := rewriteElasticFrameworks("elastic/revoked-tag.ndjson", `{"rule_id":"unknown-rule"}`, fw); err == nil {
		t.Error("a rule with no entry was accepted")
	}
}

// TestFrameworksBlockPlacement: the block goes above the NRT marker of a
// Continuous rule (nothing below it may be a comment), after the leading
// comments of another KQL file, before logsource of a Sigma rule.
func TestFrameworksBlockPlacement(t *testing.T) {
	nrt := "// title\n//\n// QUERY STARTS HERE\nDeviceProcessEvents\n| take 1\n"
	got, err := insertFrameworksBlock(nrt, styleSlashes)
	if err != nil {
		t.Fatal(err)
	}
	if i, j := strings.Index(got, "GENERATED BEGIN frameworks"), strings.Index(got, "// QUERY STARTS HERE"); i < 0 || j < i {
		t.Errorf("the block is not above the marker:\n%s", got)
	}
	if strings.Contains(got[strings.Index(got, "// QUERY STARTS HERE")+1:], "//") {
		t.Errorf("a comment below the marker:\n%s", got)
	}
	plain, _ := insertFrameworksBlock("// a\n// b\nlet x = 1;\n", styleSlashes)
	if !strings.HasPrefix(plain, "// a\n// b\n//\n// GENERATED BEGIN frameworks") || !strings.HasSuffix(plain, "// GENERATED END frameworks\nlet x = 1;\n") {
		t.Errorf("plain KQL:\n%s", plain)
	}
	sigma, _ := insertFrameworksBlock("title: t\nlogsource:\n    category: x\n", styleSigma)
	if !strings.Contains(sigma, "tags:\n    # GENERATED BEGIN frameworks") || !strings.Contains(sigma, "    # GENERATED END frameworks\nlogsource:") {
		t.Errorf("sigma:\n%s", sigma)
	}
}
