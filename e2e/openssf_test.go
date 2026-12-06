package e2e

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// bestPracticesPassing are the 67 criteria of the passing level of the OpenSSF Best Practices
// badge, as read from bestpractices.dev/en/criteria/0 on 2026-12-06. docs/openssf-best-practices.md
// answers each with a link to its evidence; when the criteria change, this list and that page
// change together.
var bestPracticesPassing = strings.Fields(`
	description_good interact contribution contribution_requirements floss_license floss_license_osi
	license_location documentation_basics documentation_interface sites_https discussion english maintained
	repo_public repo_track repo_interim repo_distributed version_unique version_semver version_tags
	release_notes release_notes_vulns
	report_process report_tracker report_responses enhancement_responses report_archive
	vulnerability_report_process vulnerability_report_private vulnerability_report_response
	build build_common_tools build_floss_tools test test_invocation test_most test_continuous_integration
	test_policy tests_are_added tests_documented_added warnings warnings_fixed warnings_strict
	know_secure_design know_common_errors crypto_published crypto_call crypto_floss crypto_keylength
	crypto_working crypto_weaknesses crypto_pfs crypto_password_storage crypto_random delivery_mitm
	delivery_unsigned vulnerabilities_fixed_60_days vulnerabilities_critical_fixed no_leaked_credentials
	static_analysis static_analysis_common_vulnerabilities static_analysis_fixed static_analysis_often
	dynamic_analysis dynamic_analysis_unsafe dynamic_analysis_enable_assertions dynamic_analysis_fixed`)

// TestBestPracticesEvidencePage keeps docs/openssf-best-practices.md complete: a row for each
// criterion, once, with an answer from the legend and at least one link to its evidence.
func TestBestPracticesEvidencePage(t *testing.T) {
	if len(bestPracticesPassing) != 67 {
		t.Fatalf("the list holds %d criteria, the passing level has 67", len(bestPracticesPassing))
	}
	// A checkout on Windows may have CRLF line ends.
	page := strings.ReplaceAll(string(readFile(t, filepath.Join("..", "docs", "openssf-best-practices.md"))), "\r\n", "\n")
	row := regexp.MustCompile("^\\| `([a-z_0-9]+)` \\| ([^|]+) \\| (.+) \\|$")
	link := regexp.MustCompile(`\]\(([^)\s]+)\)`)
	answers := map[string]bool{"Met": true, "N/A": true, "Maintainer": true, "Not met": true}

	seen := map[string]int{}
	for i, line := range strings.Split(page, "\n") {
		m := row.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		id, answer, evidence := m[1], strings.TrimSpace(m[2]), m[3]
		seen[id]++
		if !answers[answer] {
			t.Errorf("line %d: %s: answer %q is not Met, N/A, Maintainer or Not met", i+1, id, answer)
		}
		if !link.MatchString(evidence) {
			t.Errorf("line %d: %s: the evidence has no link", i+1, id)
		}
	}
	for _, id := range bestPracticesPassing {
		switch seen[id] {
		case 1:
		case 0:
			t.Errorf("no row for the criterion %s", id)
		default:
			t.Errorf("%d rows for the criterion %s", seen[id], id)
		}
		delete(seen, id)
	}
	for id := range seen {
		t.Errorf("a row for %s, which is not a criterion of the passing level on the list", id)
	}
}

// TestSecurityInsights checks the shape of SECURITY-INSIGHTS.yml that the OpenSSF Security
// Insights specification requires, without a YAML parser (the module has none): the schema
// version, the three top-level members, and the members that the schema marks as required.
// The full schema check is `cue vet` against spec/schema.cue of the specification
// (docs/openssf-best-practices.md#security-insights).
func TestSecurityInsights(t *testing.T) {
	text := strings.ReplaceAll(string(readFile(t, filepath.Join("..", "SECURITY-INSIGHTS.yml"))), "\r\n", "\n")
	for _, want := range []string{
		"\nheader:\n", "\n  schema-version: 2.2.0\n", "\n  last-updated: '", "\n  last-reviewed: '", "\n  url: https://",
		"\nproject:\n", "\n  name: agent-tag\n", "\n  administrators:\n", "\n  repositories:\n", "\n  vulnerability-reporting:\n",
		"\n    reports-accepted: true\n", "\n    bug-bounty-available: false\n",
		"\nrepository:\n", "\n  status: active\n", "\n  url: https://github.com/petrhromadka/agent-tag\n",
		"\n  accepts-change-request: true\n", "\n  accepts-automated-change-request: true\n", "\n  core-team:\n",
		"\n  license:\n", "\n    expression: Apache-2.0\n", "\n  security:\n", "\n    assessments:\n", "\n      self:\n",
	} {
		if !strings.Contains("\n"+text, want) {
			t.Errorf("SECURITY-INSIGHTS.yml lacks %q", strings.TrimSpace(want))
		}
	}
	// Every URL the file gives about the repository must be one that exists in this tree when it
	// names a file of the main branch.
	blob := regexp.MustCompile(`https://github\.com/petrhromadka/agent-tag/(?:blob|tree)/main/([^\s#'"]+)`)
	for _, m := range blob.FindAllStringSubmatch(text, -1) {
		if _, err := os.Stat(filepath.Join("..", filepath.FromSlash(strings.TrimSuffix(m[1], "/")))); err != nil {
			t.Errorf("SECURITY-INSIGHTS.yml links %s, which is not in the repository: %v", m[0], err)
		}
	}
}
