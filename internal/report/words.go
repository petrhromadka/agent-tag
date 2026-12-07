package report

import (
	"fmt"

	"github.com/petrhromadka/agent-tag/internal/ui"
)

// The report says reasons, findings and verdicts in the words of internal/ui
// (reasons.go), the same as the dashboard and 'agent-tag top': a person reads
// "Not a genuine launcher", not "launcher-not-genuine". In HTML the code is the
// tooltip of the words; in Markdown, which has no tooltip, it follows the words
// in a code span, so it is still findable; the JSON keeps the codes alone.

// reasonHTML is a reason as words with the code as its tooltip.
func reasonHTML(code string) string {
	if code == "" {
		return ""
	}
	return fmt.Sprintf("<span class=\"reason\" title=\"%s\">%s</span>", esc(code), esc(ui.ReasonTitle(code)))
}

// reasonMD is a reason as words with the code after them in a code span.
func reasonMD(code string) string {
	if code == "" {
		return ""
	}
	return mdText(ui.ReasonTitle(code)) + " (`" + mdCode(code) + "`)"
}

// findingBadge is the badge of a finding: the words, and the code as the tooltip.
func findingBadge(class, code string) string {
	return fmt.Sprintf("<span class=\"badge %s\" title=\"%s\">%s</span>", class, esc(code), esc(ui.FindingTitle(code)))
}

// findingMD is a finding as words with the code in a code span.
func findingMD(code string) string {
	return mdText(ui.FindingTitle(code)) + " (`" + mdCode(code) + "`)"
}

// verdictWord is a verdict word of internal/reconcile as words: "Claim invalid".
func verdictWord(v string) string { return ui.VerdictWord(v) }
