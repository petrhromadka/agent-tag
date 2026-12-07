package report

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/ui"
)

var (
	htmlStyleScript = regexp.MustCompile(`(?s)<(style|script)\b.*?</(style|script)>`)
	htmlCode        = regexp.MustCompile(`(?s)<code\b.*?</code>`)
	htmlTag         = regexp.MustCompile(`(?s)<[^>]*>`)
)

// visibleText is the text of a page a person reads: no markup (so no attribute, the title tooltips among them), and
// nothing inside a <code>, which is where a code may stand.
func visibleText(page string) string {
	page = htmlStyleScript.ReplaceAllString(page, " ")
	page = htmlCode.ReplaceAllString(page, " ")
	return htmlTag.ReplaceAllString(page, " ")
}

// codesOf returns the codes of the vocabulary that no sentence uses on its own: the ones with a hyphen or a
// colon. ("expired" and "revoked" are words as well; "launcher-not-genuine" is a code and only a code.)
func codesOf() []string {
	var out []string
	add := func(code string) {
		// "auto-approve" is a finding code and also a flag that sentences name
		if strings.ContainsAny(code, "-:") && code != "auto-approve" {
			out = append(out, code)
		}
	}
	for _, r := range ui.Reasons {
		add(r.Code)
	}
	for _, f := range ui.Findings {
		add(f.Code)
	}
	for _, v := range []string{"claim-invalid", "other-owner"} {
		add(v)
	}
	return out
}

// The report says "Not a genuine launcher" and "Secret access", not launcher-not-genuine and secret-access: a code
// is a tooltip (a title attribute) or a <code>, and the Markdown puts it in a code span after the words.
func TestReportHasNoReasonCodeOutsideCodeAndTitle(t *testing.T) {
	codes := codesOf()
	for _, name := range []string{"events", "gateway", "s1ngularity"} {
		rep := goldenReport(t, name)
		var html, md bytes.Buffer
		if err := rep.WriteHTML(&html); err != nil {
			t.Fatal(err)
		}
		if err := rep.WriteMarkdown(&md); err != nil {
			t.Fatal(err)
		}
		text := visibleText(html.String())
		for _, code := range codes {
			if strings.Contains(text, code) {
				i := strings.Index(text, code)
				t.Errorf("report %s (HTML): the code %q is in the text of the page, outside a <code> and a title attribute: ...%s...", name, code, strings.TrimSpace(text[max(0, i-60):min(len(text), i+60)]))
			}
		}
		// Markdown has no tooltip: a code stands in a code span, after its words.
		plain := regexp.MustCompile("`[^`]*`").ReplaceAllString(md.String(), " ")
		for _, code := range codes {
			if strings.Contains(plain, code) {
				i := strings.Index(plain, code)
				t.Errorf("report %s (Markdown): the code %q is outside a code span: ...%s...", name, code, strings.TrimSpace(plain[max(0, i-60):min(len(plain), i+60)]))
			}
		}
	}
}
