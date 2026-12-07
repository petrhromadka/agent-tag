package report

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/ui"
)

// maxListed caps the rows of the long tables. The totals above them always
// count everything.
const maxListed = 200

// WriteHTML writes the report as one self-contained HTML page: inline CSS
// and inline SVG, no scripts, no fonts, no images and no network references.
// The Content-Security-Policy makes that a property the browser enforces.
func (r *Report) WriteHTML(w io.Writer) error {
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	b.WriteString("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\n")
	b.WriteString("<meta name=\"color-scheme\" content=\"light dark\">\n")
	fmt.Fprintf(&b, "<title>%s</title>\n<style>%s</style>\n</head>\n<body>\n", esc(r.Title), css)
	b.WriteString("<a class=\"skip\" href=\"#main\">Skip to the report</a>\n<div class=\"page\">\n")
	r.htmlHeader(&b)
	b.WriteString("<main id=\"main\">\n")
	if r.GatewayOnly {
		r.htmlActions(&b)
		r.htmlFrameworks(&b)
		r.htmlTraffic(&b)
		r.htmlConfigs(&b)
	} else {
		r.htmlSummary(&b)
		r.htmlAttention(&b)
		r.htmlDiff(&b)
		r.htmlActions(&b)
		r.htmlFrameworks(&b)
		r.htmlEntities(&b, "owners", "By owner", "Owner", r.Owners, "Hosts", "who the agents belong to")
		r.htmlEntities(&b, "hosts", "By host", "Host", r.Hosts, "Owners", "where the agents run")
		r.htmlCloud(&b)
		r.htmlEgress(&b)
		r.htmlFiles(&b)
		r.htmlTimeline(&b)
		r.htmlTraffic(&b)
		r.htmlToolCalls(&b)
		r.htmlTimelines(&b)
		r.htmlConfigs(&b)
		r.htmlBOMs(&b)
		r.htmlVerified(&b)
	}
	r.htmlInputs(&b)
	b.WriteString("</main>\n")
	r.htmlFooter(&b)
	b.WriteString("</div>\n</body>\n</html>\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func (r *Report) htmlHeader(b *strings.Builder) {
	status, class := "All agents verified", "ok"
	switch {
	case r.GatewayOnly:
		status, class = "Gateway log only", "idle"
	case r.Totals.Total == 0 && r.Cloud == nil && r.Egress == nil && r.Files == nil:
		status, class = "No agents found", "idle"
	case r.Totals.Attention()+r.cloudAttention()+r.egressAttention()+r.filesAttention() > 0:
		status, class = fmt.Sprintf("%d need%s attention", r.Totals.Attention()+r.cloudAttention()+r.egressAttention()+r.filesAttention(), plural(r.Totals.Attention()+r.cloudAttention()+r.egressAttention()+r.filesAttention(), "s", "")), "warn"
	}
	b.WriteString("<header class=\"top\">\n")
	b.WriteString("<div class=\"brand\"><svg viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" aria-hidden=\"true\"><path d=\"M4 4h9l7 7v9H4z\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linejoin=\"round\"/><circle cx=\"9\" cy=\"9\" r=\"1.6\" fill=\"currentColor\"/></svg>agent-tag</div>\n")
	fmt.Fprintf(b, "<div class=\"title-row\"><h1>%s</h1><span class=\"status %s\">%s</span></div>\n", esc(r.Title), class, esc(status))
	fmt.Fprintf(b, "<p class=\"meta\">Generated %s", esc(r.Generated.Format("2006-01-02 15:04 UTC")))
	if !r.Timeline.First.IsZero() {
		fmt.Fprintf(b, " &middot; launches from %s to %s", esc(r.Timeline.First.Format("2006-01-02 15:04")), esc(r.Timeline.Last.Format("2006-01-02 15:04 UTC")))
	}
	b.WriteString("</p>\n")
	b.WriteString("<nav aria-label=\"Sections\">")
	if !r.GatewayOnly {
		b.WriteString("<a href=\"#attention\">Attention</a>")
		if r.Diff != nil {
			b.WriteString("<a href=\"#changes\">What changed</a>")
		}
	}
	b.WriteString("<a href=\"#actions\">What to do</a>")
	if len(r.Frameworks) > 0 {
		b.WriteString("<a href=\"#frameworks\">Frameworks</a>")
	}
	if !r.GatewayOnly {
		b.WriteString("<a href=\"#owners\">Owners</a><a href=\"#hosts\">Hosts</a>")
		if r.Cloud != nil {
			b.WriteString("<a href=\"#cloud\">Cloud agents</a>")
		}
		if r.Egress != nil {
			b.WriteString("<a href=\"#egress\">AI egress</a>")
		}
		if r.Files != nil {
			b.WriteString("<a href=\"#files\">Secret access</a>")
		}
		b.WriteString("<a href=\"#timeline\">Timeline</a>")
	}
	if r.Traffic != nil {
		b.WriteString("<a href=\"#traffic\">Model API traffic</a>")
	}
	if r.ToolCalls != nil && !r.GatewayOnly {
		b.WriteString("<a href=\"#tool-calls\">Tool calls</a>")
	}
	if len(r.Timelines) > 0 {
		b.WriteString("<a href=\"#timelines\">Agent timelines</a>")
	}
	if len(r.Configs) > 0 {
		b.WriteString("<a href=\"#config\">Configuration</a>")
	}
	if len(r.BOMs) > 0 {
		b.WriteString("<a href=\"#bom\">Agent BOMs</a>")
	}
	if !r.GatewayOnly {
		b.WriteString("<a href=\"#verified\">Verified</a>")
	}
	b.WriteString("</nav>\n</header>\n")
}

func (r *Report) htmlSummary(b *strings.Builder) {
	t := r.Totals
	b.WriteString("<section class=\"summary\" aria-labelledby=\"h-summary\">\n<h2 id=\"h-summary\" class=\"sr\">Summary</h2>\n")
	switch {
	case t.Total == 0 && r.Cloud != nil:
		b.WriteString("<p class=\"lead\">No agent process was found in the inputs; the cloud agents are below.</p>\n")
	case t.Total == 0 && r.Egress != nil:
		b.WriteString("<p class=\"lead\">No agent process was found in the inputs; the AI egress is below.</p>\n")
	case t.Total == 0:
		b.WriteString("<p class=\"lead\">No agents were found in the inputs.</p>\n")
	case t.Attention() == 0:
		fmt.Fprintf(b, "<p class=\"lead\">All <strong>%d</strong> agent%s on <strong>%d</strong> host%s run under a valid tag.</p>\n", t.Total, plural(t.Total, "", "s"), r.Devices, plural(r.Devices, "", "s"))
	default:
		fmt.Fprintf(b, "<p class=\"lead\"><strong>%d of %d</strong> agent%s on <strong>%d</strong> host%s need%s a look: %s.</p>\n",
			t.Attention(), t.Total, plural(t.Total, "", "s"), r.Devices, plural(r.Devices, "", "s"), plural(t.Attention(), "s", ""), leadMix(t))
	}
	b.WriteString("<ul class=\"tiles\">\n")
	for _, g := range []Group{GroupInvalid, GroupUntagged, GroupOther, GroupVerified} {
		note := tileNote(g, r)
		fmt.Fprintf(b, "<li class=\"tile %s%s\"><span class=\"n\">%d</span><span class=\"l\">%s</span><span class=\"note\">%s</span></li>\n",
			groupClass(g), zeroClass(t.Count(g)), t.Count(g), g.Name(), esc(note))
	}
	b.WriteString("</ul>\n")
	b.WriteString(summaryBar(t))
	b.WriteString("\n</section>\n")
}

func zeroClass(n int) string {
	if n == 0 {
		return " zero"
	}
	return ""
}

func leadMix(t Tally) string {
	var parts []string
	if t.Invalid > 0 {
		parts = append(parts, fmt.Sprintf("%d claim%s a tag that does not hold", t.Invalid, plural(t.Invalid, "s", "")))
	}
	if t.Untagged > 0 {
		parts = append(parts, fmt.Sprintf("%d run%s untagged", t.Untagged, plural(t.Untagged, "s", "")))
	}
	if t.Other > 0 {
		parts = append(parts, fmt.Sprintf("%d belong%s to another owner", t.Other, plural(t.Other, "s", "")))
	}
	return strings.Join(parts, ", ")
}

func tileNote(g Group, r *Report) string {
	switch g {
	case GroupInvalid:
		return "tag claimed, check failed"
	case GroupUntagged:
		return "known agent, no launcher"
	case GroupOther:
		return "valid tag, not your key"
	}
	if r.Mine > 0 && r.Mine != r.Totals.Verified {
		return fmt.Sprintf("%d with your key", r.Mine)
	}
	return "valid tag"
}

func (r *Report) htmlAttention(b *strings.Builder) {
	as := r.Attention()
	b.WriteString("<section id=\"attention\" aria-labelledby=\"h-attention\">\n<h2 id=\"h-attention\">Needs attention</h2>\n")
	if len(as) == 0 {
		b.WriteString("<p class=\"empty-note\">Nothing here: no untagged, foreign or invalid agents in these inputs.</p>\n</section>\n")
		return
	}
	b.WriteString("<p class=\"sub\">Worst first: invalid claims, then untagged agents, then agents of other owners.</p>\n<ul class=\"cards\">\n")
	for i, a := range as {
		if i == maxListed {
			fmt.Fprintf(b, "<li class=\"more\">and %d more: see the Markdown report or the JSON it was built from.</li>\n", len(as)-maxListed)
			break
		}
		b.WriteString(card(&a))
	}
	b.WriteString("</ul>\n</section>\n")
}

func card(a *Agent) string {
	row := &a.Row
	var b strings.Builder
	fmt.Fprintf(&b, "<li class=\"card %s\">\n<div class=\"card-head\"><span class=\"badge %s\"%s>%s</span>", groupClass(a.Group), groupClass(a.Group), titleAttr(a.Row.Reason), esc(badgeText(a)))
	fmt.Fprintf(&b, "<strong class=\"who\">%s</strong><span class=\"where\">on <b>%s</b></span><time>%s</time></div>\n", esc(AgentLabel(row)), esc(deviceOr(row.Device)), esc(timeText(row.Start)))
	if d := cardDetail(a); d != "" {
		fmt.Fprintf(&b, "<p class=\"detail\">%s</p>\n", esc(d))
	}
	for _, f := range row.Findings {
		cls := "finding"
		if f.Allowed {
			cls += " allowed"
		}
		fmt.Fprintf(&b, "<p class=\"%s\"><span class=\"badge\">%s</span> %s</p>\n", cls, esc(findingLabel(f)), esc(oneLine(f.Detail)))
	}
	if row.Frameworks != nil {
		fmt.Fprintf(&b, "<p class=\"fw\"><span class=\"fw-label\">Frameworks</span>%s</p>\n", fwChips(row.Frameworks))
	}
	b.WriteString("<dl class=\"facts\">")
	fact := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "<div><dt>%s</dt><dd>%s</dd></div>", k, esc(v))
		}
	}
	fact("Process", fmt.Sprintf("%s (pid %d)", nz(row.Name, "unknown"), row.PID))
	if row.Owner != "" {
		fact("Tag owner", row.Owner)
	}
	if row.Launch != "" {
		fact("Launch", row.Launch)
	}
	if row.Account != nil {
		fact("Account", accountText(row))
	}
	if row.Purpose != "" {
		fact("Purpose", row.Purpose)
	}
	if row.TagID != "" {
		fmt.Fprintf(&b, "<div class=\"wide\"><dt>Tag</dt><dd><code>%s</code></dd></div>", esc(row.TagID))
	}
	b.WriteString("</dl>\n</li>\n")
	return b.String()
}

// titleAttr is ` title="code"` for an element whose words stand for a code, or nothing.
func titleAttr(code string) string {
	if code == "" {
		return ""
	}
	return " title=\"" + esc(code) + "\""
}

// badgeMD is badgeText for a Markdown table: the code of a reason follows its words.
func badgeMD(a *Agent) string {
	if a.Group == GroupInvalid && a.Row.Reason != "" {
		return "Claim invalid: " + reasonMD(a.Row.Reason)
	}
	return mdText(badgeText(a))
}

func badgeText(a *Agent) string {
	switch a.Group {
	case GroupInvalid:
		if a.Row.Reason != "" {
			return "Claim invalid: " + ui.ReasonTitle(a.Row.Reason)
		}
		return "Claim invalid"
	case GroupUntagged:
		return "Untagged"
	case GroupOther:
		return "Other owner"
	}
	if a.Row.Mine {
		return "Verified, mine"
	}
	return "Verified"
}

// cardDetail is the sentence under an agent: what the reconciler found, then
// the note that the claim names one of the reader's keys.
func cardDetail(a *Agent) string {
	d := oneLine(a.Row.Detail)
	if d != "" && !strings.HasSuffix(d, ".") {
		d += "."
	}
	if a.Group == GroupInvalid && a.Row.ClaimsMyKey {
		if d != "" {
			d += " "
		}
		d += "The claim names one of your keys."
	}
	return d
}

func accountText(r *reconcile.Row) string {
	if r.Account == nil {
		return ""
	}
	switch {
	case r.Account.UPN != "":
		return r.Account.UPN
	case r.Account.Name != "":
		return r.Account.Name
	}
	return r.Account.ID
}

func nz(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func deviceOr(d string) string { return nz(d, "unknown device") }

// timeText shows a start time the way the report does everywhere: to the
// second, in UTC.
func timeText(s string) string {
	if t, ok := ParseTime(s); ok {
		return t.Format("2006-01-02 15:04:05 UTC")
	}
	return nz(s, "unknown time")
}

func (r *Report) htmlActions(b *strings.Builder) {
	b.WriteString("<section id=\"actions\" aria-labelledby=\"h-actions\">\n<h2 id=\"h-actions\">What to do</h2>\n<ol class=\"actions\">\n")
	for _, a := range r.Actions {
		fmt.Fprintf(b, "<li class=\"sev%d\"><div class=\"a-title\">%s</div>", a.Severity, esc(a.Title))
		if a.Detail != "" {
			fmt.Fprintf(b, "<p>%s</p>", esc(a.Detail))
		}
		if a.Command != "" {
			fmt.Fprintf(b, "<pre><code>%s</code></pre>", esc(a.Command))
		}
		b.WriteString("</li>\n")
	}
	b.WriteString("</ol>\n</section>\n")
}

func (r *Report) htmlEntities(b *strings.Builder, id, title, first string, es []Entity, otherNoun, sub string) {
	fmt.Fprintf(b, "<section id=\"%s\" aria-labelledby=\"h-%s\">\n<h2 id=\"h-%s\">%s</h2>\n", id, id, id, title)
	if len(es) == 0 {
		b.WriteString("<p class=\"empty-note\">No agents.</p>\n</section>\n")
		return
	}
	llm := false
	for _, e := range es {
		llm = llm || e.HasLLM
	}
	fmt.Fprintf(b, "<p class=\"sub\">%s. Rows with something to look at come first.</p>\n", esc(strings.ToUpper(sub[:1])+sub[1:]))
	b.WriteString("<div class=\"scroll\"><table class=\"entity\">\n<thead><tr>")
	fmt.Fprintf(b, "<th scope=\"col\">%s</th><th scope=\"col\" class=\"num\">Agents</th><th scope=\"col\" class=\"mixcol\">Mix</th>", first)
	for _, g := range []Group{GroupInvalid, GroupUntagged, GroupOther, GroupVerified} {
		fmt.Fprintf(b, "<th scope=\"col\" class=\"num %s-h\">%s</th>", groupClass(g), g.Name())
	}
	if llm {
		b.WriteString("<th scope=\"col\" class=\"num\">Requests</th><th scope=\"col\" class=\"num\">Rejected</th>")
	}
	b.WriteString("</tr></thead>\n<tbody>\n")
	short := map[Group]string{GroupInvalid: "Invalid", GroupUntagged: "Untagged", GroupOther: "Other", GroupVerified: "Verified"}
	for i, e := range es {
		if i == maxListed {
			fmt.Fprintf(b, "<tr><td colspan=\"8\" class=\"more\">and %d more</td></tr>\n", len(es)-maxListed)
			break
		}
		fmt.Fprintf(b, "<tr><th scope=\"row\" class=\"row-name\"><span class=\"nm\">%s</span><span class=\"others\">%s</span></th><td class=\"num e-total\" data-label=\"agents\" data-unit=\"%s\">%d</td><td class=\"mixcol\">%s</td>", esc(e.Name), esc(othersLine(otherNoun, e.Others)), plural(e.Total, "agent", "agents"), e.Total, mixBar(e.Tally, 120, 10))
		for _, g := range []Group{GroupInvalid, GroupUntagged, GroupOther, GroupVerified} {
			n := e.Count(g)
			if n == 0 {
				b.WriteString("<td class=\"num dim\">&ndash;</td>")
			} else {
				fmt.Fprintf(b, "<td class=\"num e-g %s-c\" data-label=\"%s\">%d</td>", groupClass(g), short[g], n)
			}
		}
		if llm {
			if e.HasLLM {
				fmt.Fprintf(b, "<td class=\"num e-g\" data-label=\"Requests\">%d</td><td class=\"num e-g\" data-label=\"Rejected\">%d</td>", e.Requests, e.Rejected)
			} else {
				b.WriteString("<td class=\"num dim\">&ndash;</td><td class=\"num dim\">&ndash;</td>")
			}
		}
		b.WriteString("</tr>\n")
	}
	b.WriteString("</tbody></table></div>\n</section>\n")
}

// othersLine names the other axis of an owner or host row, for the line
// under its name: the hosts of an owner, the owners of a host.
func othersLine(noun string, s []string) string {
	if len(s) == 0 {
		return ""
	}
	if len(s) > 2 {
		return fmt.Sprintf("%d %s", len(s), strings.ToLower(noun))
	}
	return joinMax(s, 2)
}

func joinMax(s []string, n int) string {
	if len(s) <= n {
		return strings.Join(s, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(s[:n], ", "), len(s)-n)
}

func (r *Report) htmlTimeline(b *strings.Builder) {
	tl := r.Timeline
	b.WriteString("<section id=\"timeline\" aria-labelledby=\"h-timeline\">\n<h2 id=\"h-timeline\">Timeline of launches</h2>\n")
	if len(tl.Buckets) == 0 {
		b.WriteString("<p class=\"empty-note\">No launches with a start time in these inputs.</p>\n</section>\n")
		return
	}
	fmt.Fprintf(b, "<p class=\"sub\">Agents started per %s, by verdict (times in UTC).", esc(bucketName(tl.Bucket)))
	if tl.Undated > 0 {
		fmt.Fprintf(b, " %d agent%s without a start time %s left out.", tl.Undated, plural(tl.Undated, "", "s"), plural(tl.Undated, "is", "are"))
	}
	b.WriteString("</p>\n<figure class=\"chart\">")
	b.WriteString(timelineChart(tl, 720, "wide"))
	b.WriteString(timelineChart(r.TimelineNarrow, 340, "narrow"))
	b.WriteString("<figcaption class=\"legend\">")
	for _, g := range []Group{GroupVerified, GroupOther, GroupUntagged, GroupInvalid} {
		fmt.Fprintf(b, "<span><i class=\"sw %s\"></i>%s</span>", groupClass(g), g.Name())
	}
	b.WriteString("</figcaption></figure>\n")

	// The most recent launches, as text: the chart is never the only place
	// a fact is stated.
	launches := make([]Agent, len(r.Agents))
	copy(launches, r.Agents)
	sortByStartDesc(launches)
	n := len(launches)
	if n > 15 {
		n = 15
	}
	fmt.Fprintf(b, "<h3>Latest launches</h3>\n<div class=\"scroll\"><table class=\"compact stack\">\n<thead><tr><th scope=\"col\">Started</th><th scope=\"col\">Verdict</th><th scope=\"col\">Agent</th><th scope=\"col\">Host</th><th scope=\"col\">Owner</th></tr></thead>\n<tbody>\n")
	for _, a := range launches[:n] {
		fmt.Fprintf(b, "<tr><td class=\"nowrap c-time\">%s</td><td class=\"c-verdict\"><span class=\"badge %s\">%s</span></td><td class=\"c-agent\">%s</td><td class=\"c-host\">%s</td><td class=\"c-owner opt\">%s</td></tr>\n",
			esc(timeText(a.Row.Start)), groupClass(a.Group), esc(a.Group.Name()), esc(AgentLabel(&a.Row)), esc(deviceOr(a.Host)), esc(OwnerLabel(&a.Row)))
	}
	b.WriteString("</tbody></table></div>\n</section>\n")
}

func (r *Report) htmlTraffic(b *strings.Builder) {
	t := r.Traffic
	if t == nil {
		return
	}
	b.WriteString("<section id=\"traffic\" aria-labelledby=\"h-traffic\">\n<h2 id=\"h-traffic\">Model API traffic</h2>\n")
	src := "joined with the launches by the reconciler"
	if t.FromLog {
		src = "from the gateway log"
	}
	fmt.Fprintf(b, "<p class=\"sub\">Requests that went through a gateway, %s.</p>\n", src)
	fmt.Fprintf(b, "<ul class=\"stats\"><li><span class=\"n\">%d</span><span class=\"l\">%s</span></li><li><span class=\"n\">%d</span><span class=\"l\">forwarded</span></li><li><span class=\"n\">%d</span><span class=\"l\">rejected</span></li><li><span class=\"n\">%d</span><span class=\"l\">without a launch id</span></li><li><span class=\"n\">%s</span><span class=\"l\">transferred</span></li></ul>\n",
		t.Requests, plural(t.Requests, "request", "requests"), t.Forwarded, t.Rejected, t.Untagged, esc(byteText(t.Bytes)))
	if len(t.Verdicts) > 0 {
		b.WriteString("<p class=\"verdict-line\">Gateway verdicts: ")
		keys := sortedKeysInt(t.Verdicts)
		for i, k := range keys {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(b, "<strong>%d</strong> %s", t.Verdicts[k], esc(verdictWord(k)))
		}
		b.WriteString(".</p>\n")
	}
	if len(t.Owners) > 0 {
		b.WriteString("<div class=\"scroll\"><table class=\"compact\"><thead><tr><th scope=\"col\">Owner</th><th scope=\"col\" class=\"num\">Requests</th><th scope=\"col\" class=\"num\">Rejected</th></tr></thead><tbody>\n")
		for i, o := range t.Owners {
			if i == maxListed {
				break
			}
			fmt.Fprintf(b, "<tr><th scope=\"row\">%s</th><td class=\"num\">%d</td><td class=\"num\">%d</td></tr>\n", esc(o.Owner), o.Requests, o.Rejected)
		}
		b.WriteString("</tbody></table></div>\n")
	}
	if len(t.Findings) > 0 {
		b.WriteString("<h3>Findings</h3>\n<ul class=\"findings\">\n")
		for _, f := range t.Findings {
			fmt.Fprintf(b, "<li>%s <code>%s</code> %s%s</li>\n", findingBadge(findingClass(f.Finding), f.Finding), esc(shortID(f.LaunchID)), esc(sentence(f.Detail)), fwInline(f.Frameworks))
		}
		b.WriteString("</ul>\n")
	}
	b.WriteString("</section>\n")
}

func (r *Report) htmlToolCalls(b *strings.Builder) {
	t := r.ToolCalls
	if t == nil {
		return
	}
	b.WriteString("<section id=\"tool-calls\" aria-labelledby=\"h-tool-calls\">\n<h2 id=\"h-tool-calls\">Tool calls</h2>\n")
	b.WriteString("<p class=\"sub\">What the agents' own tool hooks and OpenTelemetry export recorded, joined with the launches by the reconciler. The arguments are not shown.</p>\n")
	fmt.Fprintf(b, "<ul class=\"stats\"><li><span class=\"n\">%d</span><span class=\"l\">%s</span></li><li><span class=\"n\">%d</span><span class=\"l\">%s</span></li><li><span class=\"n\">%d</span><span class=\"l\">failed</span></li><li><span class=\"n\">%d</span><span class=\"l\">without a launch id</span></li></ul>\n",
		t.Calls, plural(t.Calls, "tool call", "tool calls"), len(t.Launches), plural(len(t.Launches), "launch", "launches"), t.Failed, t.Unattributed)
	if len(t.Tools) > 0 {
		var parts []string
		for _, tc := range t.Tools {
			parts = append(parts, fmt.Sprintf("<strong>%d</strong> %s", tc.Count, esc(tc.Tool)))
		}
		fmt.Fprintf(b, "<p class=\"verdict-line\">Most called: %s.</p>\n", strings.Join(parts, ", "))
	}
	if len(t.MCPServers) > 0 {
		fmt.Fprintf(b, "<p class=\"verdict-line\">MCP servers called: %s.</p>\n", esc(strings.Join(t.MCPServers, ", ")))
	}
	if len(t.Launches) > 0 {
		b.WriteString("<div class=\"scroll\"><table class=\"compact tcalls\">\n<thead><tr><th scope=\"col\">Agent</th><th scope=\"col\">Host</th><th scope=\"col\">Verdict</th><th scope=\"col\">Source</th><th scope=\"col\" class=\"num\">Calls</th><th scope=\"col\" class=\"num\">Failed</th><th scope=\"col\">Tools</th><th scope=\"col\">Last call</th></tr></thead>\n<tbody>\n")
		for i, l := range t.Launches {
			if i == maxListed {
				fmt.Fprintf(b, "<tr><td colspan=\"8\" class=\"more\">and %d more</td></tr>\n", len(t.Launches)-maxListed)
				break
			}
			fmt.Fprintf(b, "<tr><td class=\"t-agent nowrap\">%s</td><td class=\"t-host nowrap\">%s</td><td class=\"t-verdict\"><span class=\"badge %s\">%s</span></td><td class=\"nowrap\">%s</td><td class=\"num t-n\" data-label=\"calls\">%d</td><td class=\"num t-n\" data-label=\"failed\">%s</td><td class=\"t-tools\">%s</td><td class=\"nowrap t-time\">%s</td></tr>\n",
				esc(nz(l.Agent, shortID(l.LaunchID))), esc(deviceOr(l.Device)), verdictClass(l.Verdict), esc(verdictWord(l.Verdict)), esc(nz(strings.Join(l.Sources, ", "), "-")), l.Calls, esc(dash(l.Failed)), esc(toolList(l.Tools, 5)), esc(timeText(l.Last)))
		}
		b.WriteString("</tbody></table></div>\n")
	}
	if len(t.Findings) > 0 {
		b.WriteString("<h3>Findings</h3>\n<ul class=\"findings\">\n")
		for _, f := range t.Findings {
			class := "g-invalid"
			if f.Finding == reconcile.FindingActionHostMismatch || f.Finding == reconcile.FindingUnauditedSession {
				class = "g-untagged"
			}
			fmt.Fprintf(b, "<li>%s <code>%s</code> %s%s</li>\n", findingBadge(class, f.Finding), esc(shortID(f.LaunchID)), esc(sentence(f.Detail)), fwInline(f.Frameworks))
		}
		b.WriteString("</ul>\n")
	}
	b.WriteString("</section>\n")
}

// verdictClass is the badge class of a reconciler verdict.
func verdictClass(verdict string) string {
	switch verdict {
	case reconcile.ClaimInvalid:
		return groupClass(GroupInvalid)
	case reconcile.Untagged:
		return groupClass(GroupUntagged)
	case reconcile.OtherOwner:
		return groupClass(GroupOther)
	}
	return groupClass(GroupVerified)
}

func sevClass(sev string) string {
	switch sev {
	case "high":
		return "g-invalid"
	case "medium":
		return "g-untagged"
	}
	return "g-other"
}

func (r *Report) htmlConfigs(b *strings.Builder) {
	if len(r.Configs) == 0 {
		return
	}
	b.WriteString("<section id=\"config\" aria-labelledby=\"h-config\">\n<h2 id=\"h-config\">Agent configuration</h2>\n")
	b.WriteString("<p class=\"sub\">The MCP servers, skills, hooks and rules files of the agents, as 'agent-tag inventory' reads them, against the signed allow-lists of trusted owners.</p>\n")
	for _, c := range r.Configs {
		if len(r.Configs) > 1 {
			fmt.Fprintf(b, "<h3>%s</h3>\n", esc(baseName(c.Name)))
		}
		n := c.Counts
		fmt.Fprintf(b, "<ul class=\"stats\"><li><span class=\"n\">%d</span><span class=\"l\">MCP servers</span></li><li><span class=\"n\">%d</span><span class=\"l\">skills</span></li><li><span class=\"n\">%d</span><span class=\"l\">hooks</span></li><li><span class=\"n\">%d</span><span class=\"l\">rules files</span></li><li><span class=\"n\">%d</span><span class=\"l\">not allow-listed</span></li></ul>\n",
			n.MCP, n.Skills, n.Hooks, n.Rules, c.NotAllowListed)
		allow := "No allow-list from a trusted key was applied."
		if c.AllowLists > 0 {
			allow = fmt.Sprintf("%d allow-list%s applied (%d entries).", c.AllowLists, plural(c.AllowLists, "", "s"), c.AllowedEntries)
		}
		if c.AllowListsUntrusted > 0 {
			allow += fmt.Sprintf(" %d signed by a key this machine does not trust, so approving nothing.", c.AllowListsUntrusted)
		}
		fmt.Fprintf(b, "<p class=\"verdict-line\">%d agent%s configured here. %s</p>\n", c.Agents, plural(c.Agents, "", "s"), esc(allow))
		if len(c.Findings) == 0 {
			b.WriteString("<p class=\"empty-note\">No findings.</p>\n")
			continue
		}
		b.WriteString("<div class=\"scroll\"><table class=\"compact stack cfg\">\n<thead><tr><th scope=\"col\">Severity</th><th scope=\"col\">Finding</th><th scope=\"col\">Agent</th><th scope=\"col\">Name</th><th scope=\"col\" class=\"opt\">Where</th><th scope=\"col\" class=\"opt\">Detail</th></tr></thead>\n<tbody>\n")
		for i, f := range c.Findings {
			if i == maxListed {
				fmt.Fprintf(b, "<tr><td colspan=\"6\" class=\"more\">and %d more</td></tr>\n", len(c.Findings)-maxListed)
				break
			}
			fmt.Fprintf(b, "<tr><td><span class=\"badge %s\">%s</span></td><td>%s</td><td class=\"c-agent\">%s %s</td><td>%s</td><td class=\"opt\">%s %s</td><td class=\"opt\">%s</td></tr>\n",
				sevClass(f.Severity), esc(f.Severity), esc(f.Code), esc(f.Agent), esc(f.Kind), esc(f.Name), esc(f.Scope), esc(f.Source), esc(f.Detail))
		}
		b.WriteString("</tbody></table></div>\n")
	}
	b.WriteString("</section>\n")
}

func (r *Report) htmlVerified(b *strings.Builder) {
	ok := r.OK()
	b.WriteString("<section id=\"verified\" aria-labelledby=\"h-verified\">\n")
	fmt.Fprintf(b, "<details open><summary><h2 id=\"h-verified\">Verified agents <span class=\"count\">%d</span></h2></summary>\n", len(ok))
	if len(ok) == 0 {
		b.WriteString("<p class=\"empty-note\">No agent verified.</p>\n</details>\n</section>\n")
		return
	}
	b.WriteString("<div class=\"scroll\"><table class=\"compact stack\">\n<thead><tr><th scope=\"col\">Started</th><th scope=\"col\">Agent</th><th scope=\"col\">Host</th><th scope=\"col\">Owner</th><th scope=\"col\">Launch</th><th scope=\"col\">Purpose</th></tr></thead>\n<tbody>\n")
	for i, a := range ok {
		if i == maxListed {
			fmt.Fprintf(b, "<tr><td colspan=\"6\" class=\"more\">and %d more</td></tr>\n", len(ok)-maxListed)
			break
		}
		mine := ""
		if a.Row.Mine {
			mine = " <span class=\"mine\">mine</span>"
		}
		fmt.Fprintf(b, "<tr><td class=\"nowrap c-time\">%s</td><td class=\"c-agent\">%s</td><td class=\"c-host\">%s</td><td class=\"c-owner\">%s%s</td><td class=\"opt\">%s</td><td class=\"opt\">%s</td></tr>\n",
			esc(timeText(a.Row.Start)), esc(AgentLabel(&a.Row)), esc(deviceOr(a.Host)), esc(OwnerLabel(&a.Row)), mine, esc(a.Row.Launch), esc(a.Row.Purpose))
	}
	b.WriteString("</tbody></table></div>\n</details>\n</section>\n")
}

func (r *Report) htmlInputs(b *strings.Builder) {
	b.WriteString("<section id=\"inputs\" aria-labelledby=\"h-inputs\">\n<h2 id=\"h-inputs\">Inputs</h2>\n")
	b.WriteString("<div class=\"scroll\"><table class=\"compact\"><thead><tr><th scope=\"col\">File</th><th scope=\"col\">Kind</th><th scope=\"col\" class=\"num\">Agents</th><th scope=\"col\" class=\"num\">Events</th></tr></thead><tbody>\n")
	for _, s := range r.Sources {
		agents := strconv.Itoa(s.Agents)
		if s.Kind == "gateway-log" {
			agents = "&ndash;"
		}
		fmt.Fprintf(b, "<tr><th scope=\"row\"><code>%s</code></th><td>%s</td><td class=\"num\">%s</td><td class=\"num\">%d</td></tr>\n", esc(baseName(s.Name)), esc(s.Kind), agents, s.Events)
	}
	b.WriteString("</tbody></table></div>\n")
	if len(r.Problems) > 0 {
		b.WriteString("<h3>Input problems</h3>\n<ul class=\"problems\">\n")
		for i, p := range r.Problems {
			if i == 50 {
				fmt.Fprintf(b, "<li>and %d more</li>\n", len(r.Problems)-50)
				break
			}
			fmt.Fprintf(b, "<li>%s</li>\n", esc(r.shown(p)))
		}
		b.WriteString("</ul>\n")
	}
	b.WriteString("</section>\n")
}

func (r *Report) htmlFooter(b *strings.Builder) {
	b.WriteString("<footer>\n<p><strong>How to read the verdicts.</strong> <em>Verified</em> means the launcher is a known agent-tag build, the tag's signature verifies with a trusted key, the tag was valid and not revoked when the process started, and the process matches the tag's bindings, all checked against what the operating system or the EDR recorded. It cannot tell a process from other code that runs as the same account on the same device.</p>\n")
	b.WriteString("<p class=\"fine\">Made with agent-tag. This page is one file: it holds its own styles and charts and loads nothing from the network.</p>\n</footer>\n")
}

func byteText(n int64) string {
	const k = 1024.0
	f := float64(n)
	switch {
	case f >= k*k*k:
		return fmt.Sprintf("%.1f GiB", f/(k*k*k))
	case f >= k*k:
		return fmt.Sprintf("%.1f MiB", f/(k*k))
	case f >= k:
		return fmt.Sprintf("%.1f KiB", f/k)
	}
	return fmt.Sprintf("%d B", n)
}

func sortedKeysInt(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// Largest count first, then by name.
	sort.Slice(out, func(i, j int) bool {
		if m[out[i]] != m[out[j]] {
			return m[out[i]] > m[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}

func sortByStartDesc(as []Agent) {
	sort.SliceStable(as, func(i, j int) bool {
		ti, oki := ParseTime(as[i].Row.Start)
		tj, okj := ParseTime(as[j].Row.Start)
		if oki != okj {
			return oki
		}
		return ti.After(tj)
	})
}

// findingClass colors a gateway finding: the first two mean a proof was used
// where it should not be, the third is a launch that sent nothing.
func findingClass(f string) string {
	if f == reconcile.FindingNoTraffic {
		return "g-untagged"
	}
	return "g-invalid"
}

// findingLabel is the short name of a finding of an agent row, as the card and the Markdown show it.
func findingLabel(f reconcile.RowFinding) string {
	switch f.Finding {
	case reconcile.FindingUnsafeMode:
		if f.Allowed {
			return f.Mode + " mode, allowed"
		}
		return f.Mode + " mode"
	case reconcile.FindingLifecycleAncestor:
		return "package script"
	case reconcile.FindingConfigUnapproved:
		return "unapproved configuration"
	}
	return f.Finding
}

// fwChips writes framework ids as small labelled codes: the name of an id is
// its tooltip. The report is one self-contained file, so no id is a link.
func fwChips(r *framework.Refs) string {
	if r == nil {
		return ""
	}
	d := framework.Default()
	var b strings.Builder
	for _, id := range r.IDs() {
		fmt.Fprintf(&b, " <code class=\"fw-id\" title=\"%s\">%s</code>", esc(d.Name(id)), esc(id))
	}
	return b.String()
}

// fwInline is fwChips for the end of a line of a list.
func fwInline(r *framework.Refs) string {
	if r == nil || r.IsZero() {
		return ""
	}
	return " <span class=\"fw\">" + fwChips(r) + "</span>"
}

// htmlFrameworks lists the framework ids of the report, a group per framework,
// each id with its name and the number of agents and findings that carry it.
func (r *Report) htmlFrameworks(b *strings.Builder) {
	if len(r.Frameworks) == 0 {
		return
	}
	b.WriteString("<section id=\"frameworks\" aria-labelledby=\"h-frameworks\">\n<h2 id=\"h-frameworks\">Threat frameworks</h2>\n")
	b.WriteString("<p class=\"sub\">The MITRE ATLAS and OWASP ids of what this report found, for audits and tickets. An id says what a result is evidence of, not that agent-tag covers the item: <code>docs/threat-model.md</code> has the coverage.</p>\n")
	b.WriteString("<div class=\"fw-groups\">\n")
	group := ""
	open := false
	for _, u := range r.Frameworks {
		if u.Framework != group {
			if open {
				b.WriteString("</ul>\n")
			}
			group, open = u.Framework, true
			fmt.Fprintf(b, "<h3>%s</h3>\n<ul class=\"fw-chips\">\n", esc(u.Framework))
		}
		count := plural1(u.Agents, "agent")
		if u.Findings > 0 {
			count += ", " + plural1(u.Findings, "finding")
		}
		fmt.Fprintf(b, "<li><code>%s</code> %s <span class=\"n\">%s</span></li>\n", esc(u.ID), esc(u.Name), esc(count))
	}
	if open {
		b.WriteString("</ul>\n")
	}
	b.WriteString("</div>\n</section>\n")
}

// plural1 writes "1 agent" and "3 agents".
func plural1(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}
