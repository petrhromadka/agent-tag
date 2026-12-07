package report

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// actions builds the "what to do" list from the verdicts, most urgent first.
// Every entry names how many agents or findings it covers and where, so a
// reader can act without opening the tables.
func actions(r *Report) []Action {
	var out []Action
	add := func(sev int, count int, title, detail, command string) {
		out = append(out, Action{Severity: sev, Count: count, Title: title, Detail: detail, Command: command})
	}

	// Invalid claims, grouped by the first check that failed.
	byReason := map[string][]*Agent{}
	posing := 0
	for i := range r.Agents {
		a := &r.Agents[i]
		if a.Group != GroupInvalid {
			continue
		}
		byReason[reasonClass(a.Row.Reason)] = append(byReason[reasonClass(a.Row.Reason)], a)
		if a.Row.ClaimsMyKey {
			posing++
		}
	}
	if posing > 0 {
		add(1, posing, fmt.Sprintf("%s claim%s one of your keys and fail%s the check", agentCount(posing), plural(posing, "s", ""), plural(posing, "s", "")),
			"Someone is posing as your agent, or one of your tags was copied. Find the processes below, check how they started, and revoke the tag if it was stolen.",
			"agent-tag revoke <tag id>")
	}
	reasons := make([]string, 0, len(byReason))
	for k := range byReason {
		reasons = append(reasons, k)
	}
	sort.Slice(reasons, func(i, j int) bool {
		a, b := reasonRank(reasons[i]), reasonRank(reasons[j])
		if a != b {
			return a < b
		}
		return reasons[i] < reasons[j]
	})
	for _, k := range reasons {
		as := byReason[k]
		where := hostList(as)
		switch k {
		case reconcile.ReasonLauncher:
			add(2, len(as), fmt.Sprintf("%s launched through a program that is not a known agent-tag build%s", agentCount(len(as)), where),
				"Either the program is a fake launcher that only writes a tag id on its command line, or it is your own build that this verifier does not know. Stop the processes if you do not recognize the build; vouch for it if you do.",
				"agent-tag publish --launcher /path/to/agent-tag")
		case reconcile.ReasonRevoked:
			add(2, len(as), fmt.Sprintf("%s running under a revoked tag%s", agentCount(len(as)), where),
				"The tag was revoked before these processes started. Stop them and issue a new tag if the agent is still wanted.",
				"agent-tag issue --agent <name> --ttl 30d")
		case reconcile.ReasonExpired, reconcile.ReasonNotYetValid:
			add(3, len(as), fmt.Sprintf("%s started outside the validity of its tag%s", agentCount(len(as)), where),
				"The tag had expired (or was not yet valid) when the process started. Issue a fresh tag and start the agent again through it.",
				"agent-tag issue --agent <name> --ttl 30d")
		case reconcile.ReasonBadSignature:
			add(2, len(as), fmt.Sprintf("%s with a tag whose signature does not verify%s", agentCount(len(as)), where),
				"The tag on the command line is malformed or was altered. Treat it as forged.", "")
		case reconcile.ReasonUnknownTag:
			add(3, len(as), fmt.Sprintf("%s with a tag this verifier does not know%s", agentCount(len(as)), where),
				"The tag is in no registry that was read, or its key is not trusted. If the owner is a colleague or your organization, pull their registry or trust their key; otherwise the agent is foreign.",
				"agent-tag pull <registry URL>")
		case "binding-mismatch":
			add(2, len(as), fmt.Sprintf("%s running a valid tag outside its bindings%s", agentCount(len(as)), where),
				"The tag is genuine but was used with another host, account, program or launch mode than the one it names. That is what a stolen tag looks like. Find out who started the process and revoke the tag.",
				"agent-tag revoke <tag id>")
		default:
			add(3, len(as), fmt.Sprintf("%s whose tag claim does not hold%s", agentCount(len(as)), where),
				"See the reasons in the table below.", "")
		}
	}

	if n := r.Totals.Untagged; n > 0 {
		var us []*Agent
		for i := range r.Agents {
			if r.Agents[i].Group == GroupUntagged {
				us = append(us, &r.Agents[i])
			}
		}
		add(4, n, fmt.Sprintf("%s without a tag%s", agentCount(n), hostList(us)),
			"Known agents that no agent-tag launcher started and nothing attached to. Start them through agent-tag so that they carry your tag, or set up the agent's own hook, and stop them if they should not run at all.",
			"agent-tag integrate <agent> --tag <tag id>")
	}
	if n := r.Totals.Other; n > 0 {
		var os []*Agent
		for i := range r.Agents {
			if r.Agents[i].Group == GroupOther {
				os = append(os, &r.Agents[i])
			}
		}
		add(5, n, fmt.Sprintf("%s under a valid tag of another owner%s", agentCount(n), hostList(os)),
			"The tags verify, so these are not forgeries, but they are not yours. Check that you meant to trust that owner; if not, remove their key from the trust store.",
			"agent-tag list --tags")
	}

	if t := r.Traffic; t != nil {
		for _, f := range t.Findings {
			switch f.Finding {
			case reconcile.FindingUnknownLaunch:
				add(2, 1, fmt.Sprintf("Gateway traffic from launch %s that no launcher record explains", shortID(f.LaunchID)),
					sentence(f.Detail)+" Check the host named in the gateway log.", "")
			case reconcile.FindingHostMismatch:
				add(2, 1, fmt.Sprintf("Gateway saw launch %s from a host other than the launch's", shortID(f.LaunchID)),
					sentence(f.Detail)+" A launch proof used on another machine is a sign of a copied credential.", "")
			case reconcile.FindingNoTraffic:
				add(5, 1, fmt.Sprintf("Launch %s was started with a gateway but sent no requests", shortID(f.LaunchID)),
					sentence(f.Detail)+" Check that the agent honors the proxy base URL; one that does not is talking to the vendor directly.", "")
			default:
				add(5, 1, "Gateway finding: "+f.Finding, sentence(f.Detail), "")
			}
		}
		// A refusal is the gateway stopping a request: somebody asked for the model without a proof that holds. A report
		// of such a log never says "nothing stands out"; this entry says who to ask.
		if n := t.Rejected; n > 0 {
			add(4, n, fmt.Sprintf("%d model API request%s refused by the gateway", n, plural(n, "", "s")),
				fmt.Sprintf("The gateway stopped %s in require mode, so %s did not reach the model API. The Model API traffic section lists the refusals by owner and the gateway verdicts: find out who sent %s, and whether that agent should have run under a valid tag.",
					plural(n, "it", "them"), plural(n, "it", "they"), plural(n, "it", "them")),
				"")
		}
		if n := t.Verdicts["claim-invalid"]; n > 0 && len(t.Findings) == 0 {
			add(3, n, fmt.Sprintf("%d model API request%s with an invalid proof reached the gateway", n, plural(n, "", "s")),
				"Look at the gateway log for the reasons; in observe mode these requests were forwarded anyway. Switch the gateway to require mode to stop them.",
				"agent-tag gateway --mode require")
		}
	}

	if t := r.ToolCalls; t != nil {
		for _, f := range t.Findings {
			switch f.Finding {
			case reconcile.FindingActionUnknownLaunch:
				add(2, 1, fmt.Sprintf("Tool calls recorded under launch %s that no launcher record explains", shortID(f.LaunchID)),
					sentence(f.Detail)+" The action log is self-reported: check the host and who can write to it.", "")
			case reconcile.FindingActionTagMismatch:
				add(2, 1, fmt.Sprintf("Tool calls of launch %s name another tag than the launch used", shortID(f.LaunchID)),
					sentence(f.Detail)+" Records written by another process, or a tag copied into a hook.", "")
			case reconcile.FindingUnauditedSession:
				add(4, 1, fmt.Sprintf("Verified agent of launch %s has no audit trail", shortID(f.LaunchID)),
					sentence(f.Detail)+" Install the agent's tool hooks, or have it export OpenTelemetry to a file and import that file; until then what it did is unknown.",
					"agent-tag integrate <agent> --tag <tag id> --audit")
			default:
				add(3, 1, fmt.Sprintf("Tool calls of launch %s were recorded on another host", shortID(f.LaunchID)),
					sentence(f.Detail)+" A copied action log, or a launch id used on another machine.", "")
			}
		}
		calls, launches := 0, 0
		for _, l := range t.Launches {
			if l.Verdict == reconcile.ClaimInvalid && l.Calls > 0 {
				calls += l.Calls
				launches++
			}
		}
		if calls > 0 {
			add(3, launches, fmt.Sprintf("%d tool call%s by %s whose tag claim does not hold", calls, plural(calls, "", "s"), agentCount(launches)),
				"The tool calls table below lists them with their verdict. Review what they did before you decide whether to stop the agents.", "")
		}
	}
	r.cloudActions(add)
	r.egressActions(add)
	r.filesActions(add)
	r.configActions(add)
	r.bomActions(add)

	if n := len(r.Problems); n > 0 {
		add(6, n, fmt.Sprintf("%d input problem%s", n, plural(n, "", "s")),
			"Some telemetry could not be read or placed, so the verdicts above may be incomplete. See Input problems at the end of the report.", "")
	}
	if n := r.LaunchersWithoutAgent; n > 0 {
		add(6, n, fmt.Sprintf("%d launcher%s without a recorded agent process", n, plural(n, "", "s")),
			"A launcher started, but the telemetry has no process for the agent it launched. Widen the telemetry export window or check that the EDR records short-lived processes.", "")
	}

	if len(out) == 0 {
		if r.GatewayOnly {
			add(7, 0, "Nothing stands out in the gateway log",
				"No finding and no invalid proof. A gateway log alone cannot say which processes ran: add a scan or a reconcile report to see the agents behind the requests.",
				"agent-tag scan --json > scan.json")
		} else if r.Totals.Total == 0 && r.Cloud != nil {
			add(7, 0, "Nothing needs action",
				fmt.Sprintf("All %d cloud agent session%s run%s under a valid tag. Keep it that way: read the audit log again after each change of the agents' access.", r.Cloud.Counts.Sessions, plural(r.Cloud.Counts.Sessions, "", "s"), plural(r.Cloud.Counts.Sessions, "s", "")),
				"gh api --paginate /orgs/<org>/audit-log > audit.json")
		} else if r.Totals.Total == 0 {
			add(7, 0, "No agents were found in these inputs",
				"Nothing to verify. Check that the input covers the machines and the time you meant, then run the report again.",
				"agent-tag scan")
		} else {
			add(7, 0, "Nothing needs action",
				fmt.Sprintf("All %d agent%s run%s under a valid tag. Keep it that way: watch this machine for new agents, and run the report again after each change.", r.Totals.Total, plural(r.Totals.Total, "", "s"), plural(r.Totals.Total, "s", "")),
				"agent-tag watch")
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity < out[j].Severity })
	return out
}

func reasonClass(reason string) string {
	if strings.HasPrefix(reason, "binding-mismatch") {
		return "binding-mismatch"
	}
	return reason
}

func reasonRank(class string) int {
	switch class {
	case reconcile.ReasonLauncher:
		return 0
	case reconcile.ReasonBadSignature:
		return 1
	case "binding-mismatch":
		return 2
	case reconcile.ReasonRevoked:
		return 3
	case reconcile.ReasonUnknownTag:
		return 4
	case reconcile.ReasonExpired, reconcile.ReasonNotYetValid:
		return 5
	}
	return 6
}

func agentCount(n int) string {
	if n == 1 {
		return "1 agent"
	}
	return fmt.Sprintf("%d agents", n)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// hostList names up to three hosts of the agents, for a title.
func hostList(as []*Agent) string {
	set := map[string]bool{}
	for _, a := range as {
		set[a.Host] = true
	}
	hosts := sortedKeys(set)
	if len(hosts) == 0 || (len(hosts) == 1 && hosts[0] == "") {
		return ""
	}
	if len(hosts) > 3 {
		return fmt.Sprintf(" on %s and %d more hosts", strings.Join(hosts[:3], ", "), len(hosts)-3)
	}
	return " on " + strings.Join(hosts, ", ")
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func oneLine(s string) string { return strings.Join(strings.Fields(strip(s)), " ") }

// sentence makes a reconciler detail a sentence: one line, a capital letter,
// a full stop.
func sentence(s string) string {
	s = oneLine(s)
	if s == "" {
		return ""
	}
	if r := []rune(s); unicode.IsLower(r[0]) {
		s = string(unicode.ToUpper(r[0])) + string(r[1:])
	}
	if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "?") && !strings.HasSuffix(s, "!") {
		s += "."
	}
	return s
}

// configActions adds the actions about the agents' configuration: planted
// project hooks first, then every artifact no trusted allow-list approves.
func (r *Report) configActions(add func(sev, count int, title, detail, command string)) {
	var hooks, before, unlisted, noList int
	where := map[string]bool{}
	for _, c := range r.Configs {
		for _, f := range c.Findings {
			switch f.Code {
			case inventory.CodeProjectHook:
				hooks++
				where[c.Name] = true
			case inventory.CodeBeforeAttach:
				before++
			case inventory.CodeUnlisted:
				unlisted++
				where[c.Name] = true
			}
		}
		if c.AllowLists == 0 {
			noList++
		}
	}
	if hooks > 0 {
		add(2, hooks, fmt.Sprintf("%d hook%s defined in a project directory, on no allow-list", hooks, plural(hooks, "", "s")),
			"A repository can plant a hook that runs commands when an agent starts a session. Read each one under Agent configuration; if you wrote it, allow it, otherwise remove it from the project and find out how it got there."+beforeText(before),
			"agent-tag allow hook <hash>")
	}
	if unlisted > 0 {
		detail := "MCP servers, skills, hooks and rules files that no allow-list of a trusted owner approves. Check each under Agent configuration, then approve what you want."
		if noList > 0 {
			detail += " No trusted allow-list was applied for " + countOf(noList, "input") + ", so everything there counts as not allow-listed."
		}
		add(4, unlisted, fmt.Sprintf("%d agent configuration artifact%s not on an allow-list", unlisted, plural(unlisted, "", "s")), detail,
			"agent-tag allow --current")
	}
}

func beforeText(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" %d of them may run before agent-tag's attach hook, so they can act before the agent is tagged.", n)
}

func countOf(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
