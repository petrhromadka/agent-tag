package reconcile

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// InventoryFormat is the input format name of Defender's AgentsInfo exports
// in the report (internal/telemetry/agentsinfo).
const InventoryFormat = "agentsinfo"

// Findings of the inventory join.
const (
	// FindingInventoriedUntagged: the EDR's inventory lists an agent for a
	// device and account, and no valid tag stands behind it. Reason says
	// whether its processes ran untagged, made a claim that fails, or are not
	// in the telemetry at all.
	FindingInventoriedUntagged = "inventoried-untagged"
	// FindingTaggedNotInventoried: a verified agent whose product the EDR
	// inventories, and the inventory has no profile of it for that device and
	// account.
	FindingTaggedNotInventoried = "tagged-not-inventoried"
	// FindingAutoApprove: the inventory says the agent runs with auto-approve
	// (it executes actions without asking its user), and the valid tag of one
	// of its processes (verified or of another trusted owner) does not allow
	// that.
	FindingAutoApprove = "auto-approve"
)

// Reasons of an inventory finding.
const (
	ReasonNoProcess          = "no-process"              // inventoried-untagged: no process of the agent in the telemetry
	ReasonAgentNotListed     = "agent-not-listed"        // tagged-not-inventoried: the device has profiles, none of this agent and account
	ReasonDeviceNotInventory = "device-not-in-inventory" // tagged-not-inventoried: the inventory has no profile of the device at all
	ReasonTagForbids         = "tag-does-not-allow"      // auto-approve
)

// Verdicts of an inventory profile besides the verdicts of processes.
const (
	// InvNoProcess: no process of the agent, device and account is in the
	// telemetry, so there is nothing to verify.
	InvNoProcess = "no-process"
	// InvUnmapped: the agent catalog has no process to look for under the
	// name the inventory gives the agent (an editor, an extension), so
	// reconcile cannot tell anything about it.
	InvUnmapped = "unmapped"
)

// Inventory is the join of an EDR's inventory of the AI agents on its
// devices with the verdicts. It is present when an inventory was given.
type Inventory struct {
	Counts InventoryCounts `json:"counts"`
	// Agents are the current profiles, ordered by device, account, name and
	// id.
	Agents []InventoryRow `json:"agents"`
	// Findings are what does not add up.
	Findings []InventoryFinding `json:"findings,omitempty"`
}

// InventoryCounts summarizes the inventory.
type InventoryCounts struct {
	// Records is how many records the inventory had, Profiles how many
	// agents they describe now: the newest record of each agent, without the
	// ones whose lifecycle says Deleted or Uninstalled (Removed).
	Records  int `json:"records"`
	Profiles int `json:"profiles"`
	Removed  int `json:"removed,omitempty"`
	// The verdict of each profile: the worst of its processes.
	Verified     int `json:"verified"`
	OtherOwner   int `json:"other_owner"`
	ClaimInvalid int `json:"claim_invalid"`
	Untagged     int `json:"untagged"`
	NoProcess    int `json:"no_process"`
	Unmapped     int `json:"unmapped"`
	// AutoApprove counts the profiles whose agent runs with auto-approve.
	AutoApprove int `json:"auto_approve"`
	// NotListable counts verified agents of products the EDR's inventory does
	// not name (no defender_name in the catalog), which cannot be joined.
	NotListable int `json:"not_listable,omitempty"`
	Findings    int `json:"findings"`
}

// InventoryRow is one current profile of the inventory and what reconcile
// knows about it.
type InventoryRow struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name"`
	Vendor  string `json:"vendor,omitempty"`
	Version string `json:"version,omitempty"`
	Device  string `json:"device"`
	Account string `json:"account,omitempty"`
	Process string `json:"process,omitempty"`
	// TrustedProcess and AutoApprove are what the inventory records; absent
	// when it does not say.
	TrustedProcess *bool    `json:"trusted_process,omitempty"`
	AutoApprove    *bool    `json:"auto_approve,omitempty"`
	MCPServers     []string `json:"mcp_servers,omitempty"`
	Recorded       string   `json:"recorded,omitempty"`

	// Verdict is the worst verdict of the agent processes of this device,
	// account and agent (claim-invalid, untagged, other-owner, verified), or
	// no-process or unmapped.
	Verdict string `json:"verdict"`
	// Processes counts those agent processes.
	Processes int `json:"processes"`
	// TagIDs and Owners are those of the verified and other-owner processes.
	TagIDs   []string `json:"tag_ids,omitempty"`
	Owners   []string `json:"owners,omitempty"`
	Findings []string `json:"findings,omitempty"`
}

// InventoryFinding is one thing about the inventory that does not add up.
type InventoryFinding struct {
	Finding string `json:"finding"`
	Reason  string `json:"reason,omitempty"`
	Device  string `json:"device"`
	Account string `json:"account,omitempty"`
	// Agent is the agent as the inventory names it, or the catalog's name
	// for a verified agent the inventory lacks.
	Agent string `json:"agent"`
	// AgentID is the inventory's id of the profile (not for
	// tagged-not-inventoried).
	AgentID   string `json:"agent_id,omitempty"`
	TagID     string `json:"tag_id,omitempty"`
	Owner     string `json:"owner,omitempty"`
	Processes int    `json:"processes,omitempty"`
	Detail    string `json:"detail"`
	// Frameworks are the threat framework ids of the finding (rules/frameworks.json).
	Frameworks *framework.Refs `json:"frameworks,omitempty"`
}

// invState collects the inventory of a run.
type invState struct {
	given    bool
	records  int
	profiles map[string]*invEntry
	order    []string
}

type invEntry struct {
	telemetry.InventoryAgent
	seq int
}

// AddInventory registers an inventory input, like AddInput does for process
// telemetry. device is the device of profiles that name none. Profiles
// without a device are listed as problems, not errors.
func (r *Reconciler) AddInventory(format, file, device string) func(telemetry.InventoryAgent) error {
	if r.inv.profiles == nil {
		r.inv.profiles = map[string]*invEntry{}
	}
	r.inv.given = true
	r.inputs = append(r.inputs, Input{Format: format, File: file})
	idx := len(r.inputs) - 1
	return func(a telemetry.InventoryAgent) error {
		if a.Device == "" {
			a.Device = device
		}
		a.Device, a.Name = strings.TrimSpace(a.Device), strings.TrimSpace(a.Name)
		if a.Device == "" || a.Name == "" {
			r.Problem("%s %s: skipped a profile (%q): it names no device or no agent", format, file, a.ID)
			return nil
		}
		r.inputs[idx].Events++
		r.inv.records++
		// The newest record of an agent describes it; of two records of one
		// time the later one in the input.
		key := strings.ToLower(a.ID)
		if key == "" {
			key = strings.ToLower(telemetry.HostKey(a.Device) + "|" + accountKey(a.Account) + "|" + a.Name)
		}
		seq := r.inv.records
		if old := r.inv.profiles[key]; old != nil {
			if a.Time.Before(old.Time) {
				return nil
			}
		} else {
			r.inv.order = append(r.inv.order, key)
		}
		r.inv.profiles[key] = &invEntry{InventoryAgent: a, seq: seq}
		return nil
	}
}

func accountKey(a telemetry.Account) string {
	name := a.Name
	if name == "" {
		name = a.UPN
	}
	return telemetry.AccountKey(name)
}

// modesAllowAutoApprove says whether a tag allows its agent to run with
// auto-approve: its modes binding names auto-approve or bypass. A tag that
// does not say allows only interactive runs.
func modesAllowAutoApprove(t *tag.Tag) bool {
	return t != nil && catalog.ModeAllowed(t.Modes, catalog.ModeAutoApprove)
}

// accountsMatch reports whether the account of a process and the account of
// an inventory profile are the same: by SID when both have one, else by name
// without domain, case folded. When either names no account the device and
// agent decide.
func accountsMatch(p *telemetry.Account, a telemetry.Account) bool {
	if p == nil {
		return true // the telemetry names no account: the device and agent decide
	}
	if isSID(p.ID) && isSID(a.ID) {
		return strings.EqualFold(p.ID, a.ID)
	}
	pk, ak := accountKey(*p), accountKey(a)
	return pk == "" || ak == "" || pk == ak
}

// isSID reports whether an account id is a Windows SID (a Unix uid is not
// comparable with one).
func isSID(id string) bool { return strings.HasPrefix(strings.ToUpper(id), "S-1-") }

// verdictRank orders verdicts worst first.
var verdictRank = map[string]int{ClaimInvalid: 0, Untagged: 1, OtherOwner: 2, Verified: 3}

// joinInventory joins the profiles with the agent rows of rep. tags holds
// the verified tag of each row of rep.Processes, nil where there is none.
func (r *Reconciler) joinInventory(rep *Report, tags []*tag.Tag) *Inventory {
	inv := &Inventory{Agents: []InventoryRow{}}
	inv.Counts.Records = r.inv.records

	// Defender's name of each catalog agent, and the other way round.
	defender := map[string]string{} // lower-case inventory name -> catalog name
	listable := map[string]bool{}   // catalog name -> the inventory names it
	for i := range r.cat.Agents {
		a := &r.cat.Agents[i]
		if a.DefenderName != "" {
			defender[strings.ToLower(a.DefenderName)] = a.Name
			listable[a.Name] = true
		}
	}

	var profiles []*invEntry
	for _, k := range r.inv.order {
		p := r.inv.profiles[k]
		if p.Gone() {
			inv.Counts.Removed++
			continue
		}
		profiles = append(profiles, p)
	}
	sort.SliceStable(profiles, func(i, j int) bool {
		a, b := profiles[i], profiles[j]
		if x, y := strings.ToLower(a.Device), strings.ToLower(b.Device); x != y {
			return x < y
		}
		if x, y := accountKey(a.Account), accountKey(b.Account); x != y {
			return x < y
		}
		if x, y := strings.ToLower(a.Name), strings.ToLower(b.Name); x != y {
			return x < y
		}
		return a.ID < b.ID
	})
	inv.Counts.Profiles = len(profiles)

	// The agent rows by host and catalog agent.
	type key struct{ host, agent string }
	byKey := map[key][]int{}
	for i := range rep.Processes {
		p := &rep.Processes[i]
		if p.Role == RoleAgent && p.CatalogAgent != "" {
			k := key{telemetry.HostKey(p.Device), p.CatalogAgent}
			byKey[k] = append(byKey[k], i)
		}
	}
	listedDevices := map[string]bool{}
	matched := map[int]bool{} // agent rows that some profile accounts for

	for _, p := range profiles {
		host := telemetry.HostKey(p.Device)
		listedDevices[host] = true
		row := InventoryRow{
			ID: p.ID, Name: p.Name, Vendor: p.Vendor, Version: p.Version, Device: p.Device,
			Account: describeInventoryAccount(p.Account), Process: p.Process,
			TrustedProcess: p.TrustedProcess, AutoApprove: p.AutoApprove, MCPServers: p.MCPServers,
			Recorded: telemetry.FormatTime(p.Time),
		}
		if p.Time.IsZero() {
			row.Recorded = ""
		}
		catName, mapped := defender[strings.ToLower(p.Name)]
		var hits []int
		if mapped {
			for _, i := range byKey[key{host, catName}] {
				if accountsMatch(rep.Processes[i].Account, p.Account) {
					hits = append(hits, i)
					matched[i] = true
				}
			}
		}
		row.Processes = len(hits)
		switch {
		case !mapped:
			row.Verdict = InvUnmapped
		case len(hits) == 0:
			row.Verdict = InvNoProcess
		default:
			row.Verdict = Verified
			counts := map[string]int{}
			var tagged, notAllowed []int
			for _, i := range hits {
				v := rep.Processes[i].Verdict
				counts[v]++
				if rank, ok := verdictRank[v]; ok && rank < verdictRank[row.Verdict] {
					row.Verdict = v
				}
				if v == Verified || v == OtherOwner {
					tagged = append(tagged, i)
					if tags[i] != nil && !modesAllowAutoApprove(tags[i]) {
						notAllowed = append(notAllowed, i)
					}
				}
			}
			addUnique := func(dst *[]string, s string) {
				if s == "" {
					return
				}
				for _, e := range *dst {
					if e == s {
						return
					}
				}
				*dst = append(*dst, s)
			}
			for _, i := range tagged {
				addUnique(&row.TagIDs, rep.Processes[i].TagID)
				addUnique(&row.Owners, rep.Processes[i].Owner)
			}
			sort.Strings(row.TagIDs)
			sort.Strings(row.Owners)

			switch untagged, invalid := counts[Untagged], counts[ClaimInvalid]; {
			case untagged > 0:
				detail := fmt.Sprintf("Defender lists the agent, and %d of its %d agent processes ran without an agent-tag launcher", untagged, len(hits))
				if invalid > 0 {
					detail += fmt.Sprintf(" and %d claim a tag that does not hold", invalid)
				}
				row.addFinding(inv, FindingInventoriedUntagged, Untagged, p, "", "", len(hits), detail)
			case len(tagged) == 0 && invalid > 0:
				row.addFinding(inv, FindingInventoriedUntagged, ClaimInvalid, p, "", "", len(hits),
					fmt.Sprintf("Defender lists the agent, and no valid tag stands behind it: each of its %d agent processes claims a tag that does not hold", len(hits)))
			}
			if p.AutoApprove != nil && *p.AutoApprove && len(notAllowed) > 0 {
				first := &rep.Processes[notAllowed[0]]
				row.addFinding(inv, FindingAutoApprove, ReasonTagForbids, p, first.TagID, first.Owner, len(notAllowed),
					"Defender records auto-approve for this agent, and the tag of one of its processes does not allow it (a tag that declares no modes allows interactive runs only)")
			}
		}
		if row.Verdict == InvNoProcess {
			row.addFinding(inv, FindingInventoriedUntagged, ReasonNoProcess, p, "", "", 0,
				"Defender lists the agent, and the telemetry has no process of it for this device and account, so no tag can be shown (an agent that has not run in the window, or telemetry that does not cover the device)")
		}
		if p.AutoApprove != nil && *p.AutoApprove {
			inv.Counts.AutoApprove++
		}
		switch row.Verdict {
		case Verified:
			inv.Counts.Verified++
		case OtherOwner:
			inv.Counts.OtherOwner++
		case ClaimInvalid:
			inv.Counts.ClaimInvalid++
		case Untagged:
			inv.Counts.Untagged++
		case InvNoProcess:
			inv.Counts.NoProcess++
		case InvUnmapped:
			inv.Counts.Unmapped++
		}
		inv.Agents = append(inv.Agents, row)
	}

	// Verified agents the inventory does not account for, once per device,
	// account and agent.
	type gkey struct{ host, account, agent string }
	groups := map[gkey]*InventoryFinding{}
	var missing []*InventoryFinding
	for i := range rep.Processes {
		p := &rep.Processes[i]
		if p.Role != RoleAgent || p.Verdict != Verified || p.CatalogAgent == "" || matched[i] {
			continue
		}
		if !listable[p.CatalogAgent] {
			inv.Counts.NotListable++
			continue
		}
		acc := ""
		if p.Account != nil {
			acc = accountKey(*p.Account)
		}
		k := gkey{telemetry.HostKey(p.Device), acc, p.CatalogAgent}
		if f := groups[k]; f != nil {
			f.Processes++
			continue
		}
		reason, detail := ReasonAgentNotListed, "the verified agent runs under a valid tag, and Defender's inventory has no profile of this agent for this device and account (it has other agents of the device)"
		if !listedDevices[k.host] {
			reason, detail = ReasonDeviceNotInventory, "the verified agent runs under a valid tag, and Defender's inventory has no profile for this device at all (not onboarded, no local agent discovery, or an export that does not cover it)"
		}
		f := &InventoryFinding{
			Finding: FindingTaggedNotInventoried, Reason: reason, Device: p.Device, Agent: p.CatalogAgent,
			TagID: p.TagID, Owner: p.Owner, Processes: 1, Detail: detail,
		}
		if p.Account != nil {
			f.Account = describeAccount(p.Account)
		}
		groups[k] = f
		missing = append(missing, f)
	}
	for _, f := range missing {
		inv.Findings = append(inv.Findings, *f)
	}

	order := map[string]int{FindingInventoriedUntagged: 0, FindingAutoApprove: 1, FindingTaggedNotInventoried: 2}
	sort.SliceStable(inv.Findings, func(i, j int) bool {
		a, b := &inv.Findings[i], &inv.Findings[j]
		if order[a.Finding] != order[b.Finding] {
			return order[a.Finding] < order[b.Finding]
		}
		if x, y := strings.ToLower(a.Device), strings.ToLower(b.Device); x != y {
			return x < y
		}
		if x, y := strings.ToLower(a.Agent), strings.ToLower(b.Agent); x != y {
			return x < y
		}
		return a.Account < b.Account
	})
	inv.Counts.Findings = len(inv.Findings)
	if len(profiles) == 0 && r.inv.records > 0 {
		r.Problem("the inventory has %d records and no current local agent: every one is Deleted or Uninstalled", r.inv.records)
	}
	rep.Problems = r.problems
	return inv
}

func describeInventoryAccount(a telemetry.Account) string {
	if a.Name != "" {
		return a.Name
	}
	if a.UPN != "" {
		return a.UPN
	}
	return a.ID
}

// addFinding records a finding of a profile on the inventory and on the row.
func (row *InventoryRow) addFinding(inv *Inventory, finding, reason string, p *invEntry, tagID, owner string, processes int, detail string) {
	row.Findings = append(row.Findings, finding)
	inv.Findings = append(inv.Findings, InventoryFinding{
		Finding: finding, Reason: reason, Device: p.Device, Account: row.Account, Agent: p.Name, AgentID: p.ID,
		TagID: tagID, Owner: owner, Processes: processes, Detail: detail,
	})
}

func (inv *Inventory) writeMarkdown(w io.Writer) {
	var b strings.Builder
	c := inv.Counts
	b.WriteString("\n## Defender inventory\n\n")
	fmt.Fprintf(&b, "%d local agent profiles (%d records, %d removed): %d verified, %d other owner, %d claim invalid, %d untagged, %d with no process in the telemetry, %d the catalog cannot join. %d with auto-approve. **%s.**\n",
		c.Profiles, c.Records, c.Removed, c.Verified, c.OtherOwner, c.ClaimInvalid, c.Untagged, c.NoProcess, c.Unmapped, c.AutoApprove, plural(c.Findings, "finding"))
	if c.NotListable > 0 {
		fmt.Fprintf(&b, "\n%d verified agent processes are of products Defender's inventory does not name, so they cannot be joined.\n", c.NotListable)
	}
	if len(inv.Findings) > 0 {
		b.WriteString("\n| Finding | Device | Account | Agent | Reason | Tag | Owner of the tag | Detail |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, f := range inv.Findings {
			tagID := ""
			if f.TagID != "" {
				tagID = "`" + f.TagID + "`"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", f.Finding, cell(f.Device), cell(f.Account), cell(f.Agent), f.Reason, tagID, cell(f.Owner), cell(f.Detail))
		}
	}
	if len(inv.Agents) > 0 {
		b.WriteString("\n| Device | Account | Agent | Version | Verdict | Processes | Auto-approve | MCP servers |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, a := range inv.Agents {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d | %s | %s |\n", cell(a.Device), cell(a.Account), cell(a.Name), cell(a.Version), a.Verdict, a.Processes, triState(a.AutoApprove), cell(strings.Join(a.MCPServers, ", ")))
		}
	}
	_, _ = io.WriteString(w, b.String())
}

// plural writes a count and its noun.
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func triState(b *bool) string {
	switch {
	case b == nil:
		return "?"
	case *b:
		return "yes"
	}
	return "no"
}
