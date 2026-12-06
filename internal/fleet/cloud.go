package fleet

import (
	"strings"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// cloudRows is how many sessions the overview lists: those that need a look
// first. The Cloud agents section of a report lists them all.
const cloudRows = 8

// CloudView is the cloud agents of the fleet as the overview shows them:
// agents that run on a vendor's servers belong to no host, so they are
// counted apart from the hosts, from the sessions the reports' cloud sections
// name.
type CloudView struct {
	Sessions     int `json:"sessions"`
	Repos        int `json:"repos"`
	Verified     int `json:"verified"`
	Mine         int `json:"mine"`
	OtherOwner   int `json:"other_owner"`
	ClaimInvalid int `json:"claim_invalid"`
	Untagged     int `json:"untagged"`
	Commits      int `json:"commits"`
	Findings     int `json:"findings"`
	// Rows are the sessions that need a look first, then the rest; More is
	// how many sessions are not listed.
	Rows []CloudRow `json:"rows"`
	More int        `json:"more"`
	// RepoRows are the repositories with the most sessions that need a look.
	RepoRows []CloudRepoRow `json:"repo_rows"`
	// NoIdentity names the cloud agents of the catalog whose vendor documents
	// no identity, which no tag can bind.
	NoIdentity []string `json:"no_identity"`
}

// CloudRow is one session.
type CloudRow struct {
	Agent     string `json:"agent"`
	Verdict   string `json:"verdict"`
	Reason    string `json:"reason,omitempty"`
	Repos     string `json:"repos"`
	Requester string `json:"requester,omitempty"`
	Owner     string `json:"owner,omitempty"`
	Evidence  string `json:"evidence"`
	Session   string `json:"session,omitempty"`
	Mine      bool   `json:"mine,omitempty"`
}

// CloudRepoRow is one repository.
type CloudRepoRow struct {
	Repo      string `json:"repo"`
	Sessions  int    `json:"sessions"`
	Attention int    `json:"attention"`
}

// Attention is the number of sessions that need a look.
func (c *CloudView) Attention() int { return c.ClaimInvalid + c.Untagged + c.OtherOwner }

// cloudView reduces the merged cloud section of the model to what the
// overview shows. It is nil when no report has a cloud section.
func cloudView(c *reconcile.Cloud) *CloudView {
	if c == nil {
		return nil
	}
	n := c.Counts
	v := &CloudView{
		Sessions: n.Sessions, Repos: n.Repos, Verified: n.Verified, Mine: n.Mine, OtherOwner: n.OtherOwner, ClaimInvalid: n.ClaimInvalid,
		Untagged: n.Untagged, Commits: n.Commits, Findings: n.Findings, Rows: []CloudRow{}, RepoRows: []CloudRepoRow{}, NoIdentity: append([]string{}, c.NoIdentity...),
	}
	// c.Sessions are sorted worst first by the reconciler.
	for i, s := range c.Sessions {
		if i == cloudRows {
			v.More = len(c.Sessions) - cloudRows
			break
		}
		req := make([]string, len(s.Requesters))
		for j, r := range s.Requesters {
			req[j] = strings.TrimPrefix(r, "github-user:")
		}
		v.Rows = append(v.Rows, CloudRow{
			Agent: clip(s.Actor), Verdict: s.Verdict, Reason: clip(s.Reason), Repos: clip(strings.Join(s.Repos, ", ")), Requester: clip(strings.Join(req, ", ")),
			Owner: clip(s.Owner), Evidence: s.Evidence, Session: clip(s.Session), Mine: s.Mine && s.Verdict == reconcile.Verified,
		})
	}
	for _, r := range c.Repos { // sorted: the most that need a look first
		if len(v.RepoRows) == cloudRows {
			break
		}
		v.RepoRows = append(v.RepoRows, CloudRepoRow{Repo: clip(r.Repo), Sessions: r.Sessions, Attention: r.ClaimInvalid + r.Untagged + r.OtherOwner})
	}
	return v
}
