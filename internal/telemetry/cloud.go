package telemetry

import "time"

// Sources of a cloud event.
const (
	// SourceGitHubAudit is a record of the audit log of a GitHub enterprise or
	// organisation (internal/telemetry/github).
	SourceGitHubAudit = "github-audit"
	// SourceGit is a commit of a repository (internal/telemetry/git).
	SourceGit = "git"
)

// CloudEvent is one observation of a cloud agent: an event of a platform's
// audit log, or a commit. The agent does not run on an endpoint, so what is
// known about it is what the platform and the commit say, and nothing in it
// is an operating system fact. The audit log's agent fields are written by
// the platform; the author, the committer and the trailers of a commit are
// written by whoever made it (git does not authenticate them), which the
// reconciler's verdicts say.
type CloudEvent struct {
	// Source is SourceGitHubAudit or SourceGit.
	Source string `json:"source"`
	// Time is when the event happened (the commit's author date).
	Time time.Time `json:"time,omitzero"`
	// ID names the record: the audit log's document id, or a commit's hash.
	ID string `json:"id,omitempty"`
	// Repo is "owner/name", "" when the record names none.
	Repo string `json:"repo,omitempty"`

	// Audit log records.

	// Action is the event ("pull_request.create"), Actor who did it, and
	// ActorIsAgent and ActorIsBot the platform's flags of the actor.
	Action        string `json:"action,omitempty"`
	Actor         string `json:"actor,omitempty"`
	ActorIsAgent  bool   `json:"actor_is_agent,omitempty"`
	ActorIsBot    bool   `json:"actor_is_bot,omitempty"`
	AgentSession  string `json:"agent_session_id,omitempty"`
	Requester     string `json:"user,omitempty"`
	Org           string `json:"org,omitempty"`
	TokenScopes   string `json:"token_scopes,omitempty"`
	AccessType    string `json:"programmatic_access_type,omitempty"`
	WorkflowWrite bool   `json:"workflow_write,omitempty"`

	// Commits.

	Author    Person    `json:"author,omitzero"`
	Committer Person    `json:"committer,omitzero"`
	CoAuthors []Person  `json:"co_authors,omitempty"`
	Trailers  []Trailer `json:"trailers,omitempty"`
	Subject   string    `json:"subject,omitempty"`
}

// Person is a name and address of a commit.
type Person struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}

// IsZero reports whether the person is empty.
func (p Person) IsZero() bool { return p.Name == "" && p.Email == "" }

// Trailer is a trailer of a commit message.
type Trailer struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// CloudStats says what a cloud reader saw: how many records the input had,
// and how many it could not read. Only the records that can be about an agent
// are emitted, so Records is larger than the number of events.
type CloudStats struct {
	Records int
	Skipped int
	// SkippedWhy is the first reason a record was skipped, without its value.
	SkippedWhy string
}
