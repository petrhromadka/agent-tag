package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"

	"github.com/petrhromadka/agent-tag/internal/authzen"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// PolicyVersion is the value of the "version" member of a policy file.
const PolicyVersion = 1

// Values of LogRecord.Policy.
const (
	PolicyAllow = "allow"
	PolicyDeny  = "deny"
)

// Reasons of a denial, as the label of the policy_denials_total metric.
const (
	PolicyReasonDenyRule    = "deny-rule"
	PolicyReasonNoAllowRule = "no-allow-rule"
)

// maxPolicySize is the largest policy file read.
const maxPolicySize = 1 << 20

// PolicyRule is one rule of a Policy. A rule matches a request when every
// member it sets matches: each list matches when any of its entries does,
// and a member that is absent matches everything. A rule must set at least
// one of the matchers, so that no rule allows or denies everything by
// accident.
type PolicyRule struct {
	// ID names the rule in the log and in the metrics. Required, unique
	// within the policy.
	ID string `json:"id"`
	// Reason is shown to the client and logged as policy_reason when a deny
	// rule matches. Defaults to "denied by policy".
	Reason string `json:"reason,omitempty"`
	// Message is the operator's note to the client of a request this deny
	// rule refuses: who to ask, where the access form is. It is added to the
	// error message and replaces the standard advice ("fix") of the body.
	Message string `json:"message,omitempty"`

	// Owners match the owner name of the tag. "*" in an entry matches any
	// run of characters. Two trusted owners can use the same display
	// name; use OwnerKeys to name a key.
	Owners []string `json:"owners,omitempty"`
	// OwnerKeys match the owner key of the tag: a fingerprint (32 hex) or
	// a short key id (12 hex).
	OwnerKeys []string `json:"owner_keys,omitempty"`
	// Agents match the agent name of the tag ("*" allowed).
	Agents []string `json:"agents,omitempty"`
	// Kinds match the agent kind of the tag ("*" allowed).
	Kinds []string `json:"kinds,omitempty"`
	// Purposes match the purpose of the tag ("*" allowed). A tag without a
	// purpose matches only a rule that sets no purposes.
	Purposes []string `json:"purposes,omitempty"`
	// Routes match the start of the request path: "/anthropic/" is a whole
	// route, "/gemini/v1beta/models/gemini-2.5-pro" one model of it.
	Routes []string `json:"routes,omitempty"`
}

// PolicyFile is the JSON form of a Policy.
type PolicyFile struct {
	Version int `json:"version"`
	// Deny rules are checked first; the first match denies.
	Deny []PolicyRule `json:"deny,omitempty"`
	// Allow rules: when there is at least one, a request that matches
	// none of them is denied. Without any allow rule everything that no
	// deny rule matches is allowed.
	Allow []PolicyRule `json:"allow,omitempty"`
	// NoAllowMessage is the operator's note (like a deny rule's message) for
	// a request that no allow rule matches.
	NoAllowMessage string `json:"no_allow_message,omitempty"`
	// Quotas limit the requests and tokens of the requests they match; see
	// QuotaRule. They apply to requests with a valid proof that the deny and
	// allow rules let through.
	Quotas []QuotaRule `json:"quotas,omitempty"`
	// RequireApproval rules hold the requests they match until a person with
	// an approver key has approved them ('agent-tag approve'): the first
	// matching rule gates the request, which goes on only with a valid
	// approval for its tag and that rule, in the Agent-Tag-Approval field or
	// in the gateway's approvals directory. Only requests that the deny and
	// allow rules let through are asked for one. A rule's message is the
	// operator's note to the person who is refused.
	RequireApproval []PolicyRule `json:"require_approval,omitempty"`
	// AuthZEN names a policy decision point that the gateway asks, for every
	// request with a valid proof that the rules above let through
	// (docs/authzen.md): a denial refuses the request in require mode.
	AuthZEN *authzen.Config `json:"authzen,omitempty"`
}

// Policy decides, for a request with a valid proof, whether the owner, the
// agent and its purpose may use the route. It is the authorization half of
// require mode: the proof says who sent the request, the policy says what
// they may do. A Policy is read-only; to change it, build a new one and
// store it in a PolicyStore.
type Policy struct {
	deny, allow []PolicyRule
	quotas      []QuotaRule
	noAllowMsg  string
	tokenQuotas bool // a quota has a daily token budget
	approval    []PolicyRule
	authzen     *authzen.Client
}

// PolicyDecision is the outcome of Policy.Eval.
type PolicyDecision struct {
	// Action is PolicyAllow or PolicyDeny.
	Action string
	// Rule is the id of the rule that decided; empty when no deny rule
	// matched and the policy has no allow rules (allow), or when no allow
	// rule matched (deny).
	Rule string
	// Reason explains a denial; empty for an allow.
	Reason string
	// Message is the operator's message of the deny rule (or of the policy,
	// for no allow rule matching); empty when there is none.
	Message string
}

// Denied reports whether the decision is a denial.
func (d PolicyDecision) Denied() bool { return d.Action == PolicyDeny }

// ParsePolicy parses and checks a policy file: unknown members, a wrong
// version, a missing or repeated rule id and a rule without matchers are
// errors.
func ParsePolicy(data []byte) (*Policy, error) {
	var f PolicyFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("policy: more than one JSON value")
	}
	if f.Version != PolicyVersion {
		return nil, fmt.Errorf("policy: version must be %d", PolicyVersion)
	}
	seen := map[string]bool{}
	check := func(kind string, rules []PolicyRule) error {
		for i := range rules {
			r := &rules[i]
			if r.ID == "" {
				return fmt.Errorf("policy: %s rule %d has no id", kind, i+1)
			}
			if seen[r.ID] {
				return fmt.Errorf("policy: rule id %q is used twice", r.ID)
			}
			seen[r.ID] = true
			if kind == "allow" && r.Reason != "" {
				return fmt.Errorf("policy: allow rule %q has a reason (only deny rules have one)", r.ID)
			}
			if kind == "require_approval" && r.Reason != "" {
				return fmt.Errorf("policy: require_approval rule %q has a reason (only deny rules have one; message is the note to the person refused)", r.ID)
			}
			if kind == "allow" && r.Message != "" {
				return fmt.Errorf("policy: allow rule %q has a message (only deny rules and quotas have one; no_allow_message covers a request no allow rule matches)", r.ID)
			}
			if len(r.Owners)+len(r.OwnerKeys)+len(r.Agents)+len(r.Kinds)+len(r.Purposes)+len(r.Routes) == 0 {
				return fmt.Errorf("policy: %s rule %q sets no owners, owner_keys, agents, kinds, purposes or routes", kind, r.ID)
			}
			if err := checkMatchers(r); err != nil {
				return err
			}
			if kind == "deny" && r.Reason == "" {
				r.Reason = "denied by policy"
			}
			if len(r.Message) > maxMessage {
				return fmt.Errorf("policy: rule %q: message is longer than %d bytes", r.ID, maxMessage)
			}
		}
		return nil
	}
	if err := check("deny", f.Deny); err != nil {
		return nil, err
	}
	if err := check("allow", f.Allow); err != nil {
		return nil, err
	}
	if err := check("require_approval", f.RequireApproval); err != nil {
		return nil, err
	}
	if len(f.NoAllowMessage) > maxMessage {
		return nil, fmt.Errorf("policy: no_allow_message is longer than %d bytes", maxMessage)
	}
	tokens := false
	for i := range f.Quotas {
		q := &f.Quotas[i]
		if q.ID == "" {
			return nil, fmt.Errorf("policy: quota %d has no id", i+1)
		}
		if seen[q.ID] {
			return nil, fmt.Errorf("policy: rule id %q is used twice", q.ID)
		}
		seen[q.ID] = true
		q.match = PolicyRule{ID: q.ID, Owners: q.Owners, OwnerKeys: q.OwnerKeys, Agents: q.Agents, Kinds: q.Kinds, Purposes: q.Purposes, Routes: q.Routes}
		if err := checkMatchers(&q.match); err != nil {
			return nil, err
		}
		q.OwnerKeys = q.match.OwnerKeys
		if err := q.check(); err != nil {
			return nil, err
		}
		if len(q.Message) > maxMessage {
			return nil, fmt.Errorf("policy: quota %q: message is longer than %d bytes", q.ID, maxMessage)
		}
		tokens = tokens || q.TokensPerDay > 0
	}
	p := &Policy{deny: f.Deny, allow: f.Allow, quotas: f.Quotas, noAllowMsg: f.NoAllowMessage, tokenQuotas: tokens, approval: f.RequireApproval}
	if f.AuthZEN != nil {
		if f.AuthZEN.Launch {
			return nil, errors.New("policy: authzen.launch is a setting of the hook policy ('run' asks, the gateway does not)")
		}
		cl, err := authzen.NewClient(*f.AuthZEN)
		if err != nil {
			return nil, fmt.Errorf("policy: %w", err)
		}
		p.authzen = cl
	}
	return p, nil
}

// maxMessage bounds an operator message: it goes into every refusal.
const maxMessage = 1024

// checkMatchers normalizes and checks the matchers of a rule: owner keys are
// lower case hex, routes start with a slash, no entry is empty.
func checkMatchers(r *PolicyRule) error {
	for j, k := range r.OwnerKeys {
		k = strings.ToLower(k)
		if !isHexString(k, 12) && !isHexString(k, 32) {
			return fmt.Errorf("policy: rule %q: owner key %q is not a fingerprint (32 hex) or short key id (12 hex)", r.ID, k)
		}
		r.OwnerKeys[j] = k
	}
	for _, rt := range r.Routes {
		if !strings.HasPrefix(rt, "/") {
			return fmt.Errorf("policy: rule %q: route %q must start with \"/\"", r.ID, rt)
		}
	}
	for _, list := range [][]string{r.Owners, r.OwnerKeys, r.Agents, r.Kinds, r.Purposes, r.Routes} {
		for _, v := range list {
			if v == "" {
				return fmt.Errorf("policy: rule %q has an empty entry", r.ID)
			}
		}
	}
	return nil
}

// LoadPolicy reads and parses a policy file.
func LoadPolicy(path string) (*Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPolicySize+1))
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if len(data) > maxPolicySize {
		return nil, fmt.Errorf("policy: %s is larger than %d bytes", path, maxPolicySize)
	}
	return ParsePolicy(data)
}

// Rules returns the number of rules, deny and allow.
func (p *Policy) Rules() (deny, allow int) { return len(p.deny), len(p.allow) }

// AuthZEN returns the client of the policy decision point the policy names,
// or nil.
func (p *Policy) AuthZEN() *authzen.Client { return p.authzen }

// ApprovalRules returns the number of require_approval rules.
func (p *Policy) ApprovalRules() int { return len(p.approval) }

// ApprovalRule returns the first require_approval rule that matches a request
// whose proof is valid, or nil.
func (p *Policy) ApprovalRule(res Result, path string) *PolicyRule {
	for i := range p.approval {
		if p.approval[i].matches(res, path) {
			return &p.approval[i]
		}
	}
	return nil
}

// Quotas returns the number of quota rules.
func (p *Policy) Quotas() int { return len(p.quotas) }

// QuotaRules returns the quota rules that match a request whose proof is
// valid, in file order.
func (p *Policy) QuotaRules(res Result, path string) []*QuotaRule {
	var out []*QuotaRule
	for i := range p.quotas {
		if p.quotas[i].matches(res, path) {
			out = append(out, &p.quotas[i])
		}
	}
	return out
}

// Eval decides about a request whose proof is valid (res.OK()); path is the
// request path as the client sent it, decoded. Deny rules come first, in
// file order; then, if the policy has allow rules, the first one that
// matches allows and none denies.
func (p *Policy) Eval(res Result, path string) PolicyDecision {
	for i := range p.deny {
		if p.deny[i].matches(res, path) {
			return PolicyDecision{Action: PolicyDeny, Rule: p.deny[i].ID, Reason: p.deny[i].Reason, Message: p.deny[i].Message}
		}
	}
	if len(p.allow) == 0 {
		return PolicyDecision{Action: PolicyAllow}
	}
	for i := range p.allow {
		if p.allow[i].matches(res, path) {
			return PolicyDecision{Action: PolicyAllow, Rule: p.allow[i].ID}
		}
	}
	return PolicyDecision{Action: PolicyDeny, Reason: "no allow rule matches this owner, agent, purpose and route", Message: p.noAllowMsg}
}

func (r *PolicyRule) matches(res Result, path string) bool {
	return anyGlob(r.Owners, res.Owner) &&
		anyKey(r.OwnerKeys, res.KID) &&
		anyGlob(r.Agents, res.Agent) &&
		anyGlob(r.Kinds, res.Kind) &&
		anyGlob(r.Purposes, res.Purpose) &&
		anyPrefix(r.Routes, path)
}

// anyGlob reports whether list is empty or has an entry that matches s.
func anyGlob(list []string, s string) bool {
	if len(list) == 0 {
		return true
	}
	for _, g := range list {
		if glob(g, s) {
			return true
		}
	}
	return false
}

func anyPrefix(list []string, s string) bool {
	if len(list) == 0 {
		return true
	}
	for _, p := range list {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func anyKey(list []string, kid string) bool {
	if len(list) == 0 {
		return true
	}
	for _, k := range list {
		if k == kid || (len(k) == 12 && kid != "" && k == tag.ShortKeyID(kid)) {
			return true
		}
	}
	return false
}

// glob matches s against a pattern in which "*" stands for any run of
// characters (including none) and every other character for itself.
func glob(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, last)
}

func isHexString(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// PolicyStore holds the current Policy and can replace it while requests are
// being served. The zero value holds none: nothing is denied by policy.
type PolicyStore struct {
	cur atomic.Pointer[Policy]
}

// Store makes p the current policy; nil removes it.
func (s *PolicyStore) Store(p *Policy) { s.cur.Store(p) }

// Load returns the current policy, or nil.
func (s *PolicyStore) Load() *Policy {
	if s == nil {
		return nil
	}
	return s.cur.Load()
}
