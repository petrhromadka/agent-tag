package gateway

import (
	"errors"
	"net/http"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// ApprovalHeader is the request field a client sends a human approval in
// ('agent-tag approve' prints it). The gateway removes it before it forwards
// the request.
const ApprovalHeader = "Agent-Tag-Approval"

// DenyApproval is the reason of a refusal by a require_approval rule.
const DenyApproval = "approval-required"

// Values of LogRecord.Approval.
const (
	// ApprovalRequired: a require_approval rule matched and no valid
	// approval came with the request. In require mode the request is
	// refused; in observe mode it is forwarded and this is logged.
	ApprovalRequired = "required"
	// ApprovalGranted: a rule matched and a valid approval let the request
	// through.
	ApprovalGranted = "granted"
)

// Approvals is where a gateway keeps the requests it refused for want of an
// approval and where it finds approvals: the directory of package approval
// (the same one 'agent-tag approve' writes to when it runs as the gateway's
// account), and the approver keys whose approvals count.
type Approvals struct {
	// Dir is the approvals directory.
	Dir string
	// Approvers returns the trusted approver keys; it is called for a request
	// that a rule gates, not for every request.
	Approvers func() (tag.TrustSet, error)
}

// applyApproval checks a request that passed the policy against the
// require_approval rules: the first rule that matches gates the request, and
// it goes on only with a valid approval for this tag and rule, from the
// Agent-Tag-Approval field or from the approvals directory. It records the
// outcome in rec and returns the refusal when the request is to be refused: a
// missing approval refuses only in require mode, in observe mode it is logged
// and nothing is written.
func (b *base) applyApproval(rec *LogRecord, res Result, r *http.Request, path string) *Deny {
	pol := b.policy.Load()
	if pol == nil || !res.OK() {
		return nil
	}
	rule := pol.ApprovalRule(res, path)
	if rule == nil {
		return nil
	}
	digest := approval.RouteDigest(res.TagID, rule.ID)
	reqID := tag.RequestID(digest)
	rec.Approval, rec.ApprovalRule, rec.ApprovalRequest = ApprovalRequired, rule.ID, reqID

	var why error
	if b.approvals == nil || b.approvals.Dir == "" {
		why = errNoApprovals
	} else {
		approvers := tag.TrustSet{}
		if b.approvals.Approvers != nil {
			var err error
			if approvers, err = b.approvals.Approvers(); err != nil {
				why = err
			}
		}
		if why == nil {
			a, err := approval.Lookup(b.approvals.Dir, strings.TrimSpace(r.Header.Get(ApprovalHeader)), digest, res.TagID, approvers, b.now())
			if err == nil {
				rec.Approval, rec.ApprovalID, rec.ApprovedBy = ApprovalGranted, a.ID, tag.ShortKeyID(a.KID)
				return nil
			}
			why = err
		}
	}
	if !b.require {
		return nil
	}
	req := approval.Request{
		ID: reqID, Digest: digest, Surface: approval.SurfaceGateway, Tag: res.TagID, Kind: res.Kind, Host: b.host,
		Tool: "gateway", Detail: gatewayDetail(r.Method, path), Rule: rule.ID, Message: rule.Message,
	}
	if b.approvals != nil && b.approvals.Dir != "" {
		_, _ = approval.Put(b.approvals.Dir, req, b.now())
	}
	return approvalDeny(rule, reqID, why)
}

// gatewayDetail describes a gated request for the person who approves it.
func gatewayDetail(method, path string) string {
	s, _ := audit.Clean(method+" "+path, approval.MaxDetail)
	return s
}

// approvalDeny is the refusal of a request that a require_approval rule holds.
func approvalDeny(rule *PolicyRule, reqID string, why error) *Deny {
	msg := "this route needs a human approval (rule " + rule.ID + ")"
	if rule.Message != "" {
		msg += ": " + rule.Message
	}
	msg += ". Request " + reqID
	if why != nil && !errors.Is(why, approval.ErrNone) {
		msg += " (" + firstLine(why.Error()) + ")"
	}
	fix := "An approver runs 'agent-tag approve " + reqID + " --ttl 10m' (add --once for one request) and the agent retries; the approval can be sent in the " + ApprovalHeader + " field."
	return &Deny{Status: http.StatusForbidden, ErrType: "permission_error", Reason: DenyApproval, Message: msg, Rule: rule.ID, Fix: fix}
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	if len(line) > 200 {
		line = line[:200]
	}
	return line
}

type approvalError string

func (e approvalError) Error() string { return string(e) }

const errNoApprovals approvalError = "the gateway has no approvals directory (start it with --approvals <dir>)"
