package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func decodeDeny(t *testing.T, rec *httptest.ResponseRecorder) denyBody {
	t.Helper()
	var b denyBody
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
		t.Fatalf("not a deny body: %v: %s", err, rec.Body)
	}
	return b
}

func TestDenyBodyAndHeader(t *testing.T) {
	rec := httptest.NewRecorder()
	writeDeny(rec, Deny{Status: 429, ErrType: "rate_limit_error", Reason: DenyQuota, Message: "quota q exceeded", Verdict: VerdictVerified, Rule: "q", RetryAfter: 1500 * time.Millisecond})
	b := decodeDeny(t, rec)
	if rec.Code != 429 || rec.Header().Get(DenyReasonHeader) != "quota-exceeded" || rec.Header().Get("Retry-After") != "2" {
		t.Errorf("%d %v", rec.Code, rec.Header())
	}
	if b.Type != "error" || b.Error.Type != "rate_limit_error" || b.Error.Code != "agent_tag_quota_exceeded" || b.Error.Message != "agent-tag gateway: quota q exceeded" {
		t.Errorf("error object: %+v", b.Error)
	}
	if b.Verdict != "verified" || b.Reason != "quota-exceeded" || b.Rule != "q" || b.Fix == "" {
		t.Errorf("%+v", b)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("content type %q", got)
	}
}

func TestDenyDefaults(t *testing.T) {
	rec := httptest.NewRecorder()
	writeDeny(rec, Deny{Status: 404, ErrType: "not_found_error", Reason: DenyNoRoute, Message: "no route"})
	b := decodeDeny(t, rec)
	if b.Verdict != "none" || b.Rule != "" || b.Fix == "" || rec.Header().Get("Retry-After") != "" {
		t.Errorf("%+v %v", b, rec.Header())
	}
	rec = httptest.NewRecorder()
	writeDeny(rec, Deny{Status: 401, ErrType: "permission_error", Reason: DenyUntagged, Message: "untagged"})
	if rec.Header().Get("Accept-Signature") == "" {
		t.Error("a 401 asks for a proof")
	}
	rec = httptest.NewRecorder()
	writeDeny(rec, Deny{Status: 403, ErrType: "permission_error", Reason: DenyPolicy, Message: "m", Fix: "ask the platform team"})
	if b := decodeDeny(t, rec); b.Fix != "ask the platform team" {
		t.Errorf("the operator's fix replaces the default: %q", b.Fix)
	}
}

func TestEveryReasonHasAFix(t *testing.T) {
	reasons := []string{DenyUntagged, DenyPolicy, DenyApproval, DenyQuota, DenyNoRoute, DenyBodyTooLarge, DenyBodyRead, DenyBadPath, DenyUpstream,
		ReasonMalformed, ReasonDigestMismatch, ReasonStale, ReasonUnknownTag, ReasonBadSignature, ReasonExpired, ReasonNotYetValid, ReasonRevoked,
		ReasonBindingHost, ReasonBindingLaunch, ReasonRevocationsStale, ReasonLaunchCertInvalid, ReasonLaunchCertExpired, ReasonDelegationInvalid,
		ReasonDelegationExpired, ReasonDelegationRevoked, ReasonUndelegatedDevice, ReasonSignatureInvalid, ReasonReplay, ReasonNonceCacheFull, ReasonVerifierUnavailable,
		DenyReceiptRoute, DenyToolScope, DenyHalted, DenyAuthZEN, DenyAuthZENError, DenySignal, ReasonReceiptScopeWidened, ReasonReceiptMissing, ReasonReceiptMalformed, ReasonReceiptUntrustedKey, ReasonReceiptBadSignature, ReasonReceiptExpired,
		ReasonReceiptNotYetValid, ReasonReceiptRevoked, ReasonReceiptHost, ReasonReceiptStatusUnusable, ReasonReceiptWidened, ReasonReceiptOutlives,
		ReasonReceiptPrincipal, ReasonReceiptDepth, ReasonReceiptParentMismatch, ReasonReceiptChainMismatch}
	for _, r := range reasons {
		if defaultFix(r) == "" {
			t.Errorf("reason %q has no default fix", r)
		}
		if strings.Contains(DenyCode(r), "-") || strings.Contains(DenyCode(r), ":") {
			t.Errorf("code %q", DenyCode(r))
		}
	}
	if len(fixes) != len(reasons) {
		t.Errorf("%d fixes for %d reasons", len(fixes), len(reasons))
	}
}

func TestRefusalOfVerification(t *testing.T) {
	rec := httptest.NewRecorder()
	log := &LogRecord{}
	refuseVerification(rec, log, Result{Verdict: VerdictClaimInvalid, Reason: ReasonDigestMismatch, Detail: "body changed"})
	b := decodeDeny(t, rec)
	if rec.Code != http.StatusForbidden || b.Verdict != "claim-invalid" || b.Reason != "digest-mismatch" || b.Error.Code != "agent_tag_digest_mismatch" {
		t.Errorf("%d %+v", rec.Code, b)
	}
	if log.DenyReason != "digest-mismatch" || rec.Header().Get(DenyReasonHeader) != "digest-mismatch" {
		t.Errorf("%+v %v", log, rec.Header())
	}
	rec = httptest.NewRecorder()
	log = &LogRecord{}
	refuseVerification(rec, log, Result{Verdict: VerdictUntagged, Detail: "no proof"})
	if b := decodeDeny(t, rec); rec.Code != 401 || b.Reason != "untagged" || b.Verdict != "untagged" || log.DenyReason != "untagged" {
		t.Errorf("%d %+v", rec.Code, b)
	}
}

func TestPolicyDenyCarriesOperatorMessage(t *testing.T) {
	d := policyDeny(PolicyDecision{Action: PolicyDeny, Rule: "closed", Reason: "route closed", Message: "ask #ai-platform"})
	rec := httptest.NewRecorder()
	writeDeny(rec, *d)
	b := decodeDeny(t, rec)
	if b.Rule != "closed" || b.Fix != "ask #ai-platform" || !strings.Contains(b.Error.Message, "route closed. ask #ai-platform") || b.Reason != "policy-denied" {
		t.Errorf("%+v", b)
	}
}

func TestQuotaDenyMessage(t *testing.T) {
	rules := []*QuotaRule{{ID: "rate", RequestsPerMinute: 30}, {ID: "daily", TokensPerDay: 5000, Message: "request more at https://wiki/quota"}}
	d := quotaDeny(&QuotaCheck{Exceeded: true, Rule: "daily", Limit: QuotaLimitTokens, RetryAfter: 90 * time.Minute, Message: rules[1].Message}, rules)
	if d.Status != 429 || d.Reason != DenyQuota || d.Rule != "daily" || d.RetryAfter != 90*time.Minute || d.Fix != rules[1].Message {
		t.Errorf("%+v", d)
	}
	if !strings.Contains(d.Message, "5000 tokens a day") || !strings.Contains(d.Message, "Retry in 5400 seconds") {
		t.Errorf("%q", d.Message)
	}
	d = quotaDeny(&QuotaCheck{Exceeded: true, Rule: "rate", Limit: QuotaLimitRequests, RetryAfter: 2 * time.Second}, rules)
	if !strings.Contains(d.Message, "30 requests a minute") || d.Fix != "" {
		t.Errorf("%+v", d)
	}
}
