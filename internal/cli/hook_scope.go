package cli

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/registry"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// scopeSource is a tool scope that applies to a call, and whose it is.
type scopeSource struct {
	By    string // "tag" or "receipt <id>"
	Scope *tag.ToolScope
}

// hookTag is the tag a hook call belongs to, with the delegation receipt the
// launch runs under. The tag comes from AGENT_TAG_TOKEN (when the launch
// exported it) or the user's store, the receipt from the store
// (AGENT_TAG_RECEIPT names it). Nothing in it is trusted until verify says so.
type hookTag struct {
	tag  *tag.Tag
	rcpt *tag.Receipt

	trust    tag.TrustSet
	checked  bool
	checkErr error
}

// loadHookTag reads the tag of a call; nil when the hook cannot find it.
func loadHookTag(tagID string) *hookTag {
	if !tag.IsID(tagID) {
		return nil
	}
	s, err := store.Open("")
	if err != nil {
		return nil
	}
	var token string
	if env := strings.TrimSpace(os.Getenv("AGENT_TAG_TOKEN")); env != "" && tag.IsToken(env) {
		token = env
	} else if tok, err := s.Resolve(tagID, nil); err == nil {
		token = tok
	}
	if token == "" {
		return nil
	}
	t, err := tag.Parse(token)
	if err != nil || t.ID != tagID {
		return nil
	}
	h := &hookTag{tag: t}
	if id := os.Getenv("AGENT_TAG_RECEIPT"); tag.IsReceiptID(id) {
		if tok, err := s.ResolveReceipt(id, nil); err == nil {
			if r, err := tag.ParseReceipt(tok); err == nil && r.Root == t.ID {
				h.rcpt = r
			}
		}
	}
	return h
}

// verify checks the signature of the tag against the trusted owner keys, once.
func (h *hookTag) verify() error {
	if !h.checked {
		h.checked = true
		s, err := store.Open("")
		if err == nil {
			h.trust, err = ownerTrust(s)
		}
		if err != nil {
			h.checkErr = fmt.Errorf("the trusted keys could not be loaded: %w", err)
		} else {
			h.checkErr = h.tag.CheckSignature(h.trust)
		}
	}
	return h.checkErr
}

// toolScopes returns the tool scopes the hook holds the calls of a tag to: the
// scope of the tag and the scope of the delegation receipt the launch runs
// under, each only when it restricts something and its signature verifies
// against the trusted owner keys. A tag the hook cannot find or verify has no
// scope here: the hook is fail-open, and says so on stderr when it found a
// scope it could not trust.
func (a *App) toolScopes(h *hookTag) []scopeSource {
	if h == nil {
		return nil
	}
	t, rcpt := h.tag, h.rcpt
	tagScope := !t.ToolScope.Empty()
	rcptScope := rcpt != nil && !rcpt.ToolScope.Empty()
	if !tagScope && !rcptScope {
		return nil
	}
	if err := h.verify(); err != nil {
		a.errorf("note: hook: the tool scope of tag %s was not applied: %v", t.ID, err)
		return nil
	}
	var out []scopeSource
	if tagScope {
		out = append(out, scopeSource{By: "tag", Scope: t.ToolScope})
	}
	if rcptScope {
		if pub, ok := h.trust.Lookup(rcpt.KID); ok && rcpt.VerifySignature(pub) && rcpt.KID == t.KID {
			out = append(out, scopeSource{By: "receipt " + rcpt.ID, Scope: rcpt.ToolScope})
		} else {
			a.errorf("note: hook: the tool scope of receipt %s was not applied: its signature does not verify", rcpt.ID)
		}
	}
	return out
}

// ownerTrust returns the owner keys that tags are checked against: the
// machine policy's, or the store's, plus the owners of the trust bundles of
// pulled registries.
func ownerTrust(s *store.Store) (tag.TrustSet, error) {
	roots, err := loadRoots(s, nil)
	if err != nil {
		return nil, err
	}
	regs, err := registry.Load(roots.caches(), registry.LoadOptions{
		Base: roots.base, BaseApprovers: roots.approvers, Orgs: roots.orgs, Now: time.Now(), Lenient: true})
	if err != nil {
		return nil, err
	}
	return regs.Trust, nil
}

// checkScope holds a call against the deny rules of the hook policy, then the
// scopes. It fills the record's scope members and, in enforce mode
// (scope_mode), the decision, and returns the text to refuse the call with.
// The first thing that finds fault with the call is the one recorded.
func (a *App) checkScope(pol *approval.HookPolicy, scopes []scopeSource, call audit.Call, rec *audit.Record, f *approval.Facts) string {
	enforce := pol.ScopeEnforced()
	var by, matcher, detail, why string
	var decision string
	if r := pol.MatchDeny(f); r != nil {
		by, matcher, decision = "rule "+r.ID, r.Matchers(), audit.DeniedRule
		detail = approval.Detail(call)
		why = "the hook policy's deny rule " + r.ID + " matches it"
		if r.Message != "" {
			why += ": " + r.Message
		}
	}
	unclear := ""
	if decision == "" {
		for _, src := range scopes {
			v, cannotTell := approval.CheckScope(src.Scope, f)
			if cannotTell && unclear == "" {
				unclear = src.By
			}
			if v == nil {
				continue
			}
			by, matcher, decision = src.By, v.Key(), audit.DeniedScope
			detail = v.Detail()
			why = fmt.Sprintf("it is outside the tool scope of its %s (%s: %s)", src.By, v.Key(), detail)
			break
		}
	}
	if decision == "" {
		if unclear != "" {
			rec.Scope, rec.ScopeBy, rec.ScopeMatcher = audit.ScopeCannotTell, unclear, "shell.cannot-tell"
			rec.ScopeDetail, _ = audit.Clean(strings.Join(f.Unreadable, ", "), audit.MaxSummary)
		}
		return ""
	}
	rec.ScopeBy, _ = audit.Clean(by, audit.MaxTool)
	rec.ScopeMatcher, _ = audit.Clean(matcher, audit.MaxTool)
	rec.ScopeDetail, _ = audit.Clean(detail, audit.MaxSummary)
	if !enforce {
		rec.Scope = audit.ScopeWouldDeny
		return ""
	}
	rec.Scope, rec.Decision = audit.ScopeDenied, decision
	var b strings.Builder
	fmt.Fprintf(&b, "agent-tag: this tool call was not run: %s.\n", why)
	fmt.Fprintf(&b, "  call:    %s: %s\n", call.Tool, approval.Detail(call))
	if decision == audit.DeniedScope {
		b.WriteString("The scope is signed in the agent's tag. Ask its owner for a tag or a delegation receipt whose scope covers this call.\n")
	} else {
		b.WriteString("An administrator's hook policy denies it; ask them to change the rule.\n")
	}
	return b.String()
}
