package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// chainRefs is a chain as it is written down: the tag's serialization and
// the receipts under it, root to leaf. From names the registry the tag came
// from, if it did.
type chainRefs struct {
	Tag      string
	Receipts []string
	From     string
}

// isReceiptRef reports whether ref names a receipt: a receipt id or the
// serialized receipt.
func isReceiptRef(ref string) bool { return tag.IsReceiptID(ref) || tag.IsReceiptToken(ref) }

// loadChainRefs resolves ref to a chain. ref is a tag (an id, a file or the
// token: a chain of no receipts), a receipt (an id from the store, or the
// token: the chain is found by following the parents through the store), or
// a chain file, "-" for stdin: the tag on the first line and the receipts
// root to leaf on the lines after it, as 'receipt export' writes it.
func (a *App) loadChainRefs(s *store.Store, v *verifier, ref string) (*chainRefs, error) {
	text := ref
	switch {
	case ref == "-":
		data, err := io.ReadAll(a.Stdin)
		if err != nil {
			return nil, err
		}
		text = string(data)
	case tag.IsToken(ref), isReceiptRef(ref), tag.IsID(ref):
	default:
		data, err := os.ReadFile(ref)
		if err != nil {
			return nil, fmt.Errorf("cannot read %q: %w", ref, err)
		}
		text = string(data)
	}
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	switch {
	case len(lines) == 0:
		return nil, errors.New("nothing to read: expected a tag, a receipt or a chain file")
	case len(lines) > 1:
		if !tag.IsToken(lines[0]) {
			return nil, errors.New("a chain file starts with the signed tag, then holds one receipt per line")
		}
		for _, l := range lines[1:] {
			if !tag.IsReceiptToken(l) {
				return nil, errors.New("a chain file holds the signed tag on its first line and one signed receipt on each line after it")
			}
		}
		return &chainRefs{Tag: lines[0], Receipts: lines[1:]}, nil
	}
	one := lines[0]
	if !isReceiptRef(one) {
		token, from, err := v.resolve(s, one, nil)
		if err != nil {
			return nil, err
		}
		return &chainRefs{Tag: token, From: from}, nil
	}
	tok, err := s.ResolveReceipt(one, nil)
	if err != nil {
		return nil, err
	}
	cur, err := tag.ParseReceipt(tok)
	if err != nil {
		return nil, err
	}
	toks := []string{cur.Token}
	for tag.IsReceiptID(cur.Parent) {
		if len(toks) >= tag.MaxReceiptDepth {
			return nil, fmt.Errorf("%w: the parents of %s lead back more than %d receipts", tag.ErrDepthExceeded, cur.ID, tag.MaxReceiptDepth)
		}
		ptok, err := s.ResolveReceipt(cur.Parent, nil)
		if err != nil {
			return nil, fmt.Errorf("%w (the parent of %s; 'agent-tag receipt import' stores a chain file made by 'agent-tag receipt export')", err, cur.ID)
		}
		if cur, err = tag.ParseReceipt(ptok); err != nil {
			return nil, err
		}
		toks = append([]string{cur.Token}, toks...)
	}
	token, from, err := v.resolve(s, cur.Parent, nil)
	if err != nil {
		return nil, fmt.Errorf("the tag at the root of the chain: %w", err)
	}
	return &chainRefs{Tag: token, Receipts: toks, From: from}, nil
}

// verifyChain checks a chain: the tag as 'verify' does (signature, validity,
// host, revocation, the machine policy's rules) and every receipt under it
// (package tag, VerifyReceipts), then the machine policy's freshness rule for
// the status lists of the receipts. The returned chain holds what verified
// before the failure; the error is a *tag.ChainError.
func (v *verifier) verifyChain(refs *chainRefs, host string, anyHost bool, now time.Time) (*tag.Chain, error) {
	hostForTag := host
	if anyHost {
		hostForTag = ""
	}
	var root *tag.Tag
	var err error
	if anyHost {
		root, err = v.verifyAnyHost(refs.Tag, now)
	} else {
		root, err = v.verify(refs.Tag, hostForTag, now)
	}
	if err != nil {
		id := ""
		if root != nil {
			id = root.ID
		}
		return nil, &tag.ChainError{Hop: 0, ID: id, Err: err}
	}
	opts := tag.ChainOptions{Now: now, Host: host, AnyHost: anyHost, Revocations: v.revs, Statuses: v.status}
	chain, err := tag.VerifyReceipts(root, refs.Receipts, v.trust, opts)
	if err != nil {
		return chain, err
	}
	if v.policy != nil && v.policy.RequireRevocations != nil {
		for i, r := range chain.Receipts {
			if ref := r.StatusRef(); ref != nil {
				if err := v.freshStatus(r.KID, *ref, now, v.policy.RequireRevocations.MaxAge); err != nil {
					return nil, &tag.ChainError{Hop: i + 1, ID: r.ID, Err: err}
				}
			}
		}
	}
	return chain, nil
}

// verifyAnyHost is verify without the host constraint, for the owner who
// signs a receipt on a machine the tag does not name.
func (v *verifier) verifyAnyHost(token string, now time.Time) (*tag.Tag, error) {
	opts := tag.VerifyOptions{Now: now, AnyHost: true, Revocations: v.revs, Statuses: v.status}
	if v.policy != nil {
		opts.MinVersion = v.policy.MinVersion
	}
	t, err := tag.Verify(token, v.trust, opts)
	if err != nil {
		return t, err
	}
	if v.policy != nil && v.policy.RequireRevocations != nil {
		if err := v.freshList(t.KID, now, v.policy.RequireRevocations.MaxAge); err != nil {
			return t, err
		}
		if ref := t.StatusRef(); ref != nil {
			if err := v.freshStatus(t.KID, *ref, now, v.policy.RequireRevocations.MaxAge); err != nil {
				return t, err
			}
		}
	}
	return t, nil
}

// hopInfo is one document of a chain in JSON and in the chain listing.
type hopInfo struct {
	Hop      int             `json:"hop"`
	Kind     string          `json:"kind"` // "tag" or "receipt"
	ID       string          `json:"id"`
	Agent    string          `json:"agent"`
	Parent   string          `json:"parent,omitempty"`
	Purposes []string        `json:"purposes,omitempty"`
	Routes   []string        `json:"routes,omitempty"`
	Hosts    []string        `json:"hosts,omitempty"`
	Scope    *tag.ToolScope  `json:"scope,omitempty"`
	Depth    int             `json:"depth,omitempty"`
	MaxDepth int             `json:"max_depth,omitempty"`
	Issued   string          `json:"issued"`
	Expires  string          `json:"expires"`
	Status   string          `json:"status"`
	Entry    *statuslist.Ref `json:"status_entry,omitempty"`
}

// chainInfo is a chain in JSON.
type chainInfo struct {
	Valid     bool           `json:"valid"`
	Error     string         `json:"error,omitempty"`
	Reason    string         `json:"reason,omitempty"`
	FailedHop *int           `json:"failed_hop,omitempty"`
	Fix       string         `json:"fix,omitempty"`
	Owner     string         `json:"owner,omitempty"`
	KID       string         `json:"kid,omitempty"`
	Agent     string         `json:"agent,omitempty"`
	Depth     int            `json:"depth"`
	Hash      string         `json:"chain_hash,omitempty"`
	Expires   string         `json:"expires,omitempty"`
	Purposes  []string       `json:"purposes,omitempty"`
	Routes    []string       `json:"routes,omitempty"`
	Hosts     []string       `json:"hosts,omitempty"`
	ToolScope *tag.ToolScope `json:"scope,omitempty"`
	Registry  string         `json:"registry,omitempty"`
	Policy    string         `json:"policy,omitempty"`
	Hops      []hopInfo      `json:"hops"`
	Checked   string         `json:"checked_at"`
}

// chainInfoOf describes a chain that verified (err == nil) or the part of it
// that did before err.
func chainInfoOf(chain *tag.Chain, refs *chainRefs, err error, now time.Time) chainInfo {
	info := chainInfo{Hops: []hopInfo{}, Checked: now.UTC().Format(time.RFC3339), Registry: refs.From}
	if err != nil {
		info.Error, info.Reason = err.Error(), tag.ReceiptReason(err)
		var ce *tag.ChainError
		if errors.As(err, &ce) {
			hop := ce.Hop
			info.FailedHop = &hop
		}
	}
	// A failed chain still shows the tag and receipts that parsed.
	root, receipts := (*tag.Tag)(nil), []*tag.Receipt(nil)
	if chain != nil {
		root, receipts = chain.Root, chain.Receipts
	} else if t, perr := tag.Parse(refs.Tag); perr == nil {
		root = t
		for _, tok := range refs.Receipts {
			if r, perr := tag.ParseReceipt(tok); perr == nil {
				receipts = append(receipts, r)
			}
		}
	}
	if root == nil {
		return info
	}
	failed := -1
	if info.FailedHop != nil {
		failed = *info.FailedHop
	}
	state := func(hop int) string {
		switch {
		case failed == hop:
			return "invalid"
		case failed >= 0 && hop > failed:
			return "unchecked"
		}
		return "valid"
	}
	scope := tag.ScopeOf(root)
	info.Owner, info.KID, info.Agent = root.Owner, root.KID, root.Agent
	info.Expires = root.Expires().Format(time.RFC3339)
	info.Hops = append(info.Hops, hopInfo{Hop: 0, Kind: "tag", ID: root.ID, Agent: root.Agent, Purposes: scope.Purposes, Hosts: scope.Hosts, Scope: nonEmptyScope(root.ToolScope),
		Issued: root.Issued().Format(time.RFC3339), Expires: root.Expires().Format(time.RFC3339), Status: state(0), Entry: root.StatusRef()})
	for i, r := range receipts {
		info.Hops = append(info.Hops, hopInfo{Hop: i + 1, Kind: "receipt", ID: r.ID, Agent: r.Agent, Parent: r.Parent,
			Purposes: r.Purposes, Routes: r.Routes, Hosts: r.Hosts, Scope: nonEmptyScope(r.ToolScope), Depth: r.Depth, MaxDepth: r.MaxDepth,
			Issued: r.Issued().Format(time.RFC3339), Expires: r.Expires().Format(time.RFC3339), Status: state(i + 1), Entry: r.StatusRef()})
	}
	if err == nil && chain != nil {
		info.Valid, info.Depth, info.Hash, info.Agent = true, chain.Depth(), chain.Hash(), chain.Agent()
		s := chain.Scope()
		info.Purposes, info.Routes, info.Hosts = s.Purposes, s.Routes, s.Hosts
		info.ToolScope = nonEmptyScope(chain.ToolScope())
		info.Expires = chain.Expires().Format(time.RFC3339)
	} else {
		info.Depth = len(receipts)
	}
	return info
}

// verifyReceiptRef resolves and verifies the chain of 'run --receipt' for
// this host. tagRef is the --tag the user gave, if any: it must name the tag
// at the root of the chain. The tag and the last receipt are returned
// whenever they could be parsed, even when verification failed.
func (a *App) verifyReceiptRef(s *store.Store, receiptRef, tagRef string, pub, revs []string, host string) (root *tag.Tag, v *verifier, chain *tag.Chain, leaf *tag.Receipt, err error) {
	if v, err = a.loadVerifier(s, pub, revs); err != nil {
		return nil, nil, nil, nil, err
	}
	refs, err := a.loadChainRefs(s, v, receiptRef)
	if err != nil {
		return nil, v, nil, nil, err
	}
	if len(refs.Receipts) == 0 {
		return nil, v, nil, nil, errors.New("--receipt names a tag, not a receipt: pass the id or the token of a receipt, or a chain file (use --tag for a tag)")
	}
	root, _ = tag.Parse(refs.Tag)
	leaf, _ = tag.ParseReceipt(refs.Receipts[len(refs.Receipts)-1])
	if tagRef != "" && root != nil {
		id := tagRef
		if tag.IsToken(id) {
			if t, perr := tag.Parse(id); perr == nil {
				id = t.ID
			}
		}
		if tag.IsID(id) && id != root.ID {
			return root, v, nil, leaf, fmt.Errorf("--tag %s is not the tag at the root of the receipt chain, which is %s", id, root.ID)
		}
	}
	chain, err = v.verifyChain(refs, host, false, time.Now())
	if err != nil {
		return root, v, nil, leaf, err
	}
	return chain.Root, v, chain, leaf, nil
}
