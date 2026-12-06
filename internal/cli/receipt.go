package cli

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

const receiptUsage = `Usage: agent-tag receipt issue|list|export|import [flags]

  agent-tag receipt issue --parent <tag|receipt> --agent <name> [--purpose ..] [--route ..] [--host ..] [--ttl ..] [--max-depth n]
  agent-tag receipt list [--tag <id>]
  agent-tag receipt export <receipt> [--out chain.txt]
  agent-tag receipt import <chain file|->

A delegation receipt gives a sub-agent part of a tag's authority: it names the sub-agent, can only
narrow the parent's purposes, routes and hosts, ends no later than the parent, and keeps the owner as
the principal. Check a chain with 'agent-tag verify --chain <receipt>' and launch under one with
'agent-tag run --receipt <receipt> -- <command>'. Run 'agent-tag help receipt issue' for the flags.

Example:
  agent-tag receipt list
`

func (a *App) receipt(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, receiptUsage)
		return exitUsage
	}
	switch args[0] {
	case "issue":
		return a.receiptIssue(args[1:])
	case "list":
		return a.receiptList(args[1:])
	case "export":
		return a.receiptExport(args[1:])
	case "import":
		return a.receiptImport(args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(a.Stdout, receiptUsage)
		return exitOK
	}
	a.errorf("receipt: unknown subcommand %q (want issue, list, export or import)", args[0])
	fmt.Fprint(a.Stderr, receiptUsage)
	return exitUsage
}

// receiptJSON is a receipt in JSON.
type receiptJSON struct {
	ID        string          `json:"id"`
	Token     string          `json:"token,omitempty"`
	KID       string          `json:"kid"`
	Owner     string          `json:"owner"`
	Agent     string          `json:"agent"`
	Root      string          `json:"root"`
	Parent    string          `json:"parent"`
	Depth     int             `json:"depth"`
	MaxDepth  int             `json:"max_depth"`
	Purposes  []string        `json:"purposes,omitempty"`
	Routes    []string        `json:"routes,omitempty"`
	Hosts     []string        `json:"hosts,omitempty"`
	Scope     *tag.ToolScope  `json:"scope,omitempty"`
	Issued    string          `json:"issued"`
	Expires   string          `json:"expires"`
	Status    *statuslist.Ref `json:"status_entry,omitempty"`
	ChainHash string          `json:"chain_hash"`
	State     string          `json:"state,omitempty"`
	Error     string          `json:"error,omitempty"`
}

func receiptInfoOf(r *tag.Receipt) receiptJSON {
	return receiptJSON{
		ID: r.ID, KID: r.KID, Owner: r.Owner, Agent: r.Agent, Root: r.Root, Parent: r.Parent, Depth: r.Depth, MaxDepth: r.MaxDepth,
		Purposes: r.Purposes, Routes: r.Routes, Hosts: r.Hosts, Scope: nonEmptyScope(r.ToolScope), Issued: r.Issued().Format(time.RFC3339), Expires: r.Expires().Format(time.RFC3339),
		Status: r.StatusRef(), ChainHash: tag.ChainHash(r.Token),
	}
}

// receiptIssue signs a delegation receipt that narrows a tag or a receipt.
func (a *App) receiptIssue(args []string) int {
	fs, home := a.flags("receipt issue")
	parent := fs.String("parent", "", "the tag or receipt to narrow: an id from the store, a file, or the token (required)")
	agent := fs.String("agent", "", "name of the sub-agent the receipt is for (required)")
	ttl := fs.String("ttl", "", "validity, e.g. 2h; default: the rest of the parent's life, at most 24h; never past the parent's end")
	maxDepth := fs.Int("max-depth", 0, "the most receipts a chain through this one may have (1-8; default: the parent's limit, 3 under a tag; never above the parent's)")
	keyRef := fs.String("key", "", "owner key id, fingerprint or key file (default: the key that signed the tag)")
	out := fs.String("out", "", "also write the receipt to this file")
	noStatus := fs.Bool("no-status", false, "leave out the status claim: the receipt can then only be revoked through the revocation list")
	var pub, revs repeated
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable; not allowed under a machine policy)")
	fs.Var(&revs, "revocations", "also read this revocation list file (repeatable)")
	var purposes multi
	var routes, hosts repeated
	scopeFile := fs.String("scope", "", "narrow the tool scope of the parent with this JSON file (the same members as 'issue --scope'; default: the parent's); a scope that widens the parent's is refused")
	fs.Var(&purposes, "purpose", "a purpose the sub-agent may act for, narrowing the parent's (repeatable; default: the parent's)")
	fs.Var(&routes, "route", "a gateway path prefix the sub-agent may use, such as /anthropic/ (repeatable; default: the parent's)")
	fs.Var(&hosts, "host", "a host name the sub-agent may run on, narrowing the parent's (repeatable, \"*.example.com\" allowed; default: the parent's)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || *parent == "" || *agent == "" {
		a.failf("name the tag or receipt to narrow and the sub-agent: 'agent-tag receipt issue --parent <tag id> --agent reviewer --route /anthropic/'", "receipt issue needs --parent and --agent")
		return exitUsage
	}
	toolScope, err := a.readToolScope(*scopeFile)
	if err != nil {
		a.errorf("--scope: %v", err)
		return exitUsage
	}
	life := time.Duration(0)
	if *ttl != "" {
		var err error
		if life, err = parseTTL(*ttl); err != nil {
			a.errorf("%v", err)
			return exitUsage
		}
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	v, err := a.loadVerifier(s, pub, revs)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	refs, err := a.loadChainRefs(s, v, *parent)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	now := time.Now()
	chain, err := v.verifyChain(refs, "", true, now)
	if err != nil {
		a.failf("check the parent with 'agent-tag verify --chain "+*parent+"'; a receipt is signed only under a parent that is valid and not revoked here",
			"the parent is not valid, so no receipt is signed under it: %v", err)
		return exitInvalid
	}
	ref := *keyRef
	if ref == "" {
		ref = chain.Root.KID
	}
	priv, err := s.LoadPrivate(ref)
	if err != nil {
		a.failf("run this on the machine that holds the owner key of the tag, or name the key with --key <key id>", "cannot sign the receipt: %v", err)
		return exitInvalid
	}
	kid := tag.Fingerprint(priv.Public().(ed25519.PublicKey))
	if kid != chain.Root.KID {
		a.failf("a receipt keeps the owner of the tag as its principal, so it is signed with the key of the tag, "+tag.ShortKeyID(chain.Root.KID),
			"key %s did not sign tag %s, so it cannot sign a receipt under it: %v", tag.ShortKeyID(kid), chain.Root.ID, tag.ErrPrincipalChanged)
		return exitInvalid
	}
	id, err := tag.NewReceiptID(kid)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	var status *statuslist.Claim
	var slot store.StatusSlot
	if !*noStatus {
		if slot, err = s.ReserveStatus(priv, "", now); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		status = statuslist.NewClaim(slot.URI, slot.Idx)
	}
	release := func() {
		if status != nil {
			s.ReleaseStatus(kid, slot)
		}
	}
	payload, err := chain.Extend(tag.ReceiptRequest{
		Agent: *agent, Purposes: purposes, Routes: routes, Hosts: hosts, ToolScope: toolScope, TTL: life, MaxDepth: *maxDepth, Status: status,
	}, now)
	if err != nil {
		release()
		a.failf("a receipt can only narrow its parent: ask for a purpose, route or host the parent covers, a lifetime inside the parent's and a depth limit no higher than the parent's",
			"refusing to sign: %v", err)
		return exitUsage
	}
	payload.ID = id
	token, err := tag.SignReceipt(priv, payload)
	if err != nil {
		release()
		a.errorf("%v", err)
		return exitUsage
	}
	r, err := tag.ParseReceipt(token)
	if err != nil {
		release()
		a.errorf("%v", err)
		return exitInvalid
	}
	if err := s.SaveReceipt(r); err != nil {
		release()
		a.errorf("%v", err)
		return exitInvalid
	}
	if status != nil {
		if err := s.BindStatus(kid, slot, r.ID); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(token+"\n"), 0o600); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	if *asJSON {
		info := receiptInfoOf(r)
		info.Token = token
		return a.printJSON(info)
	}
	st := a.errStyle()
	fmt.Fprintf(a.Stderr, "%s %s for %s (receipt %d of at most %d, expires %s)\n", st.green("issued"), st.bold(r.ID), st.bold(r.Agent), r.Depth, r.MaxDepth, r.Expires().Format(time.RFC3339))
	fields := []field{{"principal", fmt.Sprintf("%s (key %s)", r.Owner, tag.ShortKeyID(r.KID))}, {"under", r.Parent}}
	fields = append(fields, scopeFields(r.Scope())...)
	if sum := r.ToolScope.Summary(); sum != "" {
		fields = append(fields, field{"tool scope", sum})
	}
	fields = append(fields, field{"chain", tag.ChainHash(r.Token)})
	writeFields(a.Stderr, st, "  ", fields)
	fmt.Fprintln(a.Stdout, token)
	return exitOK
}

// scopeFields lists what a scope restricts, "unrestricted" for what it does not.
func scopeFields(s tag.Scope) []field {
	one := func(name string, l []string) field {
		if len(l) == 0 {
			return field{name, "unrestricted"}
		}
		return field{name, strings.Join(l, "; ")}
	}
	return []field{one("purposes", s.Purposes), one("routes", s.Routes), one("hosts", s.Hosts)}
}

// receiptList lists the receipts in the store and what each chain is worth now.
func (a *App) receiptList(args []string) int {
	fs, home := a.flags("receipt list")
	tagID := fs.String("tag", "", "only the receipts under this tag id")
	var pub, revs repeated
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable; not allowed under a machine policy)")
	fs.Var(&revs, "revocations", "also read this revocation list file (repeatable)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("receipt list takes no argument; narrow the list with --tag <id>")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	v, err := a.loadVerifier(s, pub, revs)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	all, err := s.Receipts()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	now := time.Now()
	res := []receiptJSON{}
	for _, r := range all {
		if *tagID != "" && r.Root != *tagID {
			continue
		}
		info := receiptInfoOf(r)
		info.State = "valid"
		if refs, err := a.loadChainRefs(s, v, r.Token); err != nil {
			info.State, info.Error = "invalid", err.Error()
		} else if _, err := v.verifyChain(refs, "", true, now); err != nil {
			info.State, info.Error = chainState(err), err.Error()
		}
		res = append(res, info)
	}
	if *asJSON {
		return a.printJSON(res)
	}
	if len(res) == 0 {
		fmt.Fprintln(a.Stdout, "No receipts in this store (sign one with 'agent-tag receipt issue --parent <tag id> --agent <name>').")
		return exitOK
	}
	st := a.outStyle()
	rows := make([][]string, 0, len(res))
	for _, r := range res {
		rows = append(rows, []string{r.ID, r.Agent, r.Parent, fmt.Sprintf("%d/%d", r.Depth, r.MaxDepth), joinOr(r.Routes, "any route"), st.state(r.State), r.Expires})
	}
	writeTable(a.Stdout, st, []column{{"RECEIPT", false}, {"AGENT", false}, {"PARENT", false}, {"DEPTH", true}, {"ROUTES", false}, {"STATE", false}, {"EXPIRES", false}}, rows)
	return exitOK
}

// chainState names what is wrong with a chain, as a state word.
func chainState(err error) string {
	switch tag.ReceiptReason(err) {
	case tag.ReceiptReasonRevoked:
		return "revoked"
	case tag.ReceiptReasonExpired:
		return "expired"
	case tag.ReceiptReasonNotYetValid:
		return "not-yet-valid"
	}
	return "invalid"
}

func joinOr(items []string, empty string) string {
	if len(items) == 0 {
		return empty
	}
	return strings.Join(items, ", ")
}

// receiptExport writes a chain as a file: the tag, then the receipts.
func (a *App) receiptExport(args []string) int {
	fs, home := a.flags("receipt export")
	out := fs.String("out", "", "write the chain to this file (default: standard output)")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.errorf("receipt export needs one receipt: an id from the store, or its token")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	v, err := a.loadVerifier(s, nil, nil)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	refs, err := a.loadChainRefs(s, v, pos[0])
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	text := refs.Tag + "\n" + strings.Join(refs.Receipts, "\n") + "\n"
	if len(refs.Receipts) == 0 {
		text = refs.Tag + "\n"
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(text), 0o600); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		fmt.Fprintf(a.Stderr, "wrote the chain of %d receipt(s) to %s\n", len(refs.Receipts), *out)
		return exitOK
	}
	fmt.Fprint(a.Stdout, text)
	return exitOK
}

// receiptImport stores the tag and receipts of a chain file, after checking
// that each receipt parses and the signature verifies with a trusted key.
func (a *App) receiptImport(args []string) int {
	fs, home := a.flags("receipt import")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.errorf("receipt import needs one chain file, or '-' for stdin")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	v, err := a.loadVerifier(s, nil, nil)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	refs, err := a.loadChainRefs(s, v, pos[0])
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	now := time.Now()
	chain, err := v.verifyChain(refs, "", true, now)
	if err != nil && !isLapse(err) {
		a.errorf("refusing to import: %v", err)
		return exitInvalid
	}
	root, perr := tag.Parse(refs.Tag)
	if perr != nil {
		a.errorf("refusing to import: %v", perr)
		return exitInvalid
	}
	if err := s.SaveTag(root); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	var ids []string
	for _, tok := range refs.Receipts {
		r, err := tag.ParseReceipt(tok)
		if err != nil {
			a.errorf("refusing to import: %v", err)
			return exitInvalid
		}
		if err := s.SaveReceipt(r); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		ids = append(ids, r.ID)
	}
	if *asJSON {
		return a.printJSON(map[string]any{"tag": root.ID, "receipts": ids, "valid": err == nil})
	}
	st := a.outStyle()
	fmt.Fprintf(a.Stdout, "%s tag %s and %d receipt(s)\n", st.green("imported"), root.ID, len(ids))
	if err != nil {
		a.errorf("note: the chain does not verify now: %v", err)
	} else if chain != nil && chain.Leaf() != nil {
		fmt.Fprintf(a.Stdout, "  verify it with: agent-tag verify --chain %s\n", chain.Leaf().ID)
	}
	return exitOK
}

// isLapse reports whether a chain failed only because a document expired or
// was revoked: an old chain can still be stored, for the record.
func isLapse(err error) bool {
	switch tag.ReceiptReason(err) {
	case tag.ReceiptReasonRevoked, tag.ReceiptReasonExpired:
		return true
	}
	return errors.Is(err, tag.ErrExpired)
}

// verifyChainCmd is 'verify --chain': it prints the chain that ref names and
// checks it. It returns the exit code.
func (a *App) verifyChainCmd(s *store.Store, ref string, pub, revs []string, host string, anyHost, asJSON bool) int {
	v, err := a.loadVerifier(s, pub, revs)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	now := time.Now()
	refs, err := a.loadChainRefs(s, v, ref)
	if err != nil {
		if asJSON {
			a.printJSON(chainInfo{Error: err.Error(), Reason: tag.ReceiptReasonMalformed, Hops: []hopInfo{}, Checked: now.UTC().Format(time.RFC3339)})
		} else {
			a.errorf("%v", err)
		}
		return exitInvalid
	}
	chain, err := v.verifyChain(refs, host, anyHost, now)
	info := chainInfoOf(chain, refs, err, now)
	info.Policy = v.policyNote(nil)
	if err != nil {
		info.Fix = a.fixFor(err.Error())
	}
	if asJSON {
		a.printJSON(info)
	} else {
		a.printChain(info)
	}
	if err != nil {
		return exitInvalid
	}
	return exitOK
}

// printChain prints a chain: its state, the principal and what the end of the
// chain may do, then one line per document.
func (a *App) printChain(info chainInfo) {
	st := a.outStyle()
	switch {
	case info.Valid:
		word := "valid"
		fmt.Fprintf(a.Stdout, "%s  chain of %s\n", st.bold(st.state(word)), plural(info.Depth, "receipt"))
	default:
		fmt.Fprintf(a.Stdout, "%s  %s\n", st.bold(st.state("invalid")), info.Error)
		if info.Reason != "" {
			fmt.Fprintf(a.Stdout, "  reason: %s\n", info.Reason)
		}
		if info.Fix != "" {
			fmt.Fprintf(a.Stdout, "  %s %s\n", st.green("fix:"), info.Fix)
		}
	}
	if len(info.Hops) == 0 {
		return
	}
	fields := []field{{"principal", fmt.Sprintf("%s (key %s)", info.Owner, tag.ShortKeyID(info.KID))}}
	if info.Valid {
		fields = append(fields, field{"agent", info.Agent})
		fields = append(fields, scopeFields(tag.Scope{Purposes: info.Purposes, Routes: info.Routes, Hosts: info.Hosts})...)
		if sum := info.ToolScope.Summary(); sum != "" {
			fields = append(fields, field{"tool scope", sum})
		}
		fields = append(fields, field{"expires", info.Expires}, field{"chain", info.Hash})
	}
	if info.Registry != "" {
		fields = append(fields, field{"from", "registry " + info.Registry})
	}
	if info.Policy != "" {
		fields = append(fields, field{"trust", info.Policy})
	}
	writeFields(a.Stdout, st, "  ", fields)
	fmt.Fprintln(a.Stdout)
	rows := make([][]string, 0, len(info.Hops))
	for _, h := range info.Hops {
		label := "tag"
		if h.Hop > 0 {
			label = strconv.Itoa(h.Hop)
		}
		rows = append(rows, []string{label, h.Agent, h.ID, joinOr(h.Routes, "any route"), st.state(h.Status), h.Expires})
	}
	writeTable(a.Stdout, st, []column{{"HOP", false}, {"AGENT", false}, {"ID", false}, {"ROUTES", false}, {"STATE", false}, {"EXPIRES", false}}, rows)
}
