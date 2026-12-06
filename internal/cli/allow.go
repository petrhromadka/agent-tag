package cli

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// allowRef turns the argument of 'allow' into an entry's hash or name: a
// SHA-256 (64 hex characters, with or without "sha256:") is a hash, anything
// else a name.
func allowRef(ref string) (name, hash string) {
	if h, err := tag.NormalizeHash(ref); err == nil {
		return "", h
	}
	return ref, ""
}

// allowResult is 'allow --json'.
type allowResult struct {
	List    string        `json:"list"`
	Seq     int64         `json:"seq"`
	Total   int           `json:"allowed_total"`
	Added   []tag.Allowed `json:"added,omitempty"`
	Removed []tag.Allowed `json:"removed,omitempty"`
	File    string        `json:"file,omitempty"`
}

func (a *App) allow(args []string) int {
	fs, home := a.flags("allow")
	keyRef := fs.String("key", "", "owner key id, fingerprint or key file (default: the only key in the store)")
	note := fs.String("note", "", "a note stored with the entries")
	remove := fs.Bool("remove", false, "remove the entries instead of adding them")
	list := fs.Bool("list", false, "print the allow-lists that apply here and exit")
	current := fs.Bool("current", false, "allow every artifact the inventory finds now, by name and hash (with --project, --agent and --all-users)")
	out := fs.String("out", "", "also write the signed allow-list to this file")
	f := addInventoryFlags(fs, true, true)
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	if *list {
		if len(pos) != 0 || *current || *remove {
			a.failf("use --list alone", "--list takes no arguments and no other action")
			return exitUsage
		}
		return a.allowList(s, f, *asJSON)
	}
	var entries []tag.Allowed
	now := time.Now()
	switch {
	case *current:
		if len(pos) != 0 || *remove {
			a.failf("use --current alone, or name the artifacts", "--current allows what the inventory finds; it takes no arguments and cannot remove")
			return exitUsage
		}
		opt, ok := a.inventoryOptions(f)
		if !ok {
			return exitInvalid
		}
		inv := inventory.Collect(opt)
		for _, art := range inv.Artifacts {
			if art.AttachHook || art.Hash == "" {
				continue
			}
			entries = append(entries, tag.Allowed{Kind: art.Kind, Name: art.Name, Hash: art.Hash, At: now.Unix(), Note: *note})
		}
		if len(entries) == 0 {
			a.failf("check --project and 'agent-tag inventory'", "the inventory found nothing to allow")
			return exitInvalid
		}
	default:
		if len(pos) < 2 {
			a.failf("for example: agent-tag allow mcp filesystem  or  agent-tag allow skill sha256:<hash>", "allow needs a kind (%s) and at least one hash or name", strings.Join(tag.AllowKinds, ", "))
			return exitUsage
		}
		kind := pos[0]
		if !isAllowKind(kind) {
			a.failf("use one of "+strings.Join(tag.AllowKinds, ", "), "unknown kind %q", kind)
			return exitUsage
		}
		var inv *inventory.Inventory
		for _, ref := range pos[1:] {
			name, hash := allowRef(ref)
			if p, ok := hashPrefix(ref); ok && hash == "" {
				// The tables show a hash cut to 12 characters: find the one
				// artifact of that kind it starts.
				if inv == nil {
					opt, ok := a.inventoryOptions(f)
					if !ok {
						return exitInvalid
					}
					inv = inventory.Collect(opt)
				}
				full, err := resolvePrefix(inv, kind, p)
				if err != nil {
					a.failf("run 'agent-tag inventory' with the same --project and copy the full hash", "%s: %v", ref, err)
					return exitInvalid
				}
				name, hash = "", full
			}
			entries = append(entries, tag.Allowed{Kind: kind, Name: name, Hash: hash, At: now.Unix(), Note: *note})
		}
	}
	priv, err := s.LoadPrivate(*keyRef)
	if err != nil {
		a.errorf("cannot sign the allow-list: %v", err)
		return exitInvalid
	}
	res, err := a.updateAllowList(s, priv, entries, *remove, now)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if *out != "" {
		tok, _ := s.AllowListToken(res.List)
		if err := os.WriteFile(*out, []byte(tok+"\n"), 0o644); err != nil { //nolint:gosec // a signed allow-list is a statement for other accounts to read, not a secret
			a.errorf("%v", err)
			return exitInvalid
		}
		res.File = *out
	}
	if *asJSON {
		return a.printJSON(res)
	}
	st := a.outStyle()
	verb := st.green("allowed")
	shown := res.Added
	if *remove {
		verb, shown = st.yellow("removed"), res.Removed
	}
	for _, e := range shown {
		fmt.Fprintf(a.Stdout, "%s %s %s\n", verb, e.Kind, describeAllowed(e))
	}
	if len(shown) == 0 {
		fmt.Fprintln(a.Stderr, "nothing to change: the allow-list already says that")
	}
	fmt.Fprintf(a.Stdout, "allow-list %s: seq %d, %s; 'agent-tag publish' makes it part of your registry\n", res.List, res.Seq, entryCount(res.Total))
	return exitOK
}

// hashPrefix reports whether ref is the start of a SHA-256 ("sha256:" and
// 8 to 63 hex characters) and returns its hex digits.
func hashPrefix(ref string) (string, bool) {
	h := strings.TrimPrefix(strings.ToLower(ref), "sha256:")
	if len(h) < 8 || len(h) >= 64 || strings.Trim(h, "0123456789abcdef") != "" {
		return "", false
	}
	return h, true
}

// resolvePrefix returns the hash of the one artifact of the kind whose hash
// starts with prefix.
func resolvePrefix(inv *inventory.Inventory, kind, prefix string) (string, error) {
	var found []string
	for _, art := range inv.Artifacts {
		if art.Kind == kind && strings.HasPrefix(strings.TrimPrefix(art.Hash, "sha256:"), prefix) {
			found = append(found, art.Hash)
		}
	}
	switch {
	case len(found) == 0:
		return "", fmt.Errorf("no %s with a hash that starts with %s in this inventory", kind, prefix)
	case len(found) > 1 && found[0] != found[len(found)-1]:
		return "", fmt.Errorf("%d different %s hashes start with %s", len(found), kind, prefix)
	}
	return found[0], nil
}

// entryCount is "1 entry" or "N entries".
func entryCount(n int) string { return fmt.Sprintf("%d %s", n, pluralOf(n, "entry", "entries")) }

func isAllowKind(k string) bool {
	for _, v := range tag.AllowKinds {
		if v == k {
			return true
		}
	}
	return false
}

func describeAllowed(e tag.Allowed) string {
	switch {
	case e.Name != "" && e.Hash != "":
		return fmt.Sprintf("%q (%s)", oneLine(e.Name), shortHash(e.Hash))
	case e.Name != "":
		return fmt.Sprintf("%q (any content)", oneLine(e.Name))
	}
	return e.Hash
}

func shortHash(h string) string {
	h = strings.TrimPrefix(h, "sha256:")
	if len(h) > 12 {
		h = h[:12]
	}
	return "sha256:" + h
}

// updateAllowList adds entries to, or removes them from, the key's allow-list
// in the store and signs the result as the next seq.
func (a *App) updateAllowList(s *store.Store, priv ed25519.PrivateKey, entries []tag.Allowed, remove bool, now time.Time) (*allowResult, error) {
	pub := priv.Public().(ed25519.PublicKey)
	kid := tag.KeyID(pub)
	trust := tag.TrustSet{}
	if err := trust.Add(pub); err != nil {
		return nil, err
	}
	l, err := s.LoadAllowList(kid, trust)
	if err != nil {
		return nil, err
	}
	res := &allowResult{List: kid}
	same := func(x, y tag.Allowed) bool { return x.Kind == y.Kind && x.Name == y.Name && x.Hash == y.Hash }
	for _, e := range entries {
		idx := -1
		for i, cur := range l.Allowed {
			if same(cur, e) {
				idx = i
			}
		}
		switch {
		case remove && idx >= 0:
			res.Removed = append(res.Removed, l.Allowed[idx])
			l.Allowed = append(l.Allowed[:idx], l.Allowed[idx+1:]...)
		case remove:
			// A name given for removal also removes the entries that pin it.
			kept := l.Allowed[:0:0]
			for _, cur := range l.Allowed {
				if cur.Kind == e.Kind && ((e.Name != "" && cur.Name == e.Name) || (e.Hash != "" && cur.Hash == e.Hash)) {
					res.Removed = append(res.Removed, cur)
					continue
				}
				kept = append(kept, cur)
			}
			l.Allowed = kept
		case idx < 0:
			l.Allowed = append(l.Allowed, e)
			res.Added = append(res.Added, e)
		}
	}
	if len(res.Added) == 0 && len(res.Removed) == 0 && l.Seq > 0 {
		res.Seq, res.Total = l.Seq, len(l.Allowed)
		return res, nil
	}
	l.Seq++
	l.IssuedAt, l.Updated = now.Unix(), now.Unix()
	token, err := tag.SignAllowList(priv, *l)
	if err != nil {
		return nil, err
	}
	if err := s.SaveAllowList(kid, token, l.Seq); err != nil {
		return nil, err
	}
	res.Seq, res.Total = l.Seq, len(l.Allowed)
	return res, nil
}

// allowListOutput is 'allow --list --json'.
type allowListOutput struct {
	Lists     []*tag.AllowList `json:"lists"`
	Untrusted []string         `json:"untrusted,omitempty"`
	Problems  []string         `json:"problems,omitempty"`
}

func (a *App) allowList(s *store.Store, f *invFlags, asJSON bool) int {
	res, err := a.allowLists(s, f.allow, time.Now())
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if asJSON {
		lists := res.Lists
		if lists == nil {
			lists = []*tag.AllowList{}
		}
		return a.printJSON(allowListOutput{Lists: lists, Untrusted: res.Untrusted, Problems: res.Problems})
	}
	st := a.outStyle()
	if len(res.Lists) == 0 {
		fmt.Fprintln(a.Stdout, "no allow-list from a trusted key applies on this machine")
	}
	for _, l := range res.Lists {
		fmt.Fprintf(a.Stdout, "%s key %s, seq %d, signed %s, %s\n", st.bold("allow-list"), tag.ShortKeyID(l.KID), l.Seq, l.SignedAt().Format(time.RFC3339), entryCount(len(l.Allowed)))
		rows := make([][]string, 0, len(l.Allowed))
		for _, e := range l.Allowed {
			rows = append(rows, []string{e.Kind, oneLine(e.Name), e.Hash, oneLine(e.Note)})
		}
		writeTable(a.Stdout, st, []column{{Title: "KIND"}, {Title: "NAME"}, {Title: "HASH"}, {Title: "NOTE"}}, rows)
	}
	for _, u := range res.Untrusted {
		fmt.Fprintf(a.Stdout, "%s %s: signed by a key this machine does not trust; it allows nothing\n", st.red("untrusted"), u)
	}
	for _, p := range res.Problems {
		a.errorf("note: %s", p)
	}
	return exitOK
}
