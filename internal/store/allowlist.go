package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// ErrAllowListRollback reports an allow-list older than one already seen.
var ErrAllowListRollback = fmt.Errorf("%w: rollback", tag.ErrAllowListBad)

// The store keeps an owner's allow-list in allowlists/<kid>.al, and the
// highest seq seen per key in state/allowlist-seq.json, like revocations.

func (s *Store) allowListPath(kid string) string {
	return filepath.Join(s.dir("allowlists"), tag.ShortKeyID(kid)+".al")
}

func (s *Store) allowSeenPath() string { return filepath.Join(s.dir("state"), "allowlist-seq.json") }

// AllowListToken returns the stored serialized allow-list for kid, or "" when
// the key has none.
func (s *Store) AllowListToken(kid string) (string, error) {
	data, err := os.ReadFile(s.allowListPath(kid))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(data)), err
}

// SaveAllowList stores a serialized allow-list for kid and remembers its seq.
func (s *Store) SaveAllowList(kid, token string, seq int64) error {
	if err := writeFile(s.allowListPath(kid), []byte(token+"\n"), 0o644); err != nil {
		return err
	}
	return s.NoteAllowListSeq(kid, seq)
}

// NoteAllowListSeq records that an allow-list with seq exists for kid, so
// that older lists are refused from now on.
func (s *Store) NoteAllowListSeq(kid string, seq int64) error {
	kid = tag.ShortKeyID(kid)
	seen, err := readSeqs(s.allowSeenPath())
	if err != nil {
		return err
	}
	if seq <= seen[kid] {
		return nil
	}
	seen[kid] = seq
	data, err := json.Marshal(seen)
	if err != nil {
		return err
	}
	return writeFile(s.allowSeenPath(), append(data, '\n'), 0o600)
}

// LoadAllowList reads and verifies the stored allow-list for kid. A missing
// file yields an empty list at seq 0. A list older than one already seen is
// refused with ErrAllowListRollback.
func (s *Store) LoadAllowList(kid string, trust tag.TrustSet) (*tag.AllowList, error) {
	kid = tag.ShortKeyID(kid)
	l := &tag.AllowList{V: tag.AllowListVersion, KID: kid}
	tok, err := s.AllowListToken(kid)
	if err != nil {
		return nil, err
	}
	if tok != "" {
		if l, err = tag.ParseAllowList(tok, trust); err != nil {
			return nil, err
		}
	}
	seen, err := readSeqs(s.allowSeenPath())
	if err != nil {
		return nil, err
	}
	if l.Seq < seen[kid] {
		return nil, fmt.Errorf("%w: the stored allow-list for key %s has seq %d, but seq %d was already seen here",
			ErrAllowListRollback, kid, l.Seq, seen[kid])
	}
	return l, nil
}

// AllowListSource is a serialized allow-list from somewhere other than the
// store's own directory, such as one a pulled registry carries, named for
// messages.
type AllowListSource struct{ Name, Token string }

// AllowListResult is the allow-lists that apply on this machine.
type AllowListResult struct {
	// Lists are the verified lists of trusted keys, the newest per key.
	Lists tag.AllowLists
	// Untrusted names the sources whose signing key is not trusted: they
	// approve nothing.
	Untrusted []string
	// Problems lists the sources that failed verification or were older than
	// one already seen; they approve nothing.
	Problems []string
}

// AllowLists verifies the stored lists and the extra sources against trust.
// A list signed by a key that is not trusted approves nothing and is listed
// under Untrusted. A list that fails verification, or is older than one seen
// before, approves nothing and is listed under Problems: an allow-list fails
// closed.
func (s *Store) AllowLists(trust tag.TrustSet, more ...AllowListSource) (*AllowListResult, error) {
	files, err := s.files("allowlists", ".al")
	if err != nil {
		return nil, err
	}
	sources := make([]AllowListSource, 0, len(files)+len(more))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read allow-list: %w", err)
		}
		sources = append(sources, AllowListSource{Name: f, Token: string(data)})
	}
	sources = append(sources, more...)
	seen, err := readSeqs(s.allowSeenPath())
	if err != nil {
		return nil, err
	}
	res := &AllowListResult{}
	newest := map[string]*tag.AllowList{}
	for _, src := range sources {
		l, err := tag.ParseAllowList(src.Token, trust)
		switch {
		case tag.IsUntrusted(err):
			res.Untrusted = append(res.Untrusted, src.Name)
			continue
		case err != nil:
			res.Problems = append(res.Problems, fmt.Sprintf("%s: %v", src.Name, err))
			continue
		}
		kid := tag.ShortKeyID(l.KID)
		if l.Seq < seen[kid] {
			res.Problems = append(res.Problems, fmt.Sprintf("%s: allow-list seq %d of key %s is older than seq %d, already seen here", src.Name, l.Seq, kid, seen[kid]))
			continue
		}
		if cur, ok := newest[kid]; !ok || l.Seq > cur.Seq {
			newest[kid] = l
		}
	}
	for _, l := range newest {
		res.Lists = append(res.Lists, l)
	}
	sort.Slice(res.Lists, func(i, j int) bool { return res.Lists[i].KID < res.Lists[j].KID })
	sort.Strings(res.Untrusted)
	return res, nil
}
