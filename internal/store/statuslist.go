package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// StatusTTL is the ttl a status list carries: how long a verifier may keep a
// copy before it fetches a new one. It is what 'publish --next-update'
// defaults to.
const StatusTTL = 24 * time.Hour

// ErrStatusRollback reports a status list older than one already seen.
var ErrStatusRollback = fmt.Errorf("%w: rollback", tag.ErrStatusBad)

// statusPath names a key's status list by its short key id, like the key's
// revocation list.
func (s *Store) statusPath(kid string) string {
	return filepath.Join(s.dir("statuslists"), tag.ShortKeyID(kid)+".sl")
}

// StatusToken returns the stored serialized status list of kid, or "" when the
// key has none.
func (s *Store) StatusToken(kid string) (string, error) {
	data, err := os.ReadFile(s.statusPath(kid))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(data)), err
}

// SaveStatusList stores a serialized status list for kid.
func (s *Store) SaveStatusList(kid, token string) error {
	return writeFile(s.statusPath(kid), []byte(token+"\n"), 0o644)
}

// statusAlloc is what an owner remembers of one key's status list: its URI,
// its size, and which entry belongs to which tag. The list itself says only
// who is revoked, never to whom an entry was given.
type statusAlloc struct {
	URI  string            `json:"uri"`
	Size int               `json:"size"`
	Used map[string]string `json:"used"` // entry index -> tag id
}

func (s *Store) allocPath() string { return filepath.Join(s.dir("state"), "status-alloc.json") }

func (s *Store) readAllocs() (map[string]*statusAlloc, error) {
	all := map[string]*statusAlloc{}
	data, err := os.ReadFile(s.allocPath())
	if errors.Is(err, os.ErrNotExist) {
		return all, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &all); err != nil {
		return nil, fmt.Errorf("%s: %w", s.allocPath(), err)
	}
	return all, nil
}

func (s *Store) writeAllocs(all map[string]*statusAlloc) error {
	data, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return writeFile(s.allocPath(), append(data, '\n'), 0o600)
}

// StatusSlot is the entry of a status list that a new tag will use.
type StatusSlot struct {
	URI string
	Idx int64
}

// ReserveStatus picks an unused entry of the status list of the key priv, at
// random (draft section 13.3: consecutive entries would let anyone who holds
// two tags count the owner's tags between them), and creates the list when
// the key has none. uri names a new list; a key keeps one list for good, so
// uri must be empty or equal to the existing one. Call BindStatus once the tag
// that uses the entry is signed.
func (s *Store) ReserveStatus(priv ed25519.PrivateKey, uri string, now time.Time) (StatusSlot, error) {
	pub := priv.Public().(ed25519.PublicKey)
	short := tag.KeyID(pub)
	all, err := s.readAllocs()
	if err != nil {
		return StatusSlot{}, err
	}
	a := all[short]
	switch {
	case a == nil:
		if uri == "" {
			uri = tag.StatusListURI(short)
		}
		if err := statuslist.CheckURI(uri); err != nil {
			return StatusSlot{}, fmt.Errorf("status uri: %w", err)
		}
		a = &statusAlloc{URI: uri, Size: statuslist.DefaultSize, Used: map[string]string{}}
		all[short] = a
	case uri != "" && uri != a.URI:
		return StatusSlot{}, fmt.Errorf("key %s already has the status list %s; a key keeps one list, so tags of this key cannot point at %s", short, a.URI, uri)
	}
	// Keep the list at most half full, so a free entry is found at once and
	// the list never has to be searched.
	size := a.Size
	for len(a.Used)*2 >= size {
		size *= 2
	}
	var idx int64
	for {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(size)))
		if err != nil {
			return StatusSlot{}, err
		}
		idx = n.Int64()
		if _, taken := a.Used[strconv.FormatInt(idx, 10)]; !taken {
			break
		}
	}
	a.Used[strconv.FormatInt(idx, 10)] = "" // reserved, not yet bound
	a.Size = size
	if err := s.writeAllocs(all); err != nil {
		return StatusSlot{}, err
	}
	// The list is signed again only when it is new or has to grow: a new tag
	// is Valid in the list as it is.
	trust := tag.TrustSet{short: pub}
	cur, err := s.LoadStatusList(short, trust)
	if err != nil {
		return StatusSlot{}, err
	}
	if cur == nil || cur.List().Len() < size {
		if _, err := s.EditStatusList(priv, now, func(l *statuslist.List) error { return l.Grow(size) }); err != nil {
			return StatusSlot{}, err
		}
	}
	return StatusSlot{URI: a.URI, Idx: idx}, nil
}

// BindStatus records that the tag id uses the entry of a reserved slot.
func (s *Store) BindStatus(kid string, slot StatusSlot, tagID string) error {
	all, err := s.readAllocs()
	if err != nil {
		return err
	}
	a := all[tag.ShortKeyID(kid)]
	if a == nil {
		return fmt.Errorf("key %s has no status list", tag.ShortKeyID(kid))
	}
	a.Used[strconv.FormatInt(slot.Idx, 10)] = tagID
	return s.writeAllocs(all)
}

// ReleaseStatus gives back a reserved entry that no tag ended up using, for
// an issue that failed after ReserveStatus.
func (s *Store) ReleaseStatus(kid string, slot StatusSlot) {
	all, err := s.readAllocs()
	if err != nil {
		return
	}
	if a := all[tag.ShortKeyID(kid)]; a != nil && a.Used[strconv.FormatInt(slot.Idx, 10)] == "" {
		delete(a.Used, strconv.FormatInt(slot.Idx, 10))
		_ = s.writeAllocs(all)
	}
}

// StatusSlotOf returns the status list entry that was given to a tag id of
// the key kid, or false when the tag has none (it was issued without a status
// claim, or by another store).
func (s *Store) StatusSlotOf(kid, tagID string) (StatusSlot, bool, error) {
	all, err := s.readAllocs()
	if err != nil {
		return StatusSlot{}, false, err
	}
	a := all[tag.ShortKeyID(kid)]
	if a == nil {
		return StatusSlot{}, false, nil
	}
	for k, id := range a.Used {
		if id == tagID {
			idx, _ := strconv.ParseInt(k, 10, 64)
			return StatusSlot{URI: a.URI, Idx: idx}, true, nil
		}
	}
	return StatusSlot{}, false, nil
}

// LoadStatusList reads and verifies the stored status list of the key kid,
// which must be in trust. A missing file gives nil. A list older than one
// already seen is refused with ErrStatusRollback.
func (s *Store) LoadStatusList(kid string, trust tag.TrustSet) (*statuslist.Token, error) {
	token, err := s.StatusToken(kid)
	if err != nil || token == "" {
		return nil, err
	}
	t, err := tag.ParseStatusList(token, trust)
	if err != nil {
		return nil, err
	}
	seen, err := s.seenStatusSeqs()
	if err != nil {
		return nil, err
	}
	if short := tag.ShortKeyID(kid); t.Seq() < seen[short] {
		return nil, fmt.Errorf("%w: the stored status list of key %s has seq %d, but seq %d was already seen here", ErrStatusRollback, short, t.Seq(), seen[short])
	}
	return t, nil
}

// EditStatusList changes the status list of the key priv and signs it again,
// one sequence number higher and issued now. A key without a list gets one of
// the default size. edit may be nil, which only re-signs. The list is kept
// large enough for every entry the key has handed out.
func (s *Store) EditStatusList(priv ed25519.PrivateKey, now time.Time, edit func(*statuslist.List) error) (*statuslist.Token, error) {
	pub := priv.Public().(ed25519.PublicKey)
	short := tag.KeyID(pub)
	trust := tag.TrustSet{}
	if err := trust.Add(pub); err != nil {
		return nil, err
	}
	cur, err := s.LoadStatusList(short, trust)
	if err != nil {
		return nil, err
	}
	all, err := s.readAllocs()
	if err != nil {
		return nil, err
	}
	uri := tag.StatusListURI(short)
	if a := all[short]; a != nil {
		uri = a.URI
	}
	var list *statuslist.List
	var seq int64 = 1
	if cur != nil {
		list, seq = cur.Edit(), cur.Seq()+1
		uri = cur.Sub
	} else if list, err = statuslist.NewList(1, statuslist.DefaultSize); err != nil {
		return nil, err
	}
	if edit != nil {
		if err := edit(list); err != nil {
			return nil, err
		}
	}
	seen, err := s.seenStatusSeqs()
	if err != nil {
		return nil, err
	}
	seq = max(seq, seen[short]+1)
	token, err := tag.SignStatusList(priv, uri, list, now, StatusTTL, seq)
	if err != nil {
		return nil, err
	}
	t, err := tag.ParseStatusList(token, trust)
	if err != nil {
		return nil, err
	}
	if err := s.SaveStatusList(short, token); err != nil {
		return nil, err
	}
	return t, s.NoteStatusSeq(short, seq)
}

// SetStatus sets the status of one tag in its key's status list and signs the
// list again. It does nothing, and returns false, when the key has no entry
// for the tag, or the entry already has the status.
func (s *Store) SetStatus(priv ed25519.PrivateKey, tagID string, v uint8, now time.Time) (bool, error) {
	short := tag.KeyID(priv.Public().(ed25519.PublicKey))
	slot, ok, err := s.StatusSlotOf(short, tagID)
	if err != nil || !ok {
		return false, err
	}
	trust := tag.TrustSet{short: priv.Public().(ed25519.PublicKey)}
	cur, err := s.LoadStatusList(short, trust)
	if err != nil {
		return false, err
	}
	if cur != nil {
		if have, err := cur.Get(slot.Idx); err == nil && have == v {
			return false, nil
		}
	}
	_, err = s.EditStatusList(priv, now, func(l *statuslist.List) error {
		if v > l.MaxValue() {
			if err := l.Widen(2); err != nil {
				return err
			}
		}
		if err := l.Grow(int(slot.Idx) + 1); err != nil {
			return err
		}
		return l.Set(slot.Idx, v)
	})
	return err == nil, err
}

// StatusListSource is a serialized status list that does not come from a
// file, such as one carried by a pulled registry, named for error messages.
type StatusListSource struct{ Name, Token string }

func (s *Store) statusSeenPath() string { return filepath.Join(s.dir("state"), "statuslist-seq.json") }

func (s *Store) seenStatusSeqs() (map[string]int64, error) { return readSeqs(s.statusSeenPath()) }

// StatusSeqs returns the highest status list seq seen per short key id.
func (s *Store) StatusSeqs() (map[string]int64, error) { return s.seenStatusSeqs() }

// NoteStatusSeq records that a status list with seq exists for kid, so that
// older lists are refused from now on.
func (s *Store) NoteStatusSeq(kid string, seq int64) error {
	kid = tag.ShortKeyID(kid)
	seen, err := s.seenStatusSeqs()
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
	return writeFile(s.statusSeenPath(), append(data, '\n'), 0o600)
}

// StatusLists loads and verifies every stored status list plus extra list
// files and lists from other sources, for the keys in trust. A list that does
// not verify is an error (status checks fail closed); a list of a key that
// is not trusted is skipped. Per key only the list with the highest seq is
// used, and an older one than has been seen here is refused with
// ErrStatusRollback.
func (s *Store) StatusLists(trust tag.TrustSet, extra []string, more ...StatusListSource) (statuslist.Lists, error) {
	return s.statusLists(true, trust, extra, more)
}

// CheckStatusLists is StatusLists without remembering the seqs it sees, for
// commands that read lists from sources given for one run.
func (s *Store) CheckStatusLists(trust tag.TrustSet, extra []string, more ...StatusListSource) (statuslist.Lists, error) {
	return s.statusLists(false, trust, extra, more)
}

func (s *Store) statusLists(save bool, trust tag.TrustSet, extra []string, more []StatusListSource) (statuslist.Lists, error) {
	files, err := s.files("statuslists", ".sl")
	if err != nil {
		return nil, err
	}
	files = append(files, extra...)
	sources := make([]StatusListSource, 0, len(files)+len(more))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read status list: %w", err)
		}
		sources = append(sources, StatusListSource{Name: f, Token: string(data)})
	}
	sources = append(sources, more...)
	newest := map[string]*statuslist.Token{}
	for _, src := range sources {
		t, err := tag.ParseStatusList(src.Token, trust)
		if tag.IsUntrusted(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", src.Name, err)
		}
		kid := tag.ShortKeyID(t.KID)
		if cur, ok := newest[kid]; !ok || t.Seq() > cur.Seq() || (t.Seq() == cur.Seq() && t.Iat > cur.Iat) {
			newest[kid] = t
		}
	}
	seen, err := s.seenStatusSeqs()
	if err != nil {
		return nil, err
	}
	changed := false
	out := make(statuslist.Lists, 0, len(newest))
	for kid, t := range newest {
		if t.Seq() < seen[kid] {
			return nil, fmt.Errorf("%w: the newest status list for key %s has seq %d, but seq %d was already seen here", ErrStatusRollback, kid, t.Seq(), seen[kid])
		}
		if t.Seq() > seen[kid] {
			seen[kid], changed = t.Seq(), true
		}
		out = append(out, t)
	}
	if changed && save {
		data, err := json.Marshal(seen)
		if err != nil {
			return nil, err
		}
		if err := writeFile(s.statusSeenPath(), append(data, '\n'), 0o600); err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KID < out[j].KID })
	return out, nil
}
