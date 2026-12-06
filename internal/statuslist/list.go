// Package statuslist implements the Token Status List of
// draft-ietf-oauth-status-list (RFC-to-be 10100): a compressed bit array in
// which every token an issuer signed owns a few bits, and the signed
// "statuslist+jwt" that carries it. A token that has a "status" claim points
// at its bits with an index and the URI of the list.
//
// The package knows nothing of agent-tag tags. It is the generic part, written
// against the draft's test vectors; package tag and the verifiers use it.
package statuslist

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
)

// Status values (draft section 7.1). A list with bits=1 can hold Valid and
// Invalid; Suspended needs bits=2.
const (
	Valid     uint8 = 0x00
	Invalid   uint8 = 0x01
	Suspended uint8 = 0x02
)

// MaxBytes limits the decompressed size of a list: 16 MiB, which is 134
// million entries at one bit each. A list compresses extremely well, so the
// limit is what keeps a hostile "zip bomb" from filling memory.
const MaxBytes = 16 << 20

// DefaultSize is the number of entries of a new list. The draft asks issuers
// to hide how many tokens they issued (section 13.3); a list this large, of
// which most entries are never used, does that and still compresses to a few
// hundred bytes.
const DefaultSize = 1 << 17

// Errors of list decoding and lookup.
var (
	ErrOutOfRange = errors.New("index is outside the status list")
	ErrBadList    = errors.New("status list invalid")
)

var b64 = base64.RawURLEncoding

// List is the bit array of a status list. Entry i occupies bits bits*i to
// bits*i+bits-1 counted from the least significant bit of the first byte
// (draft section 4.1).
type List struct {
	bits int
	data []byte
}

// NewList returns a list of at least size entries, all Valid. The size is
// rounded up to whole bytes, as the draft recommends (section 13.4).
func NewList(bits, size int) (*List, error) {
	if err := checkBits(bits); err != nil {
		return nil, err
	}
	if size < 0 || (int64(size)*int64(bits)+7)/8 > MaxBytes {
		return nil, fmt.Errorf("%w: %d entries of %d bits are too many", ErrBadList, size, bits)
	}
	return &List{bits: bits, data: make([]byte, (size*bits+7)/8)}, nil
}

func checkBits(bits int) error {
	switch bits {
	case 1, 2, 4, 8:
		return nil
	}
	return fmt.Errorf("%w: bits is %d, want 1, 2, 4 or 8", ErrBadList, bits)
}

// FromBytes wraps an uncompressed byte array.
func FromBytes(bits int, data []byte) (*List, error) {
	if err := checkBits(bits); err != nil {
		return nil, err
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrBadList, MaxBytes)
	}
	return &List{bits: bits, data: append([]byte(nil), data...)}, nil
}

// Bits returns the number of bits per entry.
func (l *List) Bits() int { return l.bits }

// Len returns the number of entries.
func (l *List) Len() int { return len(l.data) * 8 / l.bits }

// Bytes returns a copy of the uncompressed byte array.
func (l *List) Bytes() []byte { return append([]byte(nil), l.data...) }

// MaxValue is the largest status the list can hold.
func (l *List) MaxValue() uint8 { return maxValue[l.bits] }

// maxValue is the largest value of each allowed bits.
var maxValue = map[int]uint8{1: 0x01, 2: 0x03, 4: 0x0f, 8: 0xff}

// Get returns the status of entry idx. An index outside the list is an error:
// the draft says no statement about the token can be made then.
func (l *List) Get(idx int64) (uint8, error) {
	if idx < 0 || idx >= int64(l.Len()) {
		return 0, fmt.Errorf("%w: index %d, the list has %d entries", ErrOutOfRange, idx, l.Len())
	}
	bit := idx * int64(l.bits)
	return (l.data[bit/8] >> int(bit%8)) & l.MaxValue(), nil
}

// Set stores the status of entry idx. The value must fit in the list's bits.
func (l *List) Set(idx int64, v uint8) error {
	if idx < 0 || idx >= int64(l.Len()) {
		return fmt.Errorf("%w: index %d, the list has %d entries", ErrOutOfRange, idx, l.Len())
	}
	if v > l.MaxValue() {
		return fmt.Errorf("status %#x does not fit in %d bits", v, l.bits)
	}
	bit := idx * int64(l.bits)
	shift := int(bit % 8)
	l.data[bit/8] = l.data[bit/8]&^(l.MaxValue()<<shift) | v<<shift
	return nil
}

// Grow makes the list hold at least size entries; new entries are Valid. A
// list never shrinks, since that would orphan tokens that point past the end.
func (l *List) Grow(size int) error {
	if size <= l.Len() {
		return nil
	}
	if (int64(size)*int64(l.bits)+7)/8 > MaxBytes {
		return fmt.Errorf("%w: %d entries of %d bits are too many", ErrBadList, size, l.bits)
	}
	grown := make([]byte, (size*l.bits+7)/8)
	copy(grown, l.data)
	l.data = grown
	return nil
}

// EnsureIndex makes the list hold entry idx, growing it when it is shorter.
// An index no list of at most MaxBytes can hold is an error.
func (l *List) EnsureIndex(idx int64) error {
	if idx < 0 || idx >= math.MaxInt32 || idx >= MaxBytes*8/int64(l.bits) {
		return fmt.Errorf("%w: index %d cannot be held by a list of %d bits per entry", ErrOutOfRange, idx, l.bits)
	}
	return l.Grow(int(idx) + 1)
}

// Widen changes the list to bits bits per entry, keeping every status. It is
// how a list that held only Valid and Invalid starts to hold Suspended.
func (l *List) Widen(bits int) error {
	if err := checkBits(bits); err != nil {
		return err
	}
	if bits < l.bits {
		return fmt.Errorf("a list of %d bits cannot be narrowed to %d", l.bits, bits)
	}
	if bits == l.bits {
		return nil
	}
	n := l.Len()
	w, err := NewList(bits, n)
	if err != nil {
		return err
	}
	for i := range n {
		v, _ := l.Get(int64(i))
		_ = w.Set(int64(i), v)
	}
	*l = *w
	return nil
}

// Count returns how many entries have a status other than Valid.
func (l *List) Count() int {
	n := 0
	for i := range l.Len() {
		if v, _ := l.Get(int64(i)); v != Valid {
			n++
		}
	}
	return n
}

// Encode returns the "lst" value: the byte array compressed with DEFLATE in
// the ZLIB format (RFC 1950, RFC 1951) at the best compression, then
// base64url without padding.
func (l *List) Encode() (string, error) {
	var buf bytes.Buffer
	w, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(l.data); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return b64.EncodeToString(buf.Bytes()), nil
}

// Decode reads an "lst" value of a list with the given bits per entry. The
// decompressed size is limited to MaxBytes.
func Decode(bits int, lst string) (*List, error) {
	if err := checkBits(bits); err != nil {
		return nil, err
	}
	raw, err := b64.DecodeString(lst)
	if err != nil {
		return nil, fmt.Errorf("%w: lst is not base64url", ErrBadList)
	}
	r, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: lst is not ZLIB data", ErrBadList)
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: lst does not decompress: %w", ErrBadList, err)
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("%w: lst decompresses to more than %d bytes", ErrBadList, MaxBytes)
	}
	return &List{bits: bits, data: data}, nil
}
