package tui

import (
	"unicode/utf8"
)

// KeyCode names a key that is not a character.
type KeyCode int

// Keys. KeyRune is a typed character, in Key.Rune.
const (
	KeyRune KeyCode = iota
	KeyUp
	KeyDown
	KeyLeft
	KeyRight
	KeyPgUp
	KeyPgDn
	KeyHome
	KeyEnd
	KeyEnter
	KeyTab
	KeyBackTab
	KeyEsc
	KeyBackspace
	KeyDelete
	KeyCtrlC
	KeyCtrlL
)

// Key is one key press.
type Key struct {
	Code KeyCode
	Rune rune
}

// R returns the key of a typed character.
func R(r rune) Key { return Key{Code: KeyRune, Rune: r} }

// keyParser turns the bytes a terminal sends into keys. Terminals send
// arrow and function keys as escape sequences ("\x1b[A", "\x1bOA"); a
// character that is cut off at the end of a read waits for the next one.
type keyParser struct {
	pending []byte
}

// Feed adds bytes and returns the keys they complete.
func (p *keyParser) Feed(data []byte) []Key {
	buf := append(p.pending, data...)
	p.pending = nil
	var keys []Key
	for len(buf) > 0 {
		k, n, ok := parseKey(buf)
		if !ok {
			// An incomplete character: wait for the rest.
			p.pending = append([]byte(nil), buf...)
			break
		}
		if n == 0 {
			n = 1
		}
		if k.Code != -1 {
			keys = append(keys, k)
		}
		buf = buf[n:]
	}
	return keys
}

var none = Key{Code: -1}

// parseKey reads one key from the front of b. ok is false when b holds the
// beginning of a multi-byte character that is not complete; k.Code -1
// means bytes that name no key (an unknown escape sequence) and are
// skipped.
func parseKey(b []byte) (k Key, n int, ok bool) {
	switch c := b[0]; {
	case c == 0x1b:
		return parseEscape(b)
	case c == '\r' || c == '\n':
		// Windows terminals send "\r\n" for Enter in some modes.
		if c == '\r' && len(b) > 1 && b[1] == '\n' {
			return Key{Code: KeyEnter}, 2, true
		}
		return Key{Code: KeyEnter}, 1, true
	case c == '\t':
		return Key{Code: KeyTab}, 1, true
	case c == 0x7f || c == 0x08:
		return Key{Code: KeyBackspace}, 1, true
	case c == 0x03:
		return Key{Code: KeyCtrlC}, 1, true
	case c == 0x0c:
		return Key{Code: KeyCtrlL}, 1, true
	case c < 0x20:
		return none, 1, true
	}
	if !utf8.FullRune(b) {
		return none, 0, false
	}
	r, size := utf8.DecodeRune(b)
	if r == utf8.RuneError && size == 1 {
		return none, 1, true
	}
	return R(r), size, true
}

// parseEscape reads a key that starts with ESC: a lone ESC is the Escape
// key; "ESC [ ..." and "ESC O ..." are cursor and function keys.
func parseEscape(b []byte) (Key, int, bool) {
	if len(b) == 1 {
		return Key{Code: KeyEsc}, 1, true
	}
	switch b[1] {
	case 'O':
		if len(b) < 3 {
			return Key{Code: KeyEsc}, 1, true
		}
		return ssKey(b[2]), 3, true
	case '[':
		// CSI: parameters (0x30-0x3f), intermediates (0x20-0x2f), a final
		// byte (0x40-0x7e).
		i := 2
		for i < len(b) && b[i] >= 0x20 && b[i] <= 0x3f {
			i++
		}
		if i >= len(b) {
			// Cut off: treat what there is as the Escape key, the rest is
			// skipped as unknown keys.
			return none, len(b), true
		}
		return csiKey(string(b[2:i]), b[i]), i + 1, true
	}
	// ESC and a character (Alt+key, or Escape typed quickly before a key):
	// the Escape key alone; the character is read next.
	return Key{Code: KeyEsc}, 1, true
}

func ssKey(final byte) Key {
	switch final {
	case 'A':
		return Key{Code: KeyUp}
	case 'B':
		return Key{Code: KeyDown}
	case 'C':
		return Key{Code: KeyRight}
	case 'D':
		return Key{Code: KeyLeft}
	case 'H':
		return Key{Code: KeyHome}
	case 'F':
		return Key{Code: KeyEnd}
	}
	return none
}

func csiKey(params string, final byte) Key {
	switch final {
	case 'A', 'B', 'C', 'D', 'H', 'F':
		return ssKey(final)
	case 'Z':
		return Key{Code: KeyBackTab}
	case '~':
		switch params {
		case "1", "7":
			return Key{Code: KeyHome}
		case "4", "8":
			return Key{Code: KeyEnd}
		case "3":
			return Key{Code: KeyDelete}
		case "5":
			return Key{Code: KeyPgUp}
		case "6":
			return Key{Code: KeyPgDn}
		}
	}
	return none
}
