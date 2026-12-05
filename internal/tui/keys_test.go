package tui

import "testing"

func TestKeyParser(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []Key
	}{
		{"letters", "sq", []Key{R('s'), R('q')}},
		{"arrows CSI", "\x1b[A\x1b[B\x1b[C\x1b[D", []Key{{Code: KeyUp}, {Code: KeyDown}, {Code: KeyRight}, {Code: KeyLeft}}},
		{"arrows SS3 (application mode)", "\x1bOA\x1bOB", []Key{{Code: KeyUp}, {Code: KeyDown}}},
		{"page and home keys", "\x1b[5~\x1b[6~\x1b[H\x1b[F\x1b[1~\x1b[4~\x1b[7~\x1b[8~", []Key{{Code: KeyPgUp}, {Code: KeyPgDn}, {Code: KeyHome}, {Code: KeyEnd}, {Code: KeyHome}, {Code: KeyEnd}, {Code: KeyHome}, {Code: KeyEnd}}},
		{"delete", "\x1b[3~", []Key{{Code: KeyDelete}}},
		{"tab and back tab", "\t\x1b[Z", []Key{{Code: KeyTab}, {Code: KeyBackTab}}},
		{"enter in both forms", "\r\r\n\n", []Key{{Code: KeyEnter}, {Code: KeyEnter}, {Code: KeyEnter}}},
		{"backspace in both forms", "\x7f\x08", []Key{{Code: KeyBackspace}, {Code: KeyBackspace}}},
		{"ctrl-c and ctrl-l", "\x03\x0c", []Key{{Code: KeyCtrlC}, {Code: KeyCtrlL}}},
		{"a lone escape is the Escape key", "\x1b", []Key{{Code: KeyEsc}}},
		{"escape then a letter", "\x1bq", []Key{{Code: KeyEsc}, R('q')}},
		{"modifier sequences are arrows", "\x1b[1;5A", []Key{{Code: KeyUp}}},
		{"unknown sequences are skipped", "\x1b[200~a\x1b[?1;2c", []Key{R('a')}},
		{"mouse reports are skipped", "\x1b[<0;10;5M\x1b[<0;10;5mx", []Key{R('x')}},
		{"other control characters are skipped", "\x01a\x1a", []Key{R('a')}},
		{"utf-8", "é日", []Key{R('é'), R('日')}},
		{"invalid utf-8 is skipped", "\xffa", []Key{R('a')}},
	}
	for _, c := range cases {
		var p keyParser
		got := p.Feed([]byte(c.in))
		if len(got) != len(c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: key %d is %v, want %v", c.name, i, got[i], c.want[i])
			}
		}
	}
}

func TestKeyParserJoinsACharacterSplitAcrossReads(t *testing.T) {
	var p keyParser
	if keys := p.Feed([]byte("日"[:2])); len(keys) != 0 {
		t.Errorf("half a character yields %v", keys)
	}
	keys := p.Feed([]byte("日"[2:]))
	if len(keys) != 1 || keys[0] != R('日') {
		t.Errorf("the rest completes it: %v", keys)
	}
}
