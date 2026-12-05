package tui

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// castStep is a key press and the time before it.
type castStep struct {
	wait float64
	keys []Key
}

// TestDemoCast renders a scripted session of the demo data as an asciinema
// v2 recording, docs/top-demo.cast: the real escape sequences the terminal
// layer writes, at the pace of a person using the keys. Play it with
// 'asciinema play docs/top-demo.cast'. -update rewrites it.
func TestDemoCast(t *testing.T) {
	const w, h = 100, 30
	m := NewModel(Options{Theme: ThemeByName("ansi"), Gateway: true}, w, h)
	m.Apply(demoData(), nil, testNow)

	var b strings.Builder
	header, _ := json.Marshal(map[string]any{
		"version": 2, "width": w, "height": h,
		"env":   map[string]string{"TERM": "xterm-256color", "SHELL": "/bin/bash"},
		"title": "agent-tag top",
	})
	b.Write(header)
	b.WriteByte('\n')
	at := 0.0
	var prev *Canvas
	emit := func(s string) {
		if s == "" {
			return
		}
		ev, _ := json.Marshal([]any{float64(int(at*1000)) / 1000, "o", s})
		b.Write(ev)
		b.WriteByte('\n')
	}
	draw := func() {
		c := m.View(testNow)
		emit(string(c.ANSI(prev)))
		prev = c
	}
	emit(enterScreen)
	at = 0.3
	draw()

	typed := func(s string) []Key {
		var ks []Key
		for _, r := range s {
			ks = append(ks, R(r))
		}
		return ks
	}
	each := func(wait float64, keys ...Key) []castStep {
		var out []castStep
		for _, k := range keys {
			out = append(out, castStep{wait, []Key{k}})
		}
		return out
	}
	var script []castStep
	add := func(steps ...castStep) { script = append(script, steps...) }
	down, esc, enter, tab := Key{Code: KeyDown}, Key{Code: KeyEsc}, Key{Code: KeyEnter}, Key{Code: KeyTab}
	add(castStep{1.5, nil})
	add(each(0.6, down, down, down)...)  // the agents, selection moves, the detail follows
	add(castStep{1.2, []Key{enter}})     // full detail
	add(castStep{2.5, []Key{esc}})       // back
	add(castStep{1.0, []Key{R('f')}})    // filter: mine
	add(castStep{1.0, []Key{R('f')}})    // other
	add(castStep{1.0, []Key{R('f')}})    // invalid
	add(castStep{1.8, []Key{esc}})       // clear
	add(castStep{0.8, []Key{R('/')}})    // search
	add(each(0.18, typed("acme")...)...) // narrows as it is typed
	add(castStep{1.8, []Key{esc}})       // clear
	add(castStep{0.8, []Key{R('s')}})    // sort by agent
	add(castStep{1.5, []Key{R('s')}})    // by owner
	add(castStep{1.5, []Key{R('s'), R('s'), R('s')}})
	add(castStep{1.2, []Key{tab}})    // the launch log
	add(each(0.6, down, down)...)     //
	add(castStep{1.5, []Key{R('g')}}) // the gateway view
	add(castStep{2.5, []Key{R('g')}}) // back to the log
	add(castStep{1.0, []Key{tab}})    // agents
	add(castStep{1.2, []Key{R('t')}}) // theme dark
	add(castStep{1.8, []Key{R('t')}}) // light
	add(castStep{1.8, []Key{R('t')}}) // contrast
	add(castStep{1.8, []Key{R('t')}}) // mono
	add(castStep{1.8, []Key{R('t')}}) // ansi again
	add(castStep{1.0, []Key{R('?')}}) // help
	add(castStep{3.0, []Key{R('x')}}) // any key closes it
	for _, s := range script {
		at += s.wait
		for _, k := range s.keys {
			if act := m.Key(k); act == ActQuit {
				t.Fatal("the script quits early")
			}
		}
		draw()
	}
	at += 1.2
	emit(leaveScreen)
	got := b.String()

	const path = "../../docs/top-demo.cast"
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/tui -update)", err)
	}
	if string(want) != got {
		t.Errorf("docs/top-demo.cast is out of date: run go test ./internal/tui -update (%d bytes, want %d)", len(want), len(got))
	}
	// Every event is valid JSON of the form [time, "o", data] and times never go back.
	last := -1.0
	for i, line := range strings.Split(strings.TrimSpace(got), "\n")[1:] {
		var ev []any
		if err := json.Unmarshal([]byte(line), &ev); err != nil || len(ev) != 3 || ev[1] != "o" {
			t.Fatalf("event %d: %v %q", i, err, line)
		}
		if at, _ := ev[0].(float64); at < last {
			t.Fatalf("event %d goes back in time", i)
		} else {
			last = at
		}
	}
}
