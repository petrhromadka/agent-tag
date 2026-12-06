package tui

import (
	"strings"
	"testing"
	"time"
)

// demoListenData is demoData with a local model runner that listens on every interface, one that
// listens on loopback, and a daemon that was attributed to a launch after its launcher exited.
func demoListenData() Data {
	d := demoData()
	ago := func(dur time.Duration) time.Time { return testNow.Add(-dur) }
	d.Agents = append(d.Agents,
		Agent{Device: "build-1", PID: 8100, Start: ago(3 * time.Hour), Class: ClassUntagged, Verdict: "untagged",
			Detail: "Ollama (by process name) with no agent-tag launcher among its recorded ancestors",
			Name:   "ollama", CatalogAgent: "Ollama", Account: "ollama (998)", Image: "/usr/local/bin/ollama",
			Listens:  []Listen{{Addr: "127.0.0.1", Port: 11435}, {Addr: "0.0.0.0", Port: 11434, Exposed: true}, {Addr: "::", Port: 11434, Exposed: true}},
			Findings: []string{"exposed-listener: ollama listens on 0.0.0.0:11434, which other machines can reach", "runner-untagged: ollama serves a model with no tag"}},
		Agent{Device: "build-1", PID: 8200, Start: ago(40 * time.Minute), Class: ClassUntagged, Verdict: "untagged",
			Name: "llama-server", CatalogAgent: "llama.cpp server", Account: "builder (1001)", Image: "/opt/llama.cpp/bin/llama-server",
			Listens: []Listen{{Addr: "127.0.0.1", Port: 8080}}},
		Agent{Device: "build-1", PID: 8300, Start: ago(2 * time.Hour), Class: ClassUntagged, Verdict: "untagged",
			Name: "codex", CatalogAgent: "Codex CLI", Account: "builder (1001)", Image: "/usr/local/bin/codex",
			Detached: "attributed to launch 0f3a9c5e17d24b68 of tag agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 by the launch marker in its environment; the launcher has exited, so nothing verifies it",
			Findings: []string{"detached-agent: codex app-server runs with no launch"}},
	)
	return d
}

func loadedListens(t testing.TB, w, h int) *Model {
	t.Helper()
	m := NewModel(Options{Theme: ThemeByName("mono"), Gateway: true}, w, h)
	m.Apply(demoListenData(), nil, testNow)
	return m
}

func TestGoldenListensColumn(t *testing.T) {
	golden(t, "listens-120x30", screen(loadedListens(t, 120, 30)))
}

func TestGoldenListensDetail(t *testing.T) {
	m := loadedListens(t, 100, 30)
	for range 4 {
		m.Key(Key{Code: KeyDown})
	}
	m.Key(Key{Code: KeyEnter})
	golden(t, "listens-detail-100x30", screen(m))
}

// The column is there only when some agent listens, and it is the last one to give way on a narrow
// screen.
func TestListensColumnHiddenWhenEmpty(t *testing.T) {
	if got := screen(loaded(t, 120, 30, Options{})); strings.Contains(got, "LISTENS") {
		t.Errorf("no agent listens, but the screen has a LISTENS column:\n%s", got)
	}
	got := screen(loadedListens(t, 120, 30))
	if !strings.Contains(got, "LISTENS") || !strings.Contains(got, "0.0.0.0:11434 ! +2") {
		t.Errorf("an exposed listener is not in the LISTENS column:\n%s", got)
	}
	if !strings.Contains(screen(loadedListens(t, 64, 24)), "LISTENS") {
		t.Errorf("the LISTENS column went first on a narrow screen")
	}
}
