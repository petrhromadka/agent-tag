package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path string, size int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A local runner's model directory is measured from the catalog: Ollama's by
// its manifests (the blobs have no extension), LM Studio's by the weights
// files, and one that does not exist is no store.
func TestCollectModelStores(t *testing.T) {
	home := t.TempDir()
	write(t, filepath.Join(home, ".ollama", "models", "manifests", "registry.ollama.ai", "library", "llama3", "latest"), 10)
	write(t, filepath.Join(home, ".ollama", "models", "manifests", "registry.ollama.ai", "library", "qwen", "7b"), 10)
	write(t, filepath.Join(home, ".ollama", "models", "blobs", "sha256-aaaa"), 1000)
	write(t, filepath.Join(home, ".ollama", "models", "blobs", "sha256-bbbb"), 2000)
	write(t, filepath.Join(home, ".lmstudio", "models", "pub", "m", "m-q4.gguf"), 4000)
	write(t, filepath.Join(home, ".lmstudio", "models", "pub", "m", "README.md"), 5)

	inv := Collect(Options{OS: "linux", Homes: []Home{{User: "u", Dir: home}}, Env: func(string) string { return "" }})
	got := map[string]ModelStore{}
	for _, m := range inv.Models {
		got[m.Agent] = m
	}
	if o := got["ollama"]; o.Path != "~/.ollama/models" || o.Files != 4 || o.Models != 2 || o.Bytes != 3020 {
		t.Errorf("ollama store = %+v, want ~/.ollama/models with 4 files, 2 models, 3020 bytes", o)
	}
	if l := got["lm-studio"]; l.Path != "~/.lmstudio/models" || l.Files != 2 || l.Models != 1 || l.Bytes != 4005 {
		t.Errorf("lm-studio store = %+v, want 2 files, 1 model, 4005 bytes", l)
	}
	if _, ok := got["jan"]; ok {
		t.Errorf("jan has no directory here and is reported: %+v", got["jan"])
	}
	for _, a := range inv.Agents {
		if a == "jan" {
			t.Errorf("jan counts as found: %v", inv.Agents)
		}
	}
}

// A path from the environment of this process (OLLAMA_MODELS) is measured too,
// shown as the path with the variable that gave it.
func TestCollectModelStoreFromEnvironment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "elsewhere")
	write(t, filepath.Join(dir, "blobs", "sha256-cccc"), 7)
	inv := Collect(Options{OS: "linux", Agents: []string{"ollama"}, Env: func(k string) string {
		if k == "OLLAMA_MODELS" {
			return dir
		}
		return ""
	}})
	if len(inv.Models) != 1 || inv.Models[0].Env != "OLLAMA_MODELS" || !strings.HasSuffix(inv.Models[0].Path, "/elsewhere") || inv.Models[0].Bytes != 7 {
		t.Errorf("models = %+v, want the OLLAMA_MODELS directory", inv.Models)
	}
}
