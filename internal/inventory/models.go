package inventory

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// ModelStore is a directory in which a local model runner keeps its models:
// how many files it holds, how many bytes, and how many models. The runner,
// the place and the variable that moves it come from the catalog
// (catalog.Runner.ModelDirs), each from the vendor's documentation.
type ModelStore struct {
	// Agent is the catalog kind of the runner.
	Agent string `json:"agent"`
	// User is the account whose home directory the store is in (set only when
	// more than one account is listed).
	User string `json:"user,omitempty"`
	// Path is where it is: "~/..." for a user's, absolute otherwise.
	Path string `json:"path"`
	// Env names the variable that moves the store when its value, in the
	// environment of this process, gave the path.
	Env string `json:"env,omitempty"`
	// Files and Bytes are the regular files below Path and their size.
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
	// Models is the number of models: files with the extension of model
	// weights (.gguf, .safetensors, .onnx, ...) and, for Ollama, the manifest
	// files that name its models (its weights are blobs without an extension).
	Models int `json:"models"`
	// Truncated is set when the walk stopped at the limit: the numbers are
	// then lower bounds.
	Truncated bool `json:"truncated,omitempty"`
}

// maxModelEntries bounds how many entries of one model store are visited.
const maxModelEntries = 500_000

// modelExts are the extensions of files of model weights.
var modelExts = []string{".gguf", ".ggml", ".safetensors", ".onnx", ".pt", ".pth", ".ckpt", ".llamafile"}

// modelLoc is a place a model store may be.
type modelLoc struct{ path, shown, user, env string }

// readModels measures the model directories of every local model runner in
// the catalog. A directory that does not exist is no store; one that cannot
// be read is a problem. The walk follows no link and reads no file.
func (c *collector) readModels() {
	seen := map[string]bool{}
	for i := range c.opt.Catalog.Agents {
		a := &c.opt.Catalog.Agents[i]
		if !a.IsRunner() || (len(c.opt.Agents) > 0 && !slices.Contains(c.opt.Agents, a.Kind)) {
			continue
		}
		for _, d := range a.ModelDirsFor(c.opt.OS) {
			var locs []modelLoc
			// A variable of this process's environment moves the store; the
			// runner's own environment (a service unit) is not known.
			if d.Env != "" {
				if v := c.opt.Env(d.Env); filepath.IsAbs(v) {
					locs = append(locs, modelLoc{path: v, shown: filepath.ToSlash(v), env: d.Env})
				}
			}
			switch {
			case strings.HasPrefix(d.Path, "~"):
				for _, h := range c.opt.Homes {
					if p, ok := c.expand(d.Path, h.Dir); ok {
						l := modelLoc{path: filepath.FromSlash(p), shown: d.Path}
						if len(c.opt.Homes) > 1 {
							l.user = h.User
						}
						locs = append(locs, l)
					}
				}
			default:
				if p, ok := c.expand(d.Path, ""); ok {
					locs = append(locs, modelLoc{path: filepath.FromSlash(p), shown: filepath.ToSlash(p)})
				}
			}
			for _, l := range locs {
				key := a.Kind + "\x00" + l.user + "\x00" + l.path
				if seen[key] {
					continue
				}
				seen[key] = true
				if st, ok := c.measureModels(a.Kind, l.path); ok {
					st.Path, st.User, st.Env = l.shown, l.user, l.env
					c.inv.Models = append(c.inv.Models, st)
					c.found[a.Kind] = true
				}
			}
		}
	}
	sort.SliceStable(c.inv.Models, func(i, j int) bool {
		a, b := c.inv.Models[i], c.inv.Models[j]
		if a.Agent != b.Agent {
			return a.Agent < b.Agent
		}
		if a.User != b.User {
			return a.User < b.User
		}
		return a.Path < b.Path
	})
}

// measureModels walks one directory.
func (c *collector) measureModels(kind, dir string) (ModelStore, bool) {
	st := ModelStore{Agent: kind}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return st, false
	}
	n := 0
	err = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			if path == dir {
				return err
			}
			return nil // an unreadable subdirectory: the rest still counts
		}
		if n++; n > maxModelEntries {
			st.Truncated = true
			return filepath.SkipAll
		}
		if !e.Type().IsRegular() {
			return nil
		}
		info, err := e.Info()
		if err != nil {
			return nil //nolint:nilerr // a file that vanished or cannot be read is left out of the count, never fatal
		}
		st.Files++
		st.Bytes += info.Size()
		if isModelFile(dir, path) {
			st.Models++
		}
		return nil
	})
	if err != nil {
		c.problem("model directory %s: %v", filepath.ToSlash(dir), err)
		return st, false
	}
	if st.Truncated {
		c.problem("model directory %s: more than %d entries, the counts are lower bounds", filepath.ToSlash(dir), maxModelEntries)
	}
	return st, true
}

// isModelFile reports whether a file of a model store is a model: a file of
// model weights by its extension, or a manifest of Ollama's store (the files
// below "manifests", which name the models its extension-less blobs hold).
func isModelFile(dir, path string) bool {
	lower := strings.ToLower(path)
	for _, ext := range modelExts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	rel, err := filepath.Rel(dir, path)
	return err == nil && strings.HasPrefix(filepath.ToSlash(rel), "manifests/")
}
