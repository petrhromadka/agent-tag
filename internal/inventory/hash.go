package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Limits of the reader, so that a hostile directory cannot exhaust the
// machine. A skill beyond them is still listed, with a note and a hash of
// what was read.
const (
	maxConfigFile = 8 << 20
	maxSkillFiles = 20000
	maxSkillBytes = 256 << 20
	maxRulesFile  = 16 << 20
)

const hashPrefix = "sha256:"

// sum returns "sha256:<hex>" of data.
func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hashPrefix + hex.EncodeToString(h[:])
}

// canonicalHash hashes a canonical JSON encoding of v under a domain label,
// so that hashes of different kinds never collide.
func canonicalHash(domain string, v any) string {
	data, _ := json.Marshal(v)
	return sum(append([]byte("agent-tag/inventory/"+domain+"\x00"), data...))
}

// fileSHA256 hashes a file's content, following symbolic links.
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hashPrefix + hex.EncodeToString(h.Sum(nil)), nil
}

// treeHash hashes a directory: every regular file's relative path and
// content hash, and every symbolic link's relative path and target (links are
// not followed, so a link cannot pull in a file from elsewhere unseen), in
// path order. It returns the hash, the number of files and a note when a limit
// cut it short.
func treeHash(dir string) (hash string, files int, note string, parts []Part, err error) {
	var lines []string
	var total int64
	truncated := false
	walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(dir, path)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if files >= maxSkillFiles || total >= maxSkillBytes {
			truncated = true
			return filepath.SkipAll
		}
		files++
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			lines = append(lines, "link\x00"+rel+"\x00"+target)
			parts = append(parts, Part{Path: rel, Kind: PartLink, Target: target})
		case d.Type().IsRegular():
			h, err := fileSHA256(path)
			if err != nil {
				return err
			}
			if fi, err := d.Info(); err == nil {
				total += fi.Size()
			}
			lines = append(lines, "file\x00"+rel+"\x00"+h)
			parts = append(parts, Part{Path: rel, Kind: PartFile, SHA256: strings.TrimPrefix(h, hashPrefix)})
		default:
			lines = append(lines, "other\x00"+rel)
			parts = append(parts, Part{Path: rel, Kind: PartOther})
		}
		return nil
	})
	if walkErr != nil {
		return "", 0, "", nil, walkErr
	}
	sort.Strings(lines)
	sort.Slice(parts, func(i, j int) bool { return parts[i].Path < parts[j].Path })
	if truncated {
		note = fmt.Sprintf("the directory is larger than the reader's limits (%d files, %d MiB): the hash covers only part of it", maxSkillFiles, maxSkillBytes>>20)
	}
	return sum([]byte("agent-tag/inventory/skill\x00" + strings.Join(lines, "\n"))), files, note, parts, nil
}
