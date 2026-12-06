package registry

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

var allowNow = time.Unix(1800000000, 0)

func allowValidity() tag.Validity {
	return tag.Validity{Seq: 1, IssuedAt: allowNow.Unix(), ExpiresAt: allowNow.Add(7 * 24 * time.Hour).Unix(), NextUpdate: allowNow.Add(24 * time.Hour).Unix()}
}

func signedAllowList(t *testing.T, priv ed25519.PrivateKey) string {
	t.Helper()
	tok, err := tag.SignAllowList(priv, tag.AllowList{Seq: 1, IssuedAt: allowNow.Unix(), Updated: allowNow.Unix(),
		Allowed: []tag.Allowed{{Kind: tag.AllowMCP, Name: "docs", Hash: "sha256:" + strings.Repeat("ab", 32), At: allowNow.Unix()}}})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func pullInto(t *testing.T, dir string, pub ed25519.PublicKey) (*Cache, []Result) {
	t.Helper()
	cache := &Cache{Dir: filepath.Join(t.TempDir(), "cache"), Mode: 0o600}
	p := &Puller{Fetch: NewFetcher("test"), Target: cache, Base: trustOf(pub), Orgs: tag.TrustSet{}, Now: allowNow}
	res, err := p.Pull([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	return cache, res
}

// The index lists the allow-list as a file of its own kind; a pull verifies
// it against the index and against the key that signed the index, and it
// reaches the loaded registry.
func TestAllowListIsAFileKind(t *testing.T) {
	pub, priv, _ := tag.GenerateKey()
	dir := t.TempDir()
	token := signedAllowList(t, priv)
	x, _, err := Publish(dir, Material{Key: priv, AllowList: token, Validity: allowValidity()})
	if err != nil {
		t.Fatal(err)
	}
	short := tag.KeyID(pub)
	if _, ok := x.File("allowlists/" + short + ".al"); !ok {
		t.Fatalf("the index does not list the allow-list: %+v", x.Files)
	}
	cache, res := pullInto(t, dir, pub)
	if len(res) != 1 || res[0].Err != nil || res[0].AllowSeq != 1 {
		t.Fatalf("pull: %+v", res)
	}
	set, err := Load([]*Cache{cache}, LoadOptions{Base: trustOf(pub), Now: allowNow})
	if err != nil {
		t.Fatal(err)
	}
	r := set.Registry(short)
	if r == nil || r.AllowList() != token {
		t.Fatalf("the loaded registry does not carry the allow-list")
	}
	if seq, ok := r.AllowListSeq(); !ok || seq != 1 {
		t.Errorf("allow-list seq %d, %v", seq, ok)
	}
	// ReadExisting returns it, so that publish carries it over.
	ex, err := ReadExisting(dir, pub)
	if err != nil || ex.AllowList != token || ex.AllowSeq != 1 {
		t.Errorf("ReadExisting: %+v, %v", ex, err)
	}
}

// A registry without an allow-list stays valid, and the file is optional.
func TestAllowListIsOptional(t *testing.T) {
	pub, priv, _ := tag.GenerateKey()
	dir := t.TempDir()
	if _, _, err := Publish(dir, Material{Key: priv, Validity: allowValidity()}); err != nil {
		t.Fatal(err)
	}
	_, res := pullInto(t, dir, pub)
	if res[0].Err != nil || res[0].AllowSeq != 0 {
		t.Fatalf("pull: %+v", res)
	}
	if entries, _ := filepath.Glob(filepath.Join(dir, "allowlists", "*")); len(entries) != 0 {
		t.Errorf("an allow-list file was written without one: %v", entries)
	}
}

// What a registry may not do: carry an allow-list another key signed, or one
// that does not match the index.
func TestAllowListRefusals(t *testing.T) {
	pub, priv, _ := tag.GenerateKey()
	_, other, _ := tag.GenerateKey()
	if _, _, err := Publish(t.TempDir(), Material{Key: priv, AllowList: signedAllowList(t, other), Validity: allowValidity()}); err == nil {
		t.Error("Publish accepted an allow-list signed by another key")
	}
	dir := t.TempDir()
	if _, _, err := Publish(dir, Material{Key: priv, AllowList: signedAllowList(t, priv), Validity: allowValidity()}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "allowlists", tag.KeyID(pub)+".al")
	data, _ := os.ReadFile(path)
	// A substituted list of the same size: the index's SHA-256 does not match.
	swapped := append([]byte(nil), data...)
	swapped[len(swapped)/2] ^= 1
	if err := os.WriteFile(path, swapped, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, res := pullInto(t, dir, pub); res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "SHA-256") {
		t.Errorf("a modified allow-list was pulled: %+v", res[0])
	}
	// A list another key signed, listed correctly in an index of this key.
	forged := []byte(signedAllowList(t, other) + "\n")
	if err := os.WriteFile(path, forged, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(forged)
	token, err := tag.SignIndex(priv, tag.Index{Validity: allowValidity(), Files: []tag.File{
		{Path: "allowlists/" + tag.KeyID(pub) + ".al", Size: int64(len(forged)), SHA256: hex.EncodeToString(sum[:])},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, IndexFile), []byte(token+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, res := pullInto(t, dir, pub); res[0].Err == nil {
		t.Error("an allow-list signed by another key was pulled")
	}
}

// A verifier fetches only the files it knows (known), so a registry can list
// files of a kind it has never heard of, as an older verifier sees the
// allow-list. Such an entry need not even be present.
func TestUnknownFileKindsAreIgnored(t *testing.T) {
	pub, priv, _ := tag.GenerateKey()
	dir := t.TempDir()
	if _, _, err := Publish(dir, Material{Key: priv, AllowList: signedAllowList(t, priv), Validity: allowValidity()}); err != nil {
		t.Fatal(err)
	}
	x, err := tag.ParseIndex(mustRead(t, filepath.Join(dir, IndexFile)), trustOf(pub))
	if err != nil {
		t.Fatal(err)
	}
	files := append([]tag.File(nil), x.Files...)
	files = append(files, tag.File{Path: "future/kind.json", Size: 10, SHA256: strings.Repeat("0", 64)},
		tag.File{Path: "allowlists/" + strings.Repeat("0", 12) + ".al", Size: 10, SHA256: strings.Repeat("0", 64)})
	token, err := tag.SignIndex(priv, tag.Index{Validity: allowValidity(), Files: files})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, IndexFile), []byte(token+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if known("future/kind.json", tag.KeyID(pub)) || known("allowlists/"+strings.Repeat("0", 12)+".al", tag.KeyID(pub)) {
		t.Fatal("known accepts another key's allow-list or a file of an unknown kind")
	}
	if _, res := pullInto(t, dir, pub); res[0].Err != nil || res[0].AllowSeq != 1 {
		t.Fatalf("a registry with files of unknown kinds does not pull: %+v", res[0])
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
