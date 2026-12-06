package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// dirServer serves a directory over HTTP from the test process. Switch makes it
// serve another directory, which is how a stale mirror or a rolled-back
// server is simulated.
type dirServer struct {
	URL string
	srv *httptest.Server
	mu  sync.Mutex
	h   http.Handler
}

func serveDir(t *testing.T, dir string) *dirServer {
	t.Helper()
	d := &dirServer{h: http.FileServer(http.Dir(dir))}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		h := d.h
		d.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	d.URL = d.srv.URL
	return d
}

func (d *dirServer) Switch(dir string) {
	d.mu.Lock()
	d.h = http.FileServer(http.Dir(dir))
	d.mu.Unlock()
}

func (d *dirServer) Close() { d.srv.Close() }

// regFixture is an owner with one exe-bound tag and a registry published to
// <root>/reg and served over HTTP at URL (a registry directory URL, no
// trailing slash).
type regFixture struct {
	bin   string
	owner *env
	kid   string
	id    string
	root  string
	dir   string
	srv   *dirServer
	URL   string
}

func newRegFixture(t *testing.T, bin string, publishArgs ...string) *regFixture {
	t.Helper()
	f := &regFixture{bin: bin, owner: newEnv(t, bin), root: t.TempDir()}
	f.kid = f.owner.keygen()
	f.id = f.issueBound()
	f.dir = filepath.Join(f.root, "reg")
	f.owner.mustDo(append([]string{"publish", "--to", f.dir}, publishArgs...)...)
	f.srv = serveDir(t, f.root)
	f.URL = f.srv.URL + "/reg"
	return f
}

func (f *regFixture) Close() { f.srv.Close() }

// issueBound issues a tag bound to the test binary, so publishing it does not warn.
func (f *regFixture) issueBound() string {
	f.owner.t.Helper()
	id, _ := f.owner.issue("--exe-file", selfExe(f.owner.t), "--ttl", "1h")
	return id
}

func (f *regFixture) pubFile() string {
	return filepath.Join(f.owner.home, "keys", f.kid[:12]+".pub")
}

// newUser returns a fresh home that trusts the owner key and runs agents as
// the test helper writing to the returned file.
func (f *regFixture) newUser(t *testing.T) (*env, string) {
	t.Helper()
	u := newEnv(t, f.bin)
	out := filepath.Join(t.TempDir(), "out.json")
	u.extra = []string{helperEnv + "=1", "E2E_OUT=" + out}
	u.mustDo("trust", f.pubFile())
	return u, out
}

func (f *regFixture) cache(u *env) string {
	return filepath.Join(u.home, "registries", "index-"+f.kid+".json")
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// flipByte changes one character of a file in place, keeping its size.
func flipByte(t *testing.T, path string, at int) {
	t.Helper()
	data := readFile(t, path)
	if data[at] == 'A' {
		data[at] = 'B'
	} else {
		data[at] = 'A'
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustContain(t *testing.T, what, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("%s lacks %q:\n%s", what, w, got)
		}
	}
}

// A user pulls an owner's registry over HTTP and then verifies, lists and
// runs the tag without ever having the token locally. The owner key is not
// trusted until the user trusts it, and publish warns about unbound tags.
func TestRegistryPublishPull(t *testing.T) {
	bin := buildBinary(t)
	f := newRegFixture(t, bin)
	defer f.Close()

	// Publishing only a bound tag has nothing to warn about; an unbound tag does.
	unbound, _ := f.owner.issue("--ttl", "1h")
	_, errs, code := f.owner.do("publish", "--to", f.dir)
	if code != 0 {
		t.Fatalf("publish: code %d, stderr %q", code, errs)
	}
	mustContain(t, "publish stderr", errs, unbound, "no user or executable binding")
	if strings.Contains(errs, f.id) {
		t.Errorf("publish warns about the bound tag %s:\n%s", f.id, errs)
	}

	u := newEnv(t, bin)
	agentOut := filepath.Join(t.TempDir(), "out.json")
	u.extra = []string{helperEnv + "=1", "E2E_OUT=" + agentOut}

	// The owner key is not trusted yet.
	if _, errs, code := u.do("pull", f.URL); code != 1 || !strings.Contains(errs, "not trusted") {
		t.Fatalf("pull before trust: code %d, stderr %q", code, errs)
	}
	if exists(f.cache(u)) {
		t.Fatal("an untrusted registry was cached")
	}

	// Fetch the owner key the way a user would: from the registry itself.
	resp, err := http.Get(f.URL + "/keys/" + f.kid[:12] + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("fetch key: %v, status %d", err, resp.StatusCode)
	}
	pubFile := filepath.Join(t.TempDir(), "owner.pub")
	writeFile(t, pubFile, string(pub))
	u.mustDo("trust", pubFile)

	out, errs, code := u.do("pull", f.URL)
	if code != 0 {
		t.Fatalf("pull: code %d, stdout %q, stderr %q", code, out, errs)
	}
	mustContain(t, "pull stdout", out, "registry of key "+f.kid[:12], "2 tags")
	mustContain(t, "pull stderr", errs, "plain HTTP")

	// The token never reached this home.
	if tags, _ := filepath.Glob(filepath.Join(u.home, "tags", "*")); len(tags) != 0 {
		t.Fatalf("pull copied tags into the store: %v", tags)
	}
	if exists(filepath.Join(u.home, "tags", f.id+".tag")) {
		t.Fatal("the tag is in the second home's store")
	}

	mustContain(t, "verify", u.mustDo("verify", f.id), "valid", f.id, "from:     registry "+f.URL)
	var res struct {
		Valid    bool   `json:"valid"`
		Registry string `json:"registry"`
	}
	if err := json.Unmarshal([]byte(u.mustDo("verify", "--json", f.id)), &res); err != nil || !res.Valid || res.Registry != f.URL {
		t.Fatalf("verify --json: %v %+v, want registry %q", err, res, f.URL)
	}

	u.mustDo("run", "--tag", f.id, "--", selfExe(t))
	if !exists(agentOut) {
		t.Fatal("the agent did not start from a registry tag")
	}

	var rows []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Source string `json:"source"`
	}
	if err := json.Unmarshal([]byte(u.mustDo("list", "--tags", "--json")), &rows); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		if r.ID == f.id {
			found = true
			if r.Source != f.URL || r.Status != "valid" {
				t.Errorf("list --tags row: %+v, want source %q, status valid", r, f.URL)
			}
		}
	}
	if !found {
		t.Fatalf("list --tags does not list %s: %+v", f.id, rows)
	}
}

// Lab step 5: an owner revokes a tag and re-publishes. A machine that has not
// pulled still runs the agent (the documented limit); after `pull` without
// arguments, which remembers the source, the launch is refused and logged.
func TestRegistryRevocationReachesOtherHomes(t *testing.T) {
	bin := buildBinary(t)
	f := newRegFixture(t, bin)
	defer f.Close()
	u, agentOut := f.newUser(t)
	u.mustDo("pull", f.URL)
	u.mustDo("run", "--tag", f.id, "--", selfExe(t))
	if !exists(agentOut) {
		t.Fatal("the agent did not start before the revocation")
	}

	f.owner.mustDo("revoke", f.id, "--reason", "e2e")
	f.owner.mustDo("publish", "--to", f.dir)

	// Not pulled yet: the old data still applies.
	if err := os.Remove(agentOut); err != nil {
		t.Fatal(err)
	}
	u.mustDo("run", "--tag", f.id, "--", selfExe(t))
	if !exists(agentOut) {
		t.Fatal("the agent did not start on a machine that has not pulled the revocation")
	}

	if err := os.Remove(agentOut); err != nil {
		t.Fatal(err)
	}
	out, errs, code := u.do("pull")
	if code != 0 || !strings.Contains(out, f.URL) || !strings.Contains(out, "revocation list seq 1") {
		t.Fatalf("pull without arguments: code %d, stdout %q, stderr %q", code, out, errs)
	}
	_, errs, code = u.do("run", "--tag", f.id, "--", selfExe(t))
	if code != 125 || !strings.Contains(errs, "revoked") {
		t.Fatalf("run after pulling the revocation: code %d, stderr %q", code, errs)
	}
	if exists(agentOut) {
		t.Fatal("the agent started despite the pulled revocation")
	}
	if r := u.refusedFor(f.id); len(r) != 1 || !strings.Contains(r[0].Reason, "revoked") {
		t.Fatalf("refused launch records: %+v", r)
	}
	if _, errs, code := u.do("verify", f.id); code != 1 || !strings.Contains(errs, "revoked") {
		t.Fatalf("verify after pulling the revocation: code %d, stderr %q", code, errs)
	}

	// The owner publishes from a second machine whose store has the key but
	// neither the tag nor the revocation list: the registry keeps both, and
	// the second machine's store takes over the newer list.
	second := newEnv(t, bin)
	keyFile := filepath.Join(f.owner.home, "keys", f.kid[:12]+".key")
	writeFile(t, filepath.Join(second.home, "keys", f.kid[:12]+".key"), string(readFile(t, keyFile)))
	_, errs, code = second.do("publish", "--to", f.dir)
	if code != 0 || !strings.Contains(errs, "revocation list seq 1") {
		t.Fatalf("publish from a second store: code %d, stderr %q", code, errs)
	}
	newUser := newEnv(t, bin)
	newUser.extra = u.extra
	newUser.mustDo("trust", f.pubFile())
	if out := newUser.mustDo("pull", f.URL); !strings.Contains(out, "revocation list seq 1") || !strings.Contains(out, "1 tags") {
		t.Fatalf("pull after publishing from a second store: %s", out)
	}
	if _, errs, code := newUser.do("run", "--tag", f.id, "--", selfExe(t)); code != 125 || !strings.Contains(errs, "revoked") {
		t.Fatalf("a revoked tag runs after a publication from a second store: code %d, stderr %q", code, errs)
	}
	if exists(agentOut) {
		t.Fatal("the agent started under a revoked tag")
	}
}

// A store whose path contains glob characters must still find its keys and
// revocation lists (they were silently ignored when the directories were
// globbed), so a revoked tag stays revoked.
func TestStorePathWithGlobCharacters(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.home = filepath.Join(t.TempDir(), "home[1]")
	e.keygen()
	id, _ := e.issue("--ttl", "1h")
	e.mustDo("verify", id)
	e.mustDo("revoke", id)
	if _, errs, code := e.do("verify", id); code != 1 || !strings.Contains(errs, "revoked") {
		t.Fatalf("verify of a revoked tag in %s: code %d, stderr %q", e.home, code, errs)
	}
}

// pull refuses tampered, rolled-back, expired and inconsistent registries and
// leaves the previously cached data (and its behaviour) untouched.
func TestRegistryRejects(t *testing.T) {
	bin := buildBinary(t)

	// rejected checks that pull fails with the message and changes nothing.
	rejected := func(t *testing.T, f *regFixture, u *env, wantErr ...string) {
		t.Helper()
		before := readFile(t, f.cache(u))
		_, errs, code := u.do("pull", f.URL)
		if code != 1 {
			t.Fatalf("pull: code %d, stderr %q, want 1", code, errs)
		}
		mustContain(t, "pull stderr", errs, wantErr...)
		if after := readFile(t, f.cache(u)); !bytes.Equal(before, after) {
			t.Error("the cache file changed after a rejected pull")
		}
	}

	t.Run("tampered index", func(t *testing.T) {
		f := newRegFixture(t, bin)
		defer f.Close()
		u, _ := f.newUser(t)
		u.mustDo("pull", f.URL)
		f.owner.mustDo("publish", "--to", f.dir)
		flipByte(t, filepath.Join(f.dir, "index.jws"), len(readFile(t, filepath.Join(f.dir, "index.jws")))-10)
		rejected(t, f, u, "signature")
		u.mustDo("verify", f.id)
	})

	t.Run("lower seq", func(t *testing.T) {
		f := newRegFixture(t, bin)
		defer f.Close()
		// Keep the seq 1 registry, publish seq 2, pull it, then serve seq 1 again.
		oldRoot := t.TempDir()
		copyTree(t, f.dir, filepath.Join(oldRoot, "reg"))
		f.owner.mustDo("publish", "--to", f.dir)
		u, _ := f.newUser(t)
		u.mustDo("pull", f.URL)
		f.srv.Switch(oldRoot)
		rejected(t, f, u, "older")
		u.mustDo("verify", f.id)
	})

	t.Run("expired index", func(t *testing.T) {
		f := newRegFixture(t, bin, "--ttl", "2s", "--next-update", "1s")
		defer f.Close()
		u, _ := f.newUser(t)
		// The first pull has to happen within the 2s the index lives. When a
		// loaded runner is slower than that, publish again and retry: that is
		// no verdict on pull, only on the runner.
		var published time.Time
		for attempt := 0; ; attempt++ {
			f.owner.mustDo("publish", "--to", f.dir, "--ttl", "2s", "--next-update", "1s")
			published = time.Now()
			_, errs, code := u.do("pull", f.URL)
			if code == 0 {
				break
			}
			if attempt == 4 || !strings.Contains(errs, "expired") || time.Since(published) < time.Second {
				t.Fatalf("the first pull: code %d, stderr %q", code, errs)
			}
		}
		if wait := 2500*time.Millisecond - time.Since(published); wait > 0 {
			time.Sleep(wait)
		}
		rejected(t, f, u, "expired")
	})

	t.Run("tampered tag file", func(t *testing.T) {
		f := newRegFixture(t, bin)
		defer f.Close()
		u, _ := f.newUser(t)
		u.mustDo("pull", f.URL)
		second := f.issueBound()
		f.owner.mustDo("publish", "--to", f.dir)
		flipByte(t, filepath.Join(f.dir, "tags", second+".tag"), 20)
		rejected(t, f, u, "SHA-256")
		u.mustDo("verify", f.id)
		if _, errs, code := u.do("verify", second); code != 1 || (!strings.Contains(errs, "not in") && !strings.Contains(errs, "not found")) {
			t.Errorf("the tampered tag %s is usable: code %d, stderr %q", second, code, errs)
		}
	})
}

// walkJSON reports whether any object below v has a "d" member.
func walkJSON(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x["d"]; ok {
			return true
		}
		for _, e := range x {
			if walkJSON(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if walkJSON(e) {
				return true
			}
		}
	}
	return false
}

// Everything publish and bundle write is public: no private key text anywhere,
// and no JWK with a private "d" member.
func TestPublishHasNoPrivateKey(t *testing.T) {
	bin := buildBinary(t)
	f := newRegFixture(t, bin)
	defer f.Close()
	f.owner.mustDo("revoke", f.id, "--reason", "e2e") // so a revocation list is published too
	f.owner.mustDo("publish", "--to", f.dir)
	bundle := filepath.Join(f.root, "bundle.jws")
	f.owner.mustDo("bundle", "--owner", f.pubFile(), "--registry", f.URL, "--out", bundle)

	var files []string
	err := filepath.WalkDir(f.dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, bundle)
	var sawJWKS, sawRevocations bool
	for _, p := range files {
		data := readFile(t, p)
		if bytes.Contains(data, []byte("agent-tag-private-key")) {
			t.Errorf("%s contains private key material", p)
		}
		base := filepath.Base(p)
		sawRevocations = sawRevocations || strings.HasSuffix(base, ".rl")
		var docs []any
		switch {
		case base == "jwks.json":
			sawJWKS = true
			var v any
			if err := json.Unmarshal(data, &v); err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			docs = append(docs, v)
		case strings.HasSuffix(base, ".jws"):
			parts := strings.Split(strings.TrimSpace(string(data)), ".")
			if len(parts) != 3 {
				t.Fatalf("%s is not a compact JWS", p)
			}
			payload, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatalf("%s payload: %v", p, err)
			}
			var v any
			if err := json.Unmarshal(payload, &v); err != nil {
				t.Fatalf("%s payload: %v", p, err)
			}
			docs = append(docs, v)
		}
		for _, v := range docs {
			if walkJSON(v) {
				t.Errorf("%s has a JSON object with a \"d\" member", p)
			}
		}
	}
	if !sawJWKS || !sawRevocations || len(files) < 6 {
		t.Errorf("the published registry is missing files (jwks %v, revocations %v): %v", sawJWKS, sawRevocations, files)
	}
}

// An org signs one trust bundle; machines trust the org key only. One pull of
// the bundle brings the owner's registry too, and removing the owner from a
// newer bundle withdraws the trust. A bundle from an untrusted org key is refused.
func TestTrustBundle(t *testing.T) {
	bin := buildBinary(t)
	root := t.TempDir()
	owner, org := newEnv(t, bin), newEnv(t, bin)
	ownerKid, orgKid := owner.keygen(), org.keygen()
	id, _ := owner.issue("--exe-file", selfExe(t), "--ttl", "1h")
	owner.mustDo("publish", "--to", filepath.Join(root, "platform"))
	ownerPub := filepath.Join(owner.home, "keys", ownerKid[:12]+".pub")
	orgPub := filepath.Join(org.home, "keys", orgKid[:12]+".pub")
	bundle := filepath.Join(root, "org", "bundle.jws")
	if err := os.MkdirAll(filepath.Dir(bundle), 0o755); err != nil {
		t.Fatal(err)
	}
	org.mustDo("bundle", "--owner", ownerPub, "--registry", "../platform/", "--name", "Example Corp", "--out", bundle)
	srv := serveDir(t, root)
	defer srv.Close()
	bundleURL := srv.URL + "/org/bundle.jws"

	u := newEnv(t, bin)
	if out := u.mustDo("trust", "--org", orgPub); !strings.Contains(out, orgKid[:12]) {
		t.Fatalf("trust --org output: %s", out)
	}
	out, errs, code := u.do("pull", bundleURL)
	if code != 0 {
		t.Fatalf("pull bundle: code %d, stdout %q, stderr %q", code, out, errs)
	}
	mustContain(t, "pull stdout", out, "trust bundle \"Example Corp\"", "registry of key "+ownerKid[:12], srv.URL+"/platform/")
	if exists(filepath.Join(u.home, "trusted", ownerKid[:12]+".pub")) {
		t.Fatal("the owner key was trusted directly")
	}
	mustContain(t, "verify", u.mustDo("verify", id), "valid", "trust bundle \"Example Corp\"")

	// A newer bundle without the owner withdraws the trust.
	org.mustDo("bundle", "--name", "Example Corp", "--out", bundle)
	if out := u.mustDo("pull", bundleURL); !strings.Contains(out, "seq 2") {
		t.Fatalf("pull of the second bundle: %s", out)
	}
	if _, errs, code := u.do("verify", id); code != 1 || !strings.Contains(errs, "not trusted") {
		t.Errorf("verify after the owner was removed: code %d, stderr %q", code, errs)
	}

	// A bundle signed by a key this home does not trust as an org key.
	stranger := newEnv(t, bin)
	stranger.keygen()
	strangerBundle := filepath.Join(root, "org", "stranger.jws")
	stranger.mustDo("bundle", "--owner", ownerPub, "--out", strangerBundle)
	if _, errs, code := u.do("pull", srv.URL+"/org/stranger.jws"); code != 1 || !strings.Contains(errs, "not a trusted org key") {
		t.Fatalf("pull of an untrusted bundle: code %d, stderr %q", code, errs)
	}
}

// With a machine policy, `pull` takes the registries from the policy, the
// policy's org keys make the owner trusted, a registry index vouches for "no
// revocations" while it is fresh, and `pull --machine` serves users that
// never pulled.
func TestMachinePolicyRegistries(t *testing.T) {
	policyDir := filepath.Join(t.TempDir(), "policy")
	bin := policyBinary(t, policyDir, true)
	root := t.TempDir()
	owner, org := newEnv(t, bin), newEnv(t, bin)
	ownerKid, orgKid := owner.keygen(), org.keygen()
	id, _ := owner.issue("--exe-file", selfExe(t), "--ttl", "1h")
	platform := filepath.Join(root, "platform")
	owner.mustDo("publish", "--to", platform)
	bundle := filepath.Join(root, "org", "bundle.jws")
	if err := os.MkdirAll(filepath.Dir(bundle), 0o755); err != nil {
		t.Fatal(err)
	}
	org.mustDo("bundle", "--owner", filepath.Join(owner.home, "keys", ownerKid[:12]+".pub"), "--registry", "../platform/", "--name", "Example Corp", "--out", bundle)
	srv := serveDir(t, root)
	defer srv.Close()

	pol, err := json.Marshal(map[string]any{
		"v":                   1,
		"registries":          []string{srv.URL + "/org/bundle.jws"},
		"require_revocations": map[string]string{"max_age": "6s"},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(policyDir, "policy.json"), string(pol))
	writeFile(t, filepath.Join(policyDir, "org", "example.pub"), string(readFile(t, filepath.Join(org.home, "keys", orgKid[:12]+".pub"))))
	published := time.Now()

	newUser := func() (*env, string) {
		u := newEnv(t, bin)
		out := filepath.Join(t.TempDir(), "out.json")
		u.extra = []string{helperEnv + "=1", "E2E_OUT=" + out}
		return u, out
	}
	u, agentOut := newUser()

	// Nothing is trusted or cached yet.
	if _, errs, code := u.do("run", "--tag", id, "--", selfExe(t)); code != 125 {
		t.Fatalf("run before pull: code %d, stderr %q", code, errs)
	}
	out, errs, code := u.do("pull")
	if code != 0 {
		t.Fatalf("pull: code %d, stdout %q, stderr %q", code, out, errs)
	}
	mustContain(t, "pull stdout", out, "trust bundle", "registry of key "+ownerKid[:12])

	// No revocation list exists, and the owner never revoked anything: the
	// fresh index vouches for that. The index is fresh for 6s; when a loaded
	// runner takes longer between the publication and the run, publish and
	// pull again instead of failing on the runner.
	for attempt := 0; ; attempt++ {
		_, errs, code := u.do("run", "--tag", id, "--", selfExe(t))
		if code == 0 {
			break
		}
		if attempt == 4 || !strings.Contains(errs, "more than 6s ago") {
			t.Fatalf("run under the machine policy: code %d, stderr %q", code, errs)
		}
		owner.mustDo("publish", "--to", platform)
		published = time.Now()
		u.mustDo("pull")
	}
	if !exists(agentOut) {
		t.Fatal("the agent did not start under the machine policy")
	}
	mustContain(t, "verify", u.mustDo("verify", id), "machine policy "+policyDir, "trust bundle \"Example Corp\"")

	// Stale data fails closed; a new publication and pull fix it.
	if wait := 7*time.Second - time.Since(published); wait > 0 {
		time.Sleep(wait)
	}
	if err := os.Remove(agentOut); err != nil {
		t.Fatal(err)
	}
	if _, errs, code := u.do("run", "--tag", id, "--", selfExe(t)); code != 125 || !strings.Contains(errs, "more than 6s ago") {
		t.Fatalf("run with stale registry data: code %d, stderr %q", code, errs)
	}
	if exists(agentOut) {
		t.Fatal("the agent started with stale revocation data")
	}
	owner.mustDo("publish", "--to", platform)
	u.mustDo("pull")
	u.mustDo("run", "--tag", id, "--", selfExe(t))
	if !exists(agentOut) {
		t.Fatal("the agent did not start after the owner re-published")
	}

	// A machine-wide pull serves a user who never pulled. Publish again first
	// so the data is fresh for the whole sequence.
	owner.mustDo("publish", "--to", platform)
	if out, errs, code := u.do("pull", "--machine"); code != 0 {
		t.Fatalf("pull --machine: code %d, stdout %q, stderr %q", code, out, errs)
	}
	if files, _ := filepath.Glob(filepath.Join(policyDir, "registries", "index-*.json")); len(files) != 1 {
		t.Fatalf("machine cache: %v", files)
	}
	fresh, freshOut := newUser()
	mustContain(t, "verify", fresh.mustDo("verify", id), "valid", "machine policy "+policyDir)
	fresh.mustDo("run", "--tag", id, "--", selfExe(t))
	if !exists(freshOut) {
		t.Fatal("the agent did not start for a user served by the machine cache")
	}
	if exists(filepath.Join(fresh.home, "registries")) {
		t.Error("the new user's home got a registry cache")
	}
}
