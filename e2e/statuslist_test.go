package e2e

import (
	"encoding/json"
	"math/bits"
	"path/filepath"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// readStatusList parses the status list file the owner wrote with
// --status-out and returns the list.
func readStatusList(t *testing.T, path string) *statuslist.Token {
	t.Helper()
	l, err := statuslist.Parse(string(readFile(t, path)))
	if err != nil {
		t.Fatalf("%s is not a status list: %v", path, err)
	}
	return l
}

// diffBits counts the entries of two lists of the same size that differ.
func diffBits(t *testing.T, a, b *statuslist.Token) (n int, at int64) {
	t.Helper()
	x, y := a.List().Bytes(), b.List().Bytes()
	if len(x) != len(y) {
		t.Fatalf("the lists have %d and %d bytes", len(x), len(y))
	}
	for i := range x {
		if d := x[i] ^ y[i]; d != 0 {
			n += bits.OnesCount8(d)
			at = int64(i*8 + bits.TrailingZeros8(d))
		}
	}
	return n, at
}

func exportChecks(t *testing.T, e *env, args ...string) map[string]string {
	t.Helper()
	out, _, _ := e.do(append([]string{"export", "verify", "--json"}, args...)...)
	var res struct {
		Checks []struct{ Name, State, Detail string }
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("export verify --json: %v\n%s", err, out)
	}
	states := map[string]string{}
	for _, c := range res.Checks {
		states[c.Name] = c.State + ": " + c.Detail
	}
	return states
}

// A tag carries a status claim; revoking it flips exactly one bit of the
// owner's status list; a verifier that holds only that list (no revocation
// list, no registry) refuses the tag as revoked, for verify and run alike;
// and the passport made from the tag follows.
func TestStatusListRevocation(t *testing.T) {
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	kid := owner.keygen()
	id, token := owner.issue("--ttl", "1h")
	other := newEnv(t, bin)
	other.mustDo("trust", filepath.Join(owner.home, "keys", kid[:12]+".pub"))
	dir := t.TempDir()
	tagFile := filepath.Join(dir, "tag.tag")
	writeFile(t, tagFile, token+"\n")

	// issue wrote a status claim: an entry of the owner's list.
	var v struct {
		Tag struct {
			Status *statuslist.Ref `json:"status"`
		} `json:"tag"`
	}
	if err := json.Unmarshal([]byte(owner.mustDo("verify", "--json", id)), &v); err != nil || v.Tag.Status == nil {
		t.Fatalf("verify --json shows no status claim: %v", err)
	}
	if want := "urn:agent-tag:status-list:" + kid[:12]; v.Tag.Status.URI != want {
		t.Errorf("status uri %q, want %q", v.Tag.Status.URI, want)
	}
	mustContain(t, "verify", owner.mustDo("verify", id), "valid at entry")

	// A passport made from the tag points at the same entry.
	passFile := filepath.Join(dir, "passport.jwt")
	pass := owner.mustDo("export", "passport", id, "--issuer", "https://id.example.com", "--controller", "https://example.com",
		"--model", "examplevendor/model-2026-09", "--sign")
	writeFile(t, passFile, pass)
	before := filepath.Join(dir, "before.sl")
	owner.mustDo("revoke", "--refresh", "--status-out", before)
	if got := exportChecks(t, owner, passFile)["status"]; !strings.HasPrefix(got, "ok: valid at entry") {
		t.Errorf("passport status before the revocation: %s", got)
	}
	if got := exportChecks(t, other, passFile)["status"]; !strings.HasPrefix(got, "skip: this machine holds no list") {
		t.Errorf("passport status on a machine without the list: %s", got)
	}
	if got := exportChecks(t, other, passFile, "--status-list", before)["status"]; !strings.HasPrefix(got, "ok: valid at entry") {
		t.Errorf("passport status checked offline against a pulled list: %s", got)
	}

	// Revoking flips one bit.
	after := filepath.Join(dir, "after.sl")
	mustContain(t, "revoke", owner.mustDo("revoke", id, "--status-out", after), "revoked "+id, "status list seq")
	b, a := readStatusList(t, before), readStatusList(t, after)
	if n, at := diffBits(t, b, a); n != 1 || at != v.Tag.Status.Idx {
		t.Fatalf("revoking changed %d entries (last at %d); want exactly the entry %d of the tag", n, at, v.Tag.Status.Idx)
	}
	if a.Seq() != b.Seq()+1 {
		t.Errorf("status list seq %d after %d", a.Seq(), b.Seq())
	}

	// The other machine knows no revocation list: the tag is valid until it
	// holds the status list.
	mustContain(t, "verify without any list", other.mustDo("verify", tagFile), "valid")
	_, errs, code := other.do("verify", tagFile, "--revocations", after)
	if code != 1 || !strings.Contains(errs, "tag revoked") || !strings.Contains(errs, "the status list urn:agent-tag:status-list:"+kid[:12]+" says revoked") {
		t.Fatalf("verify with the status list: code %d, stderr %q", code, errs)
	}
	var res struct {
		Valid      bool   `json:"valid"`
		StatusList string `json:"status_list"`
	}
	out, _, _ := other.do("verify", "--json", tagFile, "--revocations", after)
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Valid || !strings.HasPrefix(res.StatusList, "revoked at entry") {
		t.Errorf("verify --json: %v %+v", err, res)
	}
	other.extra = []string{helperEnv + "=1", "E2E_OUT=" + filepath.Join(dir, "out.json")}
	if _, errs, code := other.do("run", "--tag", tagFile, "--revocations", after, "--", selfExe(t)); code != 125 || !strings.Contains(errs, "revoked") {
		t.Fatalf("run with the status list: code %d, stderr %q", code, errs)
	}
	if exists(filepath.Join(dir, "out.json")) {
		t.Fatal("the agent started under a revoked tag")
	}
	if got := exportChecks(t, other, passFile, "--status-list", after)["status"]; !strings.HasPrefix(got, "fail: the status list says revoked at entry") {
		t.Errorf("passport status after the revocation: %s", got)
	}

	// A list of an older seq than one seen here is refused: it would
	// un-revoke the tag.
	if _, errs, code := other.do("verify", tagFile, "--revocations", after); code != 1 {
		t.Fatalf("the newer list is accepted first: %d %s", code, errs)
	}
	if _, errs, code := other.do("verify", tagFile, "--revocations", before); code != 1 || !strings.Contains(errs, "rollback") {
		t.Errorf("an older status list than one seen: code %d, stderr %q", code, errs)
	}
}

// Tags issued before v44, and tags issued with --no-status, have no status
// claim; the revocation list is the only way to revoke them and still works.
func TestStatusListOptOut(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	id, _ := e.issue("--no-status", "--ttl", "1h")
	if strings.Contains(e.mustDo("verify", "--json", id), `"status"`) {
		t.Error("--no-status still wrote a status claim")
	}
	mustContain(t, "revoke", e.mustDo("revoke", id), "revoked "+id)
	if _, errs, code := e.do("verify", id); code != 1 || !strings.Contains(errs, "tag revoked") {
		t.Errorf("verify after revoke: %d %s", code, errs)
	}
	if _, errs, code := e.do("issue", "--owner", "o", "--agent", "a", "--no-status", "--status-uri", "urn:x:y"); code == 0 {
		t.Errorf("--no-status with --status-uri was accepted: %s", errs)
	}
}

// A key keeps one list: the URI is chosen with the first tag.
func TestStatusListURI(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	_, errs, code := e.do("issue", "--owner", "o", "--agent", "a", "--status-uri", "https://example.com/agent-tag/status/1")
	if code != 0 {
		t.Fatalf("issue --status-uri: %d %s", code, errs)
	}
	if _, errs, code := e.do("issue", "--owner", "o", "--agent", "b", "--status-uri", "https://example.com/other"); code == 0 || !strings.Contains(errs, "already has the status list") {
		t.Errorf("a second list for the key: code %d, %s", code, errs)
	}
	id, _ := e.issue()
	mustContain(t, "verify", e.mustDo("verify", id), "https://example.com/agent-tag/status/1")
	fresh := newEnv(t, bin)
	fresh.keygen()
	if _, errs, code := fresh.do("issue", "--owner", "o", "--agent", "c", "--status-uri", "not a uri"); code == 0 || !strings.Contains(errs, "status uri") {
		t.Errorf("a bad uri: code %d, %s", code, errs)
	}
}

// Registries carry the status list: publish writes it next to the revocation
// list, pull checks it, and a revocation that reached the registry reaches
// the verifier through the list too. A registry from before the revocation
// is refused as a rollback.
func TestStatusListInRegistry(t *testing.T) {
	bin := buildBinary(t)
	f := newRegFixture(t, bin)
	defer f.Close()
	if !exists(filepath.Join(f.dir, "statuslists", f.kid[:12]+".sl")) {
		t.Fatalf("publish wrote no status list to %s", f.dir)
	}
	u, _ := f.newUser(t)
	if out := u.mustDo("pull", f.URL); !strings.Contains(out, "status list seq 1") {
		t.Fatalf("pull: %s", out)
	}
	mustContain(t, "verify", u.mustDo("verify", f.id), "valid at entry")

	stale := t.TempDir()
	copyTree(t, f.dir, stale)
	f.owner.mustDo("revoke", f.id)
	f.owner.mustDo("publish", "--to", f.dir)
	u.mustDo("pull", f.URL)
	if _, errs, code := u.do("verify", f.id); code != 1 || !strings.Contains(errs, "tag revoked") {
		t.Fatalf("verify after pulling the revocation: %d %s", code, errs)
	}
	srv := serveDir(t, stale)
	defer srv.Close()
	if _, errs, code := u.do("pull", srv.URL); code == 0 || !strings.Contains(errs, "rollback") {
		t.Errorf("pulling the registry from before the revocation: code %d, %s", code, errs)
	}

	// The status list is a file the index lists, which verifiers that do not
	// know it skip (spec section 10.2): the tag file next to it is as before.
	token := strings.TrimSpace(string(readFile(t, filepath.Join(f.dir, "tags", f.id+".tag"))))
	parsed, err := tag.Parse(token)
	if err != nil || parsed.StatusRef() == nil {
		t.Fatalf("the published tag has no status claim: %v", err)
	}
}

// The gateway refuses a launch proof of a tag whose status list entry says
// revoked, on a host that holds no revocation list, and answers with the
// same reason as for a revocation list.
func TestGatewayStatusList(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	owner := f.ownerKey()
	list := filepath.Join(t.TempDir(), "status.sl")
	f.e.mustDo("revoke", f.id, "--status-out", list)

	host := newEnv(t, bin)
	host.mustDo("trust", filepath.Join(f.e.home, "keys", f.kid[:12]+".pub"))
	target := func(gw *gwProc) string { return gw.url + "/anthropic/v1/messages" }
	proof := func() craft { return craft{signer: owner, cert: f.validCert("")} }

	// The host has nothing that says the tag is revoked: control.
	gw := startGateway(t, host, f.up.srv.URL, "require")
	if status, _, body := post(t, f.request(proof(), target(gw))); status != 200 {
		t.Fatalf("control, a host without any list: %d %s", status, body)
	}

	// With the status list the same proof is refused as revoked.
	gw = startGateway(t, host, f.up.srv.URL, "require", "--revocations", list)
	status, _, body := post(t, f.request(proof(), target(gw)))
	if status != 403 || errorCode(t, body) != "agent_tag_revoked" {
		t.Fatalf("with the status list: %d %s", status, body)
	}
	recs := gw.wait(1)
	if recs[0].Reason != "revoked" || recs[0].Decision != "rejected" {
		t.Errorf("log record %+v", recs[0])
	}
}
