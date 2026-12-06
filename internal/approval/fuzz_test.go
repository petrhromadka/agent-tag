package approval_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

var (
	fuzzNow = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	fuzzTag = "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"
)

func fuzzKey(first byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = first + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func trustOf(f testing.TB, keys ...ed25519.PrivateKey) tag.TrustSet {
	f.Helper()
	set := tag.TrustSet{}
	for _, k := range keys {
		if err := set.Add(k.Public().(ed25519.PublicKey)); err != nil {
			f.Fatal(err)
		}
	}
	return set
}

func fuzzDigest() string {
	return approval.CallDigest(fuzzTag, approval.CallFacts{Tool: "Bash", ArgsSHA256: strings.Repeat("a", 64)})
}

func fuzzRequest() approval.Request {
	d := fuzzDigest()
	return approval.Request{ID: tag.RequestID(d), Digest: d, Surface: approval.SurfaceHook, Tag: fuzzTag, Tool: "Bash", Detail: "git push", Rule: "git-push"}
}

// sign makes an approval of the request by key valid from iat to exp.
func sign(f testing.TB, key ed25519.PrivateKey, r approval.Request, iat, exp time.Time, once bool, id string) string {
	f.Helper()
	tok, err := tag.SignApproval(key, tag.Approval{ID: id, Request: r.ID, Digest: r.Digest, Subject: r.Tag, Once: once, IssuedAt: iat.Unix(), ExpiresAt: exp.Unix()})
	if err != nil {
		f.Fatal(err)
	}
	return tok
}

// snapshot lists every file under dir with the hash of its content.
func snapshot(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			out = append(out, rel+"/")
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		out = append(out, rel+" "+hex.EncodeToString(sum[:]))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// FuzzRequestFile: for any request file and any stored grant, Read, Find and
// Scan never panic and write nothing (the directory is the same before and
// after); a request Read accepts has an id and a digest of the documented
// shape that belong together; and a request is "approved" only when the grant
// is an approval signed by a trusted approver key for that request's digest
// and tag, inside its window, so that with no trusted key, or another one,
// nothing is approved whatever the grant says. The seeds are a request the
// hook wrote, a grant for it, the grant of another request, an expired grant
// and a once-approval already used.
func FuzzRequestFile(f *testing.F) {
	approver, stranger := fuzzKey(0x10), fuzzKey(0x90)
	trusted, others := trustOf(f, approver), trustOf(f, fuzzKey(0xe0))
	r := fuzzRequest()
	seedDir := filepath.Join(f.TempDir(), "approvals")
	if _, err := approval.Put(seedDir, r, fuzzNow); err != nil {
		f.Fatal(err)
	}
	reqFile, err := os.ReadFile(filepath.Join(seedDir, "requests", r.ID+".json"))
	if err != nil {
		f.Fatal(err)
	}
	valid := sign(f, approver, r, fuzzNow.Add(-time.Minute), fuzzNow.Add(10*time.Minute), false, "apv_0000000000000001")
	otherDigest := approval.RouteDigest(fuzzTag, "other")
	other := approval.Request{ID: tag.RequestID(otherDigest), Digest: otherDigest}
	f.Add(reqFile, []byte(valid+"\n"), false)
	f.Add(reqFile, []byte(sign(f, approver, other, fuzzNow.Add(-time.Minute), fuzzNow.Add(time.Hour), false, "apv_0000000000000002")), false)
	f.Add(reqFile, []byte(sign(f, approver, r, fuzzNow.Add(-time.Hour), fuzzNow.Add(-time.Minute), false, "apv_0000000000000003")), false)
	f.Add(reqFile, []byte(sign(f, approver, r, fuzzNow.Add(-time.Minute), fuzzNow.Add(time.Hour), true, "apv_0000000000000004")), true)
	f.Add(reqFile, []byte(sign(f, stranger, r, fuzzNow.Add(-time.Minute), fuzzNow.Add(time.Hour), false, "apv_0000000000000005")), false)
	f.Add(reqFile, []byte(nil), false)
	f.Add([]byte(`{"v":1,"id":"apr_../../x"}`), []byte(valid), false)
	f.Add([]byte(`{}`), []byte(`{}`), false)
	f.Add([]byte(`[]`), []byte(``), false)
	f.Fuzz(func(t *testing.T, reqData, grantData []byte, used bool) {
		if len(reqData)+len(grantData) > 1<<20 {
			t.Skip("an input of a megabyte is not what a mutation of the seeds is for")
		}
		dir := filepath.Join(t.TempDir(), "approvals")
		reqPath := filepath.Join(dir, "requests", "apr_0123456789abcdef.json")
		writeFile(t, reqPath, reqData)
		req, rerr := approval.Read(reqPath)
		if rerr == nil {
			if !tag.RequestIDPattern.MatchString(req.ID) || len(req.Digest) != 64 || req.ID != tag.RequestID(req.Digest) || req.Rule == "" {
				t.Fatalf("Read accepted %+v", req)
			}
			if req.Validate() != nil {
				t.Fatalf("a request Read accepted does not validate: %v", req.Validate())
			}
			if req.Surface != approval.SurfaceHook && req.Surface != approval.SurfaceGateway {
				t.Fatalf("surface %q", req.Surface)
			}
			if err := os.Rename(reqPath, filepath.Join(dir, "requests", req.ID+".json")); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, "grants", req.ID+".jws"), grantData)
			if used {
				if a, err := tag.ParseApproval(strings.TrimSpace(string(grantData)), trusted); err == nil {
					writeFile(t, filepath.Join(dir, "used", a.ID), nil)
				}
			}
			if got, err := approval.Find(dir, req.ID); err != nil || got.ID != req.ID {
				t.Fatalf("Find of the id of a request in the directory: %+v, %v", got, err)
			}
		}
		before := snapshot(t, dir)
		for name, approvers := range map[string]tag.TrustSet{"trusted": trusted, "other key": others, "no key": nil, "empty": {}} {
			entries, err := approval.Scan(dir, fuzzNow, approvers)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if after := snapshot(t, dir); strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Fatalf("Scan wrote to the directory:\nbefore %v\nafter  %v", before, after)
			}
			for _, e := range entries {
				if e.State != approval.Approved {
					if e.Approval != nil {
						t.Fatalf("a pending request has an approval: %+v", e)
					}
					continue
				}
				if name != "trusted" {
					t.Fatalf("a request is approved with %s: %+v", name, e)
				}
				if rerr != nil || e.Request.ID != req.ID {
					t.Fatalf("an approved request that is not the request file: %+v", e.Request)
				}
				a, err := approval.Verify(string(grantData), req.Digest, req.Tag, trusted, fuzzNow)
				if err != nil || e.Approval == nil || e.Approval.ID != a.ID {
					t.Fatalf("approved, and the grant does not verify for the request: %v", err)
				}
				if e.Approval.Digest != req.Digest || e.Approval.Request != req.ID {
					t.Fatalf("approved with an approval for another request: %+v", e.Approval)
				}
				if used && e.Approval.Once {
					t.Fatalf("a once-approval that was used is approved again: %+v", e.Approval)
				}
			}
		}
	})
}

// FuzzApprovalToken: for any token, digest and subject, Verify, Install and
// Lookup never panic; with no trusted key, or a key that did not sign, none of
// them returns an approval and Install writes nothing; with the signing key,
// what they return is an approval signed by it, for the digest and subject
// asked, inside its window; Install writes one grant, in the grants directory
// and under the id of its request, and Lookup writes at most one marker, in the
// used directory, and a once-approval is good for one Lookup only. The seeds
// are approvals for one use and for repeated use, expired, for another digest,
// for another tag and signed by another key.
func FuzzApprovalToken(f *testing.F) {
	approver, stranger := fuzzKey(0x10), fuzzKey(0x90)
	trusted, others := trustOf(f, approver), trustOf(f, fuzzKey(0xe0))
	r := fuzzRequest()
	for i, c := range []struct {
		key      ed25519.PrivateKey
		from, to time.Time
		once     bool
	}{
		{approver, fuzzNow.Add(-time.Minute), fuzzNow.Add(10 * time.Minute), true},
		{approver, fuzzNow.Add(-time.Minute), fuzzNow.Add(10 * time.Minute), false},
		{approver, fuzzNow.Add(-time.Hour), fuzzNow.Add(-time.Minute), false},
		{approver, fuzzNow.Add(time.Minute), fuzzNow.Add(time.Hour), false},
		{stranger, fuzzNow.Add(-time.Minute), fuzzNow.Add(time.Hour), true},
	} {
		tok := sign(f, approver, r, c.from, c.to, c.once, "apv_00000000000000"+string(rune('a'+i))+"0")
		if c.key.Equal(stranger) {
			tok = sign(f, stranger, r, c.from, c.to, c.once, "apv_0000000000000005")
		}
		f.Add(tok, r.Digest, fuzzTag)
		f.Add(" "+tok+"\n", r.Digest, "")
	}
	good := sign(f, approver, r, fuzzNow.Add(-time.Minute), fuzzNow.Add(time.Hour), false, "apv_00000000000000aa")
	f.Add(good, strings.Repeat("0", 64), fuzzTag)
	f.Add(good, r.Digest, "agt2_other_0000")
	f.Add(good[:len(good)-1], r.Digest, fuzzTag)
	f.Add("", "", "")
	f.Add("a.b.c", "short", "x")
	f.Fuzz(func(t *testing.T, token, digest, subject string) {
		if len(token)+len(digest)+len(subject) > 1<<20 {
			t.Skip("an input of a megabyte is not what a mutation of the seeds is for")
		}
		dir := filepath.Join(t.TempDir(), "approvals")
		_ = os.MkdirAll(dir, 0o700)
		before := snapshot(t, dir)
		// Lookup is given the digest of a call, which the hook and the gateway
		// compute (64 hex digits); it names the grant file by its first 16.
		lookupable := token != "" || len(digest) == 64
		for name, approvers := range map[string]tag.TrustSet{"other key": others, "no key": nil, "empty": {}} {
			if a, err := approval.Verify(token, digest, subject, approvers, fuzzNow); err == nil {
				t.Fatalf("Verify with %s returned %+v", name, a)
			}
			if a, err := approval.Install(dir, token, approvers, fuzzNow); err == nil {
				t.Fatalf("Install with %s returned %+v", name, a)
			}
			if lookupable {
				if a, err := approval.Lookup(dir, token, digest, subject, approvers, fuzzNow); err == nil {
					t.Fatalf("Lookup with %s returned %+v", name, a)
				}
			}
		}
		if after := snapshot(t, dir); strings.Join(after, "\n") != strings.Join(before, "\n") {
			t.Fatalf("a refused approval wrote to the directory:\nbefore %v\nafter  %v", before, after)
		}

		a, verr := approval.Verify(token, digest, subject, trusted, fuzzNow)
		if verr == nil {
			switch {
			case a.Digest != digest || (a.Subject != "" && a.Subject != subject):
				t.Fatalf("Verify accepted an approval for another request: %+v", a)
			case fuzzNow.Add(5*time.Minute).Unix() < a.IssuedAt || fuzzNow.Unix() >= a.ExpiresAt: // five minutes of clock skew are allowed
				t.Fatalf("Verify accepted an approval outside its window: %+v", a)
			case !tag.ApprovalIDPattern.MatchString(a.ID) || !tag.RequestIDPattern.MatchString(a.Request):
				t.Fatalf("Verify accepted an approval with ids %q %q", a.ID, a.Request)
			case !tag.IsApproval(strings.TrimSpace(token)):
				t.Fatalf("Verify accepted something that is not an approval: %q", token)
			}
		}

		installed, ierr := approval.Install(dir, token, trusted, fuzzNow)
		var files []string
		for _, e := range snapshot(t, dir) {
			if !strings.HasSuffix(e, "/") {
				files = append(files, e)
			}
		}
		if ierr != nil {
			if installed == nil && len(files) != 0 {
				t.Fatalf("Install failed and wrote %v", files)
			}
			return
		}
		if len(files) != 1 || !strings.HasPrefix(files[0], "grants"+string(filepath.Separator)+installed.Request+".jws ") {
			t.Fatalf("Install wrote %v for the request %s", files, installed.Request)
		}
		if !tag.RequestIDPattern.MatchString(installed.Request) {
			t.Fatalf("Install stored a grant under %q", installed.Request)
		}

		if !lookupable {
			return
		}
		first, err := approval.Lookup(dir, token, digest, subject, trusted, fuzzNow)
		if err != nil {
			if verr == nil && !errors.Is(err, approval.ErrUsed) && !first.Once {
				t.Fatalf("Verify accepted the approval and Lookup refused it: %v", err)
			}
			return
		}
		if first.Digest != digest {
			t.Fatalf("Lookup returned an approval for another digest: %+v", first)
		}
		if first.Once {
			if _, err := approval.Lookup(dir, token, digest, subject, trusted, fuzzNow); !errors.Is(err, approval.ErrUsed) {
				t.Fatalf("a once-approval was good twice: %v", err)
			}
			if !approval.IsUsed(dir, first.ID) {
				t.Fatalf("a once-approval that was taken is not marked used")
			}
		}
		for _, e := range snapshot(t, dir) {
			if !strings.HasSuffix(e, "/") && !strings.HasPrefix(e, "grants"+string(filepath.Separator)) && !strings.HasPrefix(e, "used"+string(filepath.Separator)+first.ID) {
				t.Fatalf("Lookup wrote %s", e)
			}
		}
	})
}
