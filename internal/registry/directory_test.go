package registry

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// The worked example of docs/spec.md section 15.6: the owner key with seed
// 0x00..0x1f, a device key with seed 0x60..0x7f.
const (
	vectorOwnerThumbprint  = "1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y"
	vectorDeviceThumbprint = "HlHgCcjrhbeyw80VMef51yPwhyRqjiwLdwSLRqo7hSI"
	vectorDelegation       = "agd_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef"
	vectorDirectory        = `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg","kid":"1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y","use":"sig","alg":"EdDSA","agent_tag_kid":"56475aa75463474c0285df5dbf2bcab7","agent_tag_role":"owner"},{"kty":"OKP","crv":"Ed25519","x":"F0VTtFbd38aQjsqxwQH-arIeK6oGF3lbfUOmNIKZP9U","kid":"HlHgCcjrhbeyw80VMef51yPwhyRqjiwLdwSLRqo7hSI","use":"sig","alg":"EdDSA","nbf":1800000000,"exp":1802592000,"agent_tag_kid":"68894d58f18f2c34d49eb2f4b110e042","agent_tag_role":"device","agent_tag_delegation":"agd_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef"}]}` + "\n"
	vectorDigest           = "sha-256=:VvfwZzaFRhqF7ByLEGV6K6AqZegN4bobaFUY9ICvEro=:"
	vectorSigInput         = `sig1=("@authority";req "content-digest");created=1800000000;expires=1800604800;keyid="1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y";alg="ed25519";tag="http-message-signatures-directory"`
	vectorSignature        = "sig1=:ZsSbetMU6ztIaUIn/4juMpWpEnbwcovFgYxsx5FhvW55qTqbi8oRd8y9Fe+i6XzIBIuLUJOfHTLMx1TnMN/KAg==:"
)

func seedKey(first byte) ed25519.PrivateKey {
	b := make([]byte, 32)
	for i := range b {
		b[i] = first + byte(i)
	}
	return ed25519.NewKeyFromSeed(b)
}

func vectorKeys() (owner, dev ed25519.PrivateKey, keys []DirKey) {
	owner, dev = seedKey(0), seedKey(0x60)
	keys = []DirKey{
		{Key: dev.Public().(ed25519.PublicKey), Role: RoleDevice, Delegation: vectorDelegation, NotBefore: 1800000000, Expires: 1802592000},
		{Key: owner.Public().(ed25519.PublicKey), Role: RoleOwner},
	}
	return
}

func TestDirectorySpecVector(t *testing.T) {
	owner, dev, keys := vectorKeys()
	if got := Thumbprint(owner.Public().(ed25519.PublicKey)); got != vectorOwnerThumbprint {
		t.Errorf("owner thumbprint %s", got)
	}
	if got := Thumbprint(dev.Public().(ed25519.PublicKey)); got != vectorDeviceThumbprint {
		t.Errorf("device thumbprint %s", got)
	}
	body, err := BuildDirectory(keys) // the owner key comes first whatever the order given
	if err != nil || string(body) != vectorDirectory {
		t.Fatalf("directory differs from the spec vector (%v):\n%s", err, body)
	}
	p, err := SignDirectory(owner, body, "agents.example.com", time.Unix(1800000000, 0), 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if p.ContentType != DirectoryMediaType || p.ContentDigest != vectorDigest || p.SignatureInput != vectorSigInput || p.Signature != vectorSignature {
		t.Fatalf("proof differs from the spec vector:\n%s", p.Headers())
	}

	now := time.Unix(1800000100, 0)
	parsed, err := ParseDirectory(body, now)
	if err != nil || len(parsed) != 2 || parsed[0].Role != RoleOwner || parsed[1].Delegation != vectorDelegation {
		t.Fatalf("parsed %+v, %v", parsed, err)
	}
	if err := VerifyDirectoryProof(parsed, body, "agents.example.com", p.ContentDigest, p.SignatureInput, p.Signature, now); err != nil {
		t.Errorf("the vector's proof does not verify: %v", err)
	}

	// An independent reading of the signature base: the lines of the spec.
	base := "\"@authority\";req: agents.example.com\n\"content-digest\": " + vectorDigest + "\n\"@signature-params\": " + strings.TrimPrefix(vectorSigInput, "sig1=")
	spec, err := os.ReadFile("../../docs/spec.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{vectorDirectory, base, p.Headers(), vectorOwnerThumbprint, vectorDeviceThumbprint} {
		if !strings.Contains(string(spec), strings.TrimSuffix(want, "\n")) {
			t.Errorf("docs/spec.md lacks %.70q", want)
		}
	}
}

func TestVerifyDirectoryProofRefuses(t *testing.T) {
	owner, _, keys := vectorKeys()
	body, _ := BuildDirectory(keys)
	now := time.Unix(1800000100, 0)
	parsed, _ := ParseDirectory(body, now)
	p, _ := SignDirectory(owner, body, "agents.example.com", time.Unix(1800000000, 0), 7*24*time.Hour)
	check := func(name, wantErr string, body []byte, authority string, at time.Time, mod func(*DirectoryProof)) {
		t.Helper()
		q := *p
		if mod != nil {
			mod(&q)
		}
		err := VerifyDirectoryProof(parsed, body, authority, q.ContentDigest, q.SignatureInput, q.Signature, at)
		if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("%s: %v, want an error containing %q", name, err, wantErr)
		}
	}
	check("tampered body", "Content-Digest", append([]byte(nil), append(body, ' ')...), "agents.example.com", now, nil)
	check("other authority", "does not verify", body, "evil.example.com", now, nil)
	check("expired", "expired", body, "agents.example.com", time.Unix(1800604800, 0), nil)
	check("from the future", "future", body, "agents.example.com", time.Unix(1799999000, 0), nil)
	check("unknown key", "no key", body, "agents.example.com", now, func(q *DirectoryProof) {
		q.SignatureInput = strings.Replace(q.SignatureInput, vectorOwnerThumbprint, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 1)
	})
	check("wrong tag", "directory profile", body, "agents.example.com", now, func(q *DirectoryProof) {
		q.SignatureInput = strings.Replace(q.SignatureInput, DirectoryTag, "web-bot-auth", 1)
	})
	check("missing authority component", "directory profile", body, "agents.example.com", now, func(q *DirectoryProof) {
		q.SignatureInput = strings.Replace(q.SignatureInput, `"@authority";req `, "", 1)
	})
	check("label mismatch", "label", body, "agents.example.com", now, func(q *DirectoryProof) { q.Signature = "sig2" + strings.TrimPrefix(q.Signature, "sig1") })
	check("bad signature", "does not verify", body, "agents.example.com", now, func(q *DirectoryProof) {
		q.Signature = "sig1=:" + strings.Repeat("A", 86) + "==:"
	})
}

func TestSignDirectoryRefusals(t *testing.T) {
	owner := seedKey(0)
	for _, authority := range []string{"", "Agents.Example.com", "https://agents.example.com", "agents.example.com/path", "user@agents.example.com"} {
		if _, err := SignDirectory(owner, []byte("{}"), authority, time.Now(), time.Hour); err == nil {
			t.Errorf("authority %q accepted", authority)
		}
	}
	if _, err := SignDirectory(owner, []byte("{}"), "agents.example.com", time.Now(), 0); err == nil {
		t.Error("zero lifetime accepted")
	}
}

func TestParseDirectory(t *testing.T) {
	owner, _, keys := vectorKeys()
	body, _ := BuildDirectory(keys)
	at := func(sec int64) time.Time { return time.Unix(sec, 0) }

	// A device key outside its window is dropped, not an error.
	for sec, want := range map[int64]int{1799999999: 1, 1800000000: 2, 1802591999: 2, 1802592000: 1} {
		got, err := ParseDirectory(body, at(sec))
		if err != nil || len(got) != want {
			t.Errorf("at %d: %d keys (%v), want %d", sec, len(got), err, want)
		}
	}

	pub := owner.Public().(ed25519.PublicKey)
	x := b64.EncodeToString(pub)
	bad := map[string]string{
		"not json":       `nope`,
		"no keys":        `{}`,
		"private member": `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` + x + `","d":"AAAA"}]}`,
		"other curve":    `{"keys":[{"kty":"OKP","crv":"X25519","x":"` + x + `"}]}`,
		"short key":      `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AAAA"}]}`,
		"wrong kid":      `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` + x + `","kid":"` + vectorDeviceThumbprint + `"}]}`,
		"exp before nbf": `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` + x + `","nbf":200,"exp":100}]}`,
	}
	for name, doc := range bad {
		if _, err := ParseDirectory([]byte(doc), at(1800000100)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// A directory of another publisher parses; its keys have no agent-tag role.
	foreign := `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"` + x + `","kid":"` + vectorOwnerThumbprint + `"}]}`
	got, err := ParseDirectory([]byte(foreign), at(1800000100))
	if err != nil || len(got) != 1 || got[0].Role != RoleDevice {
		t.Errorf("foreign directory: %+v %v", got, err)
	}
}

func TestBuildDirectoryRefusalsAndDedup(t *testing.T) {
	owner := seedKey(0).Public().(ed25519.PublicKey)
	if _, err := BuildDirectory([]DirKey{{Key: owner[:5], Role: RoleOwner}}); err == nil {
		t.Error("short key accepted")
	}
	if _, err := BuildDirectory([]DirKey{{Key: owner, Role: "admin"}}); err == nil {
		t.Error("unknown role accepted")
	}
	body, err := BuildDirectory([]DirKey{{Key: owner, Role: RoleOwner}, {Key: owner, Role: RoleDevice, Delegation: vectorDelegation}})
	if err != nil || strings.Count(string(body), `"kty"`) != 1 || !strings.Contains(string(body), `"owner"`) {
		t.Errorf("the same key twice: %s %v", body, err)
	}
	empty, _ := BuildDirectory(nil)
	if string(empty) != "{\"keys\":[]}\n" {
		t.Errorf("empty directory %s", empty)
	}
}

// Publish writes the directory next to the registry, outside the index, and
// removes a stale proof when it is published without one.
func TestPublishWritesDirectory(t *testing.T) {
	owner, _, keys := vectorKeys()
	dir := t.TempDir()
	m := Material{Key: owner, Devices: keys[:1], Authority: "agents.example.com",
		Validity: tag.Validity{Seq: 1, IssuedAt: 1800000000, ExpiresAt: 1800604800, NextUpdate: 1800086400}}
	x, _, err := Publish(dir, m)
	if err != nil {
		t.Fatal(err)
	}
	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if read(DirectoryPath) != vectorDirectory {
		t.Errorf("directory:\n%s", read(DirectoryPath))
	}
	if h := read(DirectoryHeaders); !strings.Contains(h, vectorSignature) || !strings.Contains(h, "Content-Type: "+DirectoryMediaType) {
		t.Errorf("headers:\n%s", h)
	}
	for _, f := range x.Files {
		if strings.Contains(f.Path, "well-known") {
			t.Errorf("the index lists %s", f.Path)
		}
	}

	m.Authority, m.Validity.Seq = "", 2
	if _, _, err := Publish(dir, m); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(DirectoryHeaders))); !os.IsNotExist(err) {
		t.Errorf("the proof of the earlier directory is still there: %v", err)
	}
	if read(DirectoryPath) != vectorDirectory {
		t.Error("directory changed")
	}
}
