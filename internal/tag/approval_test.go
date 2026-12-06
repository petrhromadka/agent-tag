package tag

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"
)

func testApprover(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, TrustSet) {
	t.Helper()
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	set := TrustSet{}
	if err := set.Add(pub); err != nil {
		t.Fatal(err)
	}
	return pub, priv, set
}

const testDigest = "9c65b1b00a3c4cd3e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7"

func signTest(t *testing.T, priv ed25519.PrivateKey, mod func(*Approval)) string {
	t.Helper()
	now := time.Now()
	a := Approval{ID: "apv_00a2f171090bdc4d", Digest: testDigest, Subject: "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815",
		What: "Bash: git push origin main", IssuedAt: now.Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()}
	a.Request = RequestID(a.Digest)
	if mod != nil {
		mod(&a)
	}
	tok, err := SignApproval(priv, a)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestApprovalRoundTrip(t *testing.T) {
	pub, priv, trust := testApprover(t)
	tok := signTest(t, priv, func(a *Approval) { a.Once = true })
	a, err := ParseApproval(tok, trust)
	if err != nil {
		t.Fatal(err)
	}
	if a.KID != Fingerprint(pub) || a.Digest != testDigest || a.Request != "apr_"+testDigest[:16] || !a.Once || a.What != "Bash: git push origin main" {
		t.Errorf("%+v", a)
	}
	if err := a.CheckTime(time.Now()); err != nil {
		t.Error(err)
	}
	if a.Expires().Sub(a.Issued()) != 10*time.Minute {
		t.Errorf("window %s", a.Expires().Sub(a.Issued()))
	}
	if !IsApproval(tok) || IsApproval("not a token") {
		t.Error("IsApproval")
	}
}

func TestApprovalIsRefused(t *testing.T) {
	_, priv, trust := testApprover(t)
	_, _, otherTrust := testApprover(t)
	good := signTest(t, priv, nil)
	parts := strings.Split(good, ".")
	flip := func(s string) string {
		b := []byte(s)
		b[len(b)/2] ^= 1
		return string(b)
	}
	cases := []struct {
		name  string
		token string
		trust TrustSet
		want  error
	}{
		{"a signer that is not trusted", good, otherTrust, ErrUntrustedKey},
		{"a changed payload", parts[0] + "." + flip(parts[1]) + "." + parts[2], trust, ErrApprovalBad},
		{"a changed signature", parts[0] + "." + parts[1] + "." + flip(parts[2]), trust, ErrApprovalBad},
		{"not a token", "approval", trust, ErrApprovalBad},
	}
	for _, c := range cases {
		_, err := ParseApproval(c.token, c.trust)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// SignApproval itself refuses a lifetime over a day, an expiry before the start and a request that does
	// not belong to the digest.
	if _, err := SignApproval(priv, Approval{ID: "apv_00a2f171090bdc4d", Digest: testDigest, IssuedAt: 100, ExpiresAt: 95}); !errors.Is(err, ErrApprovalBad) {
		t.Errorf("an expiry before the start was signed: %v", err)
	}
	if _, err := SignApproval(priv, Approval{ID: "apv_00a2f171090bdc4d", Digest: testDigest, IssuedAt: 100, ExpiresAt: 100 + 25*3600}); !errors.Is(err, ErrApprovalBad) {
		t.Errorf("a lifetime over a day was signed: %v", err)
	}
	if _, err := SignApproval(priv, Approval{ID: "apv_00a2f171090bdc4d", Digest: testDigest, Request: "apr_0000000000000000", IssuedAt: 100, ExpiresAt: 200}); !errors.Is(err, ErrApprovalBad) {
		t.Errorf("a request that does not belong to the digest was signed: %v", err)
	}
}

func TestApprovalWindow(t *testing.T) {
	_, priv, trust := testApprover(t)
	a, err := ParseApproval(signTest(t, priv, nil), trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.CheckTime(time.Now().Add(11 * time.Minute)); !errors.Is(err, ErrApprovalBad) {
		t.Errorf("after the window: %v", err)
	}
	if err := a.CheckTime(time.Now().Add(-time.Hour)); !errors.Is(err, ErrApprovalBad) {
		t.Errorf("before the window: %v", err)
	}
}

// An approval is not a tag, a revocation list or a bundle, and none of them is an approval.
func TestApprovalTypeIsSeparate(t *testing.T) {
	_, priv, trust := testApprover(t)
	tok := signTest(t, priv, nil)
	if _, err := Parse(tok); err == nil {
		t.Error("an approval parsed as a tag")
	}
	if _, err := ParseRevocationList(tok, trust); err == nil {
		t.Error("an approval parsed as a revocation list")
	}
	if _, err := ParseBundle(tok, trust); err == nil {
		t.Error("an approval parsed as a bundle")
	}
	pub, ownerPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ownerSet := TrustSet{}
	_ = ownerSet.Add(pub)
	rl, err := SignRevocationList(ownerPriv, RevocationList{V: Version, KID: Fingerprint(pub), Seq: 1, IssuedAt: time.Now().Unix(), Updated: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseApproval(rl, ownerSet); err == nil {
		t.Error("a revocation list parsed as an approval")
	}
}

// An owner key and an approver key are different kinds: a file of one is refused where the other is
// expected, in both directions.
func TestApproverKeyFilesAreSeparateFromOwnerKeys(t *testing.T) {
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ownerPriv, ownerPub := EncodePrivateKey(priv), EncodePublicKey(pub)
	appPriv, appPub := EncodeApproverPrivateKey(priv), EncodeApproverPublicKey(pub)
	if _, err := ParseApproverPrivateKey(ownerPriv); err == nil {
		t.Error("an owner private key was read as an approver key")
	}
	if _, err := ParseApproverPublicKey(ownerPub); err == nil {
		t.Error("an owner public key was read as an approver key")
	}
	if _, err := ParsePrivateKey(appPriv); err == nil {
		t.Error("an approver private key was read as an owner key")
	}
	if _, err := ParsePublicKey(appPub); err == nil {
		t.Error("an approver public key was read as an owner key")
	}
	if got, err := ParseApproverPublicKey(appPub); err != nil || !got.Equal(pub) {
		t.Errorf("approver public key round trip: %v", err)
	}
	if got, err := ParseApproverPrivateKey(appPriv); err != nil || !got.Equal(priv) {
		t.Errorf("approver private key round trip: %v", err)
	}
}

func TestBundleCarriesApprovers(t *testing.T) {
	orgPub, orgPriv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	orgs := TrustSet{}
	_ = orgs.Add(orgPub)
	ownerPub, _, _ := GenerateKey()
	appPub, _, _ := GenerateKey()
	now := time.Now()
	val := Validity{Seq: 1, IssuedAt: now.Unix(), NextUpdate: now.Add(time.Hour).Unix(), ExpiresAt: now.Add(24 * time.Hour).Unix()}
	tok, err := SignBundleWithApprovers(orgPriv, Bundle{Validity: val, Name: "acme"}, []ed25519.PublicKey{ownerPub}, []ed25519.PublicKey{appPub})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseBundle(tok, orgs)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.OwnerKeys()) != 1 || !b.OwnerKeys()[0].Equal(ownerPub) || len(b.ApproverKeys()) != 1 || !b.ApproverKeys()[0].Equal(appPub) {
		t.Errorf("owners %d, approvers %d", len(b.OwnerKeys()), len(b.ApproverKeys()))
	}
	if len(b.Approvers) != 1 || len(b.Owners) != 1 {
		t.Errorf("JWK members: %d owners, %d approvers", len(b.Owners), len(b.Approvers))
	}
	// A bundle without approvers is what it always was: no approvers member.
	plain, err := SignBundle(orgPriv, Bundle{Validity: val}, []ed25519.PublicKey{ownerPub})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mustPayload(t, plain)), "approvers") {
		t.Error("a bundle without approvers has an approvers member")
	}
	pb, err := ParseBundle(plain, orgs)
	if err != nil || len(pb.ApproverKeys()) != 0 {
		t.Errorf("plain bundle: %v, %d approvers", err, len(pb.ApproverKeys()))
	}
}
