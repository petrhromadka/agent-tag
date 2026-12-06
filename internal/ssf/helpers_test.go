package ssf_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/ssf"
)

const (
	testIssuer   = "https://agents.example.com/"
	testAudience = "https://idp.example.com/caep"
	testTag      = "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"
	testLaunch   = "0123456789abcdef0123456789abcdef"
)

var base = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

var (
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

func testRSA(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	rsaOnce.Do(func() {
		var err error
		if rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return rsaKey
}

func edSigner(t testing.TB) *ssf.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return ssf.NewEd25519Signer(priv)
}

// write puts a file in dir and returns its path.
func write(t testing.TB, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// world is a transmitter and a receiver of one machine each, in directories of
// the test.
type world struct {
	tx     *ssf.Emitter
	rx     *ssf.Receiver
	signer *ssf.Signer
	txHome ssf.Home
	rxHome ssf.Home
}

// newWorld writes the two configurations: the transmitter signs with signer,
// the receiver trusts a key file with signer's public key. streams are the
// transmitter's receivers.
func newWorld(t *testing.T, signer *ssf.Signer, streams []ssf.Stream, wise bool) *world {
	t.Helper()
	w := &world{signer: signer, txHome: ssf.Home{Root: t.TempDir()}, rxHome: ssf.Home{Root: t.TempDir()}}
	jwks, err := ssf.JWKS(signer)
	if err != nil {
		t.Fatal(err)
	}
	txCfg, _ := json.Marshal(map[string]any{"v": 1, "transmitter": map[string]any{"issuer": testIssuer, "alg": signer.Alg, "receivers": streams}})
	txPath := write(t, w.txHome.Root, ssf.ConfigFile, string(txCfg))
	rxCfg, _ := json.Marshal(map[string]any{"v": 1, "receiver": map[string]any{
		"wise":         wise,
		"transmitters": []map[string]any{{"name": "agents", "issuer": testIssuer, "audience": testAudience, "keys": "agents-jwks.json"}},
	}})
	write(t, w.rxHome.Root, "agents-jwks.json", string(jwks))
	rxPath := write(t, w.rxHome.Root, ssf.ConfigFile, string(rxCfg))
	txc, err := ssf.LoadConfig(txPath)
	if err != nil {
		t.Fatal(err)
	}
	rxc, err := ssf.LoadConfig(rxPath)
	if err != nil {
		t.Fatal(err)
	}
	w.tx = &ssf.Emitter{Home: w.txHome, Config: txc, Signer: signer, Now: func() time.Time { return base }}
	if w.rx, err = ssf.NewReceiver(w.rxHome, rxc); err != nil {
		t.Fatal(err)
	}
	w.rx.Now = func() time.Time { return base.Add(time.Minute) }
	return w
}

func fileStream(t testing.TB) ssf.Stream {
	return ssf.Stream{Name: "idp", Audience: testAudience, Delivery: ssf.DeliverFile, Dir: t.TempDir()}
}
