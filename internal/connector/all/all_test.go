package all_test

import (
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/all"
)

// TestExampleConfiguration keeps deploy/connectors.example.json in step with
// the connector types: it shows every type, and every entry builds (secrets
// set in the environment, a CA file next to it, no network).
func TestExampleConfiguration(t *testing.T) {
	raw, err := os.ReadFile("../../../deploy/connectors.example.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range strings.Split(string(raw), `"env:`)[1:] {
		name, value := part[:strings.IndexByte(part, '"')], "example-secret-value"
		if strings.HasSuffix(name, "_URL") {
			value = "https://storage.example.com/agent-tag/lookup.csv?sv=2025-11-05&sig=example"
		}
		t.Setenv(name, value)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "connectors.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(nil) // only for a certificate to stand in for root-ca.pem
	srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(dir, "root-ca.pem"), ca, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := connector.Load(filepath.Join(dir, "connectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	reg := all.Registry()
	env := connector.Env{Redactor: &connector.Redactor{}}
	types := map[string]bool{}
	for name := range f.Sources {
		s, err := f.Source(name, reg, env)
		if err != nil {
			t.Error(err)
			continue
		}
		types[s.Type] = true
	}
	for name := range f.Targets {
		if typ, _ := f.TargetType(name); reg.Events[typ] != nil {
			tg, err := f.EventTarget(name, reg, env)
			if err != nil {
				t.Error(err)
				continue
			}
			types[tg.Type] = true
			continue
		}
		if typ, _ := f.TargetType(name); reg.Signals[typ] != nil {
			tg, err := f.SignalTarget(name, reg, env)
			if err != nil {
				t.Error(err)
				continue
			}
			types[tg.Type] = true
			continue
		}
		tg, err := f.Target(name, reg, env)
		if err != nil {
			t.Error(err)
			continue
		}
		types[tg.Type] = true
	}
	for typ := range reg.Sources {
		if !types[typ] {
			t.Errorf("the example has no source of type %s", typ)
		}
	}
	for typ := range reg.Inventories {
		if !types[typ] {
			t.Errorf("the example has no source of type %s", typ)
		}
	}
	for typ := range reg.Targets {
		if !types[typ] {
			t.Errorf("the example has no target of type %s", typ)
		}
	}
	for typ := range reg.Events {
		if !types[typ] {
			t.Errorf("the example has no event target of type %s", typ)
		}
	}
	for typ := range reg.Signals {
		if !types[typ] {
			t.Errorf("the example has no signal target of type %s", typ)
		}
	}
}
