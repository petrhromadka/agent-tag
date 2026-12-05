package identity

import (
	"strings"
	"testing"
)

func TestParseSPIFFE(t *testing.T) {
	good := map[string][2]string{
		"spiffe://example.org/agent/release-bot":  {"example.org", "/agent/release-bot"},
		"spiffe://prod.example.com/ns/a_b/sa/c.d": {"prod.example.com", "/ns/a_b/sa/c.d"},
		"spiffe://a/b": {"a", "/b"},
	}
	for id, want := range good {
		td, path, err := ParseSPIFFE(id)
		if err != nil || td != want[0] || path != want[1] {
			t.Errorf("%s: %q %q %v, want %v", id, td, path, err, want)
		}
	}
	bad := map[string]string{
		"https://example.org/a":                             "must start with spiffe://",
		"spiffe://":                                         "trust domain is empty",
		"spiffe://example.org":                              "needs a path",
		"spiffe://example.org/":                             "needs a path",
		"spiffe://Example.org/a":                            "lowercase",
		"spiffe://example.org:8080/a":                       "port",
		"spiffe://user@example.org/a":                       "user info",
		"spiffe://example.org/a?x=1":                        "query and fragment",
		"spiffe://example.org/a#frag":                       "query and fragment",
		"spiffe://example.org/a//b":                         "empty segment",
		"spiffe://example.org/a/../b":                       "\"..\"",
		"spiffe://example.org/a/./b":                        "\".\"",
		"spiffe://example.org/a b":                          "must use letters",
		"spiffe://example.org/" + strings.Repeat("a", 2100): "longer than",
	}
	for id, frag := range bad {
		if _, _, err := ParseSPIFFE(id); err == nil || !strings.Contains(err.Error(), frag) {
			t.Errorf("%.60s: error %v, want one containing %q", id, err, frag)
		}
	}
}

func TestCheckGUID(t *testing.T) {
	for _, s := range []string{"00000000-0000-0000-0000-00000000c0de", "A1B2C3D4-0000-4000-8000-0123456789AB"} {
		if err := CheckGUID(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"", "not-a-guid", "00000000000000000000000000000000", "{00000000-0000-0000-0000-00000000c0de}", "00000000-0000-0000-0000-00000000c0dg"} {
		if CheckGUID(s) == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestFromLinks(t *testing.T) {
	links := map[string]string{
		"spiffe_id":       "spiffe://example.org/a",
		"entra_agent_id":  "not-a-guid",
		"oidc_sub":        "abc",
		"entra_tenant_id": "11111111-2222-3333-4444-555555555555",
	}
	got := FromLinks(links)
	if len(got) != 3 || got[0].Kind != KindSPIFFE || got[0].TrustDomain != "example.org" || got[0].Path != "/a" {
		t.Fatalf("links: %+v", got)
	}
	if got[1].Name != LinkEntraAgent || got[1].Valid || !strings.Contains(got[1].Text(), "not valid") {
		t.Errorf("entra agent id: %+v", got[1])
	}
	if got[2].Name != LinkEntraTenant || !got[2].Valid || got[2].Text() != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("tenant: %+v", got[2])
	}
	if o := Other(links); len(o) != 1 || o[0] != "oidc_sub" {
		t.Errorf("other links: %v", o)
	}
	if FromLinks(nil) != nil {
		t.Error("links of nothing")
	}
}
