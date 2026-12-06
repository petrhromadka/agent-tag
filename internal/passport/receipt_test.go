package passport

import "testing"

// TestGrantAttenuation checks the conservative covering rule of draft-le-agent-passport-03
// section 5.3 on the cases that matter to an exported chain: what a child may and may not name.
func TestGrantAttenuation(t *testing.T) {
	parent := Grant{Host: "api.anthropic.com", Methods: []string{"POST", "GET"}, Paths: []string{"/anthropic/*"}}
	cases := []struct {
		name  string
		child Grant
		ok    bool
	}{
		{"the same grant", parent, true},
		{"a narrower path", Grant{Host: "api.anthropic.com", Methods: []string{"POST"}, Paths: []string{"/anthropic/v1/*"}}, true},
		{"the path itself without the pattern tail", Grant{Host: "api.anthropic.com", Methods: []string{"POST"}, Paths: []string{"/anthropic/*"}}, true},
		{"a sibling path", Grant{Host: "api.anthropic.com", Methods: []string{"POST"}, Paths: []string{"/openai/*"}}, false},
		{"a path that only shares a string prefix", Grant{Host: "api.anthropic.com", Methods: []string{"POST"}, Paths: []string{"/anthropic-evil/*"}}, false},
		{"another host", Grant{Host: "evil.example", Methods: []string{"POST"}, Paths: []string{"/anthropic/*"}}, false},
		{"another method", Grant{Host: "api.anthropic.com", Methods: []string{"DELETE"}, Paths: []string{"/anthropic/*"}}, false},
		{"another port", Grant{Host: "api.anthropic.com", Port: 8443, Methods: []string{"POST"}, Paths: []string{"/anthropic/*"}}, false},
		{"no methods means GET and HEAD, so HEAD is wider", Grant{Host: "api.anthropic.com", Paths: []string{"/anthropic/*"}}, false},
		{"all paths under a parent with one", Grant{Host: "api.anthropic.com", Methods: []string{"POST"}}, false},
	}
	for _, c := range cases {
		if got := AttenuatesGrants([]Grant{parent}, []Grant{c.child}) == nil; got != c.ok {
			t.Errorf("%s: covered = %v, want %v", c.name, got, c.ok)
		}
	}
	wild := Grant{Host: "*.example.com", Methods: []string{"GET"}}
	if AttenuatesGrants([]Grant{wild}, []Grant{{Host: "api.example.com", Methods: []string{"GET"}}}) != nil {
		t.Error("a host under a wildcard host is narrower")
	}
	if AttenuatesGrants([]Grant{wild}, []Grant{{Host: "example.com", Methods: []string{"GET"}}}) == nil {
		t.Error("the bare domain is not under *.example.com")
	}
}
