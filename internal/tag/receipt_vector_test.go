package tag

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// The delegation receipt worked example in docs/spec.md (section 17.9): the
// section 4.5 tag, then three receipts that each narrow the one before. The
// key is the spec's example key (seed bytes 0x00 through 0x1f); Ed25519 is
// deterministic, so any conforming implementation produces exactly these
// receipts from these payloads.
const (
	vectorReceipt1 = "eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1yZWNlaXB0K2p3dCIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3In0.eyJ2IjoxLCJpZCI6ImFncl81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18xMTExMTExMTExMTExMTExIiwia2lkIjoiNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjciLCJvd25lciI6IkV4YW1wbGUgVGVhbSIsImFnZW50IjoicGxhbm5lciIsInJvb3QiOiJhZ3QyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzAxMjM0NTY3ODlhYmNkZWYiLCJwYXJlbnQiOiJhZ3QyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzAxMjM0NTY3ODlhYmNkZWYiLCJwYXJfaGFzaCI6IkZNTnpyWXlpeE9lQ01hbmFhZDN3SE9CTm83eTA0V2c4Sk1tUGlfVkxNakUiLCJkZXB0aCI6MSwibWF4X2RlcHRoIjozLCJwdXJwb3NlcyI6WyJjdXQgcmVsZWFzZXMiXSwicm91dGVzIjpbIi9hbnRocm9waWMvIiwiL29wZW5haS8iXSwiaG9zdHMiOlsiYnVpbGQtMS5leGFtcGxlLmNvbSJdLCJpYXQiOjE4MDAwMDAxMDAsImV4cCI6MTgwMDA0MzMwMH0.re1NSBpY9X8zg2KHGxDhKOO6mGe0mtJfDvcBKA8OiUaatfjyxVpEoxkhX4rXNBGG-jvmbgdLAzsahIGEqHY6DQ"
	vectorReceipt2 = "eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1yZWNlaXB0K2p3dCIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3In0.eyJ2IjoxLCJpZCI6ImFncl81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18yMjIyMjIyMjIyMjIyMjIyIiwia2lkIjoiNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjciLCJvd25lciI6IkV4YW1wbGUgVGVhbSIsImFnZW50IjoicmV2aWV3ZXIiLCJyb290IjoiYWd0Ml81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18wMTIzNDU2Nzg5YWJjZGVmIiwicGFyZW50IjoiYWdyXzU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3XzExMTExMTExMTExMTExMTEiLCJwYXJfaGFzaCI6IjZVOFBqZzJOWkYzU1hqb2ZENlJILU5QMXBBS0pfYTVZUTdpNTRuWU1va0kiLCJkZXB0aCI6MiwibWF4X2RlcHRoIjozLCJwdXJwb3NlcyI6WyJjdXQgcmVsZWFzZXMiXSwicm91dGVzIjpbIi9hbnRocm9waWMvIl0sImhvc3RzIjpbImJ1aWxkLTEuZXhhbXBsZS5jb20iXSwiaWF0IjoxODAwMDAwMjAwLCJleHAiOjE4MDAwMjE3MDB9.IVvR7n0KWXbP8G4aY9Zc10_giIYaNh-cbzjz_jtMZBDfaPa9NPZbw55vgUQ-jC8vSc2udzT-bzU9a4SZCfR3CA"
	vectorReceipt3 = "eyJhbGciOiJFZERTQSIsInR5cCI6ImFnZW50LXRhZy1yZWNlaXB0K2p3dCIsImtpZCI6IjU2NDc1YWE3NTQ2MzQ3NGMwMjg1ZGY1ZGJmMmJjYWI3In0.eyJ2IjoxLCJpZCI6ImFncl81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18zMzMzMzMzMzMzMzMzMzMzIiwia2lkIjoiNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjciLCJvd25lciI6IkV4YW1wbGUgVGVhbSIsImFnZW50Ijoic2NyaWJlIiwicm9vdCI6ImFndDJfNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjdfMDEyMzQ1Njc4OWFiY2RlZiIsInBhcmVudCI6ImFncl81NjQ3NWFhNzU0NjM0NzRjMDI4NWRmNWRiZjJiY2FiN18yMjIyMjIyMjIyMjIyMjIyIiwicGFyX2hhc2giOiJZa1JhNE5jOUVGRVJJTkJ6R29VVHVSRHNtQXlweWw4R1Q4M0hiVFlRZXRBIiwiZGVwdGgiOjMsIm1heF9kZXB0aCI6MywicHVycG9zZXMiOlsiY3V0IHJlbGVhc2VzIl0sInJvdXRlcyI6WyIvYW50aHJvcGljL3YxL21lc3NhZ2VzIl0sImhvc3RzIjpbImJ1aWxkLTEuZXhhbXBsZS5jb20iXSwiaWF0IjoxODAwMDAwMzAwLCJleHAiOjE4MDAwMDM5MDB9.214ARBp2RTD0SV2PqUi63NVBLXhPVf_12ursQnt8ENqOqjsW2UqzKUprrOb7tM-GzqFqt2SIfwb9l6kL-tLRBw"
	vectorChain    = "648bd815680e297359cc9edb39eb7a7f82b6c5ae11ae636951c2dde980352242"
)

// vectorReceiptPayloads are the three receipts of the example, root to leaf.
func vectorReceiptPayloads() []Receipt {
	fp := vectorFingerprint
	hosts := []string{"build-1.example.com"}
	purposes := []string{"cut releases"}
	root := "agt2_" + fp + "_0123456789abcdef"
	r1 := Receipt{ID: "agr_" + fp + "_1111111111111111", Agent: "planner", Parent: root, Depth: 1, MaxDepth: 3,
		Purposes: purposes, Routes: []string{"/anthropic/", "/openai/"}, Hosts: hosts, IssuedAt: 1800000100, ExpiresAt: 1800043300}
	r2 := Receipt{ID: "agr_" + fp + "_2222222222222222", Agent: "reviewer", Depth: 2, MaxDepth: 3,
		Purposes: purposes, Routes: []string{"/anthropic/"}, Hosts: hosts, IssuedAt: 1800000200, ExpiresAt: 1800021700}
	r3 := Receipt{ID: "agr_" + fp + "_3333333333333333", Agent: "scribe", Depth: 3, MaxDepth: 3,
		Purposes: purposes, Routes: []string{"/anthropic/v1/messages"}, Hosts: hosts, IssuedAt: 1800000300, ExpiresAt: 1800003900}
	r1.ParentHash = ParentHash(vectorTokenV2)
	return []Receipt{r1, r2, r3}
}

func TestSpecVectorReceipts(t *testing.T) {
	priv, pub := vectorKey(t)
	fp := Fingerprint(pub)
	var tokens []string
	prev := vectorTokenV2
	prevID := "agt2_" + fp + "_0123456789abcdef"
	for i, p := range vectorReceiptPayloads() {
		p.Owner, p.Root = "Example Team", "agt2_"+fp+"_0123456789abcdef"
		if i > 0 {
			p.Parent, p.ParentHash = prevID, ParentHash(prev)
		}
		tok, err := SignReceipt(priv, p)
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, tok)
		prev, prevID = tok, p.ID
	}
	want := []string{vectorReceipt1, vectorReceipt2, vectorReceipt3}
	for i, tok := range tokens {
		if tok != want[i] {
			t.Errorf("receipt %d differs from the spec vector:\n%s\npayload %s", i+1, tok, payloadOf(t, tok))
		}
	}

	// The spec shows exactly these receipts, their payloads and the chain hash.
	spec, err := os.ReadFile("../../docs/spec.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range append(tokens, vectorChain) {
		if !strings.Contains(string(spec), "\n"+want+"\n") {
			t.Errorf("docs/spec.md does not show %s", want)
		}
	}
	for _, tok := range tokens {
		if !strings.Contains(string(spec), "\n"+payloadOf(t, tok)+"\n") {
			t.Errorf("docs/spec.md does not show the payload %s", payloadOf(t, tok))
		}
	}

	trust := TrustSet{}
	if err := trust.Add(pub); err != nil {
		t.Fatal(err)
	}
	opts := ChainOptions{Now: time.Unix(1800000400, 0), Host: "build-1.example.com"}
	chain, err := VerifyChain(vectorTokenV2, []string{vectorReceipt1, vectorReceipt2, vectorReceipt3}, trust, opts)
	if err != nil {
		t.Fatalf("the vector chain does not verify: %v", err)
	}
	if chain.Hash() != vectorChain || chain.Depth() != 3 || chain.Agent() != "scribe" {
		t.Errorf("chain hash %s, depth %d, agent %s", chain.Hash(), chain.Depth(), chain.Agent())
	}

	// The failures of the example: each is the leaf of the example with one change, signed by the same key.
	leaf := vectorReceiptPayloads()[2]
	leaf.Owner, leaf.Root, leaf.Parent, leaf.ParentHash = "Example Team", "agt2_"+fp+"_0123456789abcdef", vectorReceiptPayloads()[1].ID, ParentHash(vectorReceipt2)
	cases := []struct {
		name   string
		change func(*Receipt)
		is     error
		reason string
	}{
		{"a route the parent does not allow", func(r *Receipt) { r.Routes = []string{"/openai/v1/chat/completions"} }, ErrWidened, "widened"},
		{"a purpose the parent does not allow", func(r *Receipt) { r.Purposes = []string{"cut releases", "delete branches"} }, ErrWidened, "widened"},
		{"a host the parent does not allow", func(r *Receipt) { r.Hosts = []string{"build-2.example.com"} }, ErrWidened, "widened"},
		{"an end after the parent's", func(r *Receipt) { r.ExpiresAt = 1800021701 }, ErrOutlives, "outlives-parent"},
		{"another owner", func(r *Receipt) { r.Owner = "Other Team" }, ErrPrincipalChanged, "principal-changed"},
		{"a limit lower than its depth", func(r *Receipt) { r.MaxDepth = 2 }, ErrDepthExceeded, "depth-exceeded"},
		{"a parent hash of another document", func(r *Receipt) { r.ParentHash = ParentHash(vectorReceipt1) }, ErrParentMismatch, "parent-mismatch"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := leaf
			c.change(&p)
			tok, err := SignReceipt(priv, p)
			if err != nil {
				t.Fatal(err)
			}
			_, err = VerifyChain(vectorTokenV2, []string{vectorReceipt1, vectorReceipt2, tok}, trust, opts)
			if !errors.Is(err, c.is) || ReceiptReason(err) != c.reason || !strings.Contains(err.Error(), "receipt 3") {
				t.Fatalf("got %v (reason %q), want %v (%q) at receipt 3", err, ReceiptReason(err), c.is, c.reason)
			}
		})
	}
	// A revoked middle hop.
	_, err = VerifyChain(vectorTokenV2, []string{vectorReceipt1, vectorReceipt2, vectorReceipt3}, trust,
		ChainOptions{Now: opts.Now, Host: opts.Host, Revocations: Revocations{{Receipts: []Revocation{{ID: "agr_" + fp + "_2222222222222222"}}}}})
	if !errors.Is(err, ErrRevoked) || ReceiptReason(err) != "revoked" || !strings.Contains(err.Error(), "receipt 2") {
		t.Fatalf("a revoked middle hop: %v", err)
	}
}
