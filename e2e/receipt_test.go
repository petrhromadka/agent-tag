package e2e

// End-to-end tests of delegation receipts (spec section 17): the real
// agent-tag binary signs a chain of receipts for sub-agents, checks it, and
// launches a stub sub-agent under the last one through the signing sidecar
// into the real gateway, in front of a fake model API. The gateway refuses a
// route outside the leaf receipt's routes, and a chain with a revoked middle
// hop, a missing receipt or a receipt of another chain.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// receiptOut is the part of 'receipt issue --json' the tests use.
type receiptOut struct {
	ID        string   `json:"id"`
	Token     string   `json:"token"`
	Depth     int      `json:"depth"`
	MaxDepth  int      `json:"max_depth"`
	Routes    []string `json:"routes"`
	ChainHash string   `json:"chain_hash"`
}

// issueReceipt signs a receipt under parent and returns it.
func (f *gwFixture) issueReceipt(parent, agent string, args ...string) receiptOut {
	f.t.Helper()
	out, errs, code := f.e.do(append([]string{"receipt", "issue", "--parent", parent, "--agent", agent, "--json"}, args...)...)
	if code != 0 {
		f.t.Fatalf("receipt issue %s exited %d: %s", agent, code, errs)
	}
	var r receiptOut
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.ID == "" {
		f.t.Fatalf("receipt issue printed %q: %v", out, err)
	}
	return r
}

// verifyChainJSON runs 'verify --chain --json' and returns the exit code and the result.
func (f *gwFixture) verifyChainJSON(ref string) (int, map[string]any) {
	f.t.Helper()
	out, _, code := f.e.do("verify", "--chain", ref, "--json")
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		f.t.Fatalf("verify --chain printed %q: %v", out, err)
	}
	return code, res
}

// chainOf exports the chain of a receipt: the tag, then the receipts.
func (f *gwFixture) chainOf(ref string) (tagToken string, receipts []string) {
	f.t.Helper()
	lines := strings.Fields(f.e.mustDo("receipt", "export", ref))
	if len(lines) < 2 {
		f.t.Fatalf("receipt export wrote %v", lines)
	}
	return lines[0], lines[1:]
}

func TestReceipts(t *testing.T) {
	bin := buildBinary(t)

	// threeHops issues tag -> planner -> reviewer -> scribe, each narrower.
	threeHops := func(t *testing.T, f *gwFixture) (r1, r2, r3 receiptOut) {
		r1 = f.issueReceipt(f.id, "planner", "--route", "/anthropic/", "--route", "/openai/", "--ttl", "30m", "--max-depth", "3")
		r2 = f.issueReceipt(r1.ID, "reviewer", "--route", "/anthropic/v1/", "--ttl", "20m")
		r3 = f.issueReceipt(r2.ID, "scribe", "--route", "/anthropic/v1/messages", "--ttl", "10m")
		return r1, r2, r3
	}

	t.Run("a three hop chain verifies and each rule has its own reason", func(t *testing.T) {
		f := newGWFixture(t, bin)
		r1, r2, r3 := threeHops(t, f)
		if r3.Depth != 3 || r3.MaxDepth != 3 || len(r3.ChainHash) != 64 {
			t.Fatalf("leaf receipt %+v", r3)
		}
		code, res := f.verifyChainJSON(r3.ID)
		if code != 0 || res["valid"] != true || res["chain_hash"] != r3.ChainHash || res["depth"] != float64(3) {
			t.Fatalf("verify --chain: exit %d %v", code, res)
		}
		if routes, _ := res["routes"].([]any); len(routes) != 1 || routes[0] != "/anthropic/v1/messages" {
			t.Errorf("the chain's routes: %v", res["routes"])
		}

		// Widening, outliving and a depth over the limit are refused at signing, with their own words.
		for _, c := range []struct {
			name string
			args []string
			want string
		}{
			{"widening a route", []string{"--parent", r2.ID, "--agent", "x", "--route", "/openai/"}, "widens its parent"},
			{"widening the depth limit", []string{"--parent", r2.ID, "--agent", "x", "--max-depth", "5"}, "widens its parent"},
			{"outliving the parent", []string{"--parent", r2.ID, "--agent", "x", "--ttl", "2h"}, "outlives its parent"},
			{"a fourth receipt when the limit is three", []string{"--parent", r3.ID, "--agent", "x"}, "deeper than allowed"},
			{"a new purpose", []string{"--parent", r1.ID, "--agent", "x", "--purpose", "mine coins"}, "widens its parent"},
		} {
			_, errs, code := f.e.do(append([]string{"receipt", "issue"}, c.args...)...)
			if code == 0 || !strings.Contains(errs, c.want) {
				t.Errorf("%s: exit %d, stderr %q (want %q)", c.name, code, errs, c.want)
			}
		}

		// A revoked middle hop breaks the chain below it, and only the chain below it.
		f.e.mustDo("revoke", r2.ID, "--reason", "task cancelled")
		code, res = f.verifyChainJSON(r3.ID)
		if code != 1 || res["valid"] != false || res["reason"] != "revoked" || res["failed_hop"] != float64(2) || !strings.Contains(res["error"].(string), r2.ID) {
			t.Errorf("a revoked middle hop: exit %d %v", code, res)
		}
		if code, res = f.verifyChainJSON(r1.ID); code != 0 || res["valid"] != true {
			t.Errorf("the first receipt is still fine: exit %d %v", code, res)
		}
		_, errs, code := f.e.do("run", "--receipt", r3.ID, "--", selfExe(t))
		if code != 125 || !strings.Contains(errs, "receipt revoked") {
			t.Errorf("run --receipt under a revoked middle hop: exit %d, stderr %q", code, errs)
		}
	})

	t.Run("the gateway refuses a route outside the leaf receipt", func(t *testing.T) {
		f := newGWFixture(t, bin)
		_, _, r3 := threeHops(t, f)
		f.launch = []string{"--receipt", r3.ID}
		gw := startGateway(t, f.e, f.up.srv.URL, "require")
		plan := []gwStep{
			{Name: "inside", Method: "POST", Path: "/v1/messages", Body: postBody, Header: map[string]string{"Content-Type": "application/json"}},
			{Name: "inside again", Method: "POST", Path: "/v1/messages/batches", Body: postBody, Header: map[string]string{"Content-Type": "application/json"}},
			{Name: "outside", Method: "GET", Path: "/v1/models"},
			{Name: "climbing out", Method: "POST", Path: "/v1/messages/../models", Body: postBody, Header: map[string]string{"Content-Type": "application/json"}},
		}
		out, stderr := f.runAgent(gw.url, plan)
		// A path that climbs out of the route is refused before the receipt is asked (400, bad-path).
		want := map[string]int{"inside": 200, "inside again": 200, "outside": 403, "climbing out": 400}
		for _, r := range out.Results {
			if r.Status != want[r.Name] {
				t.Errorf("step %s: status %d, want %d (%s)", r.Name, r.Status, want[r.Name], r.Body)
			}
			if r.Name == "outside" {
				var body struct {
					Reason string `json:"reason"`
					Rule   string `json:"rule"`
					Error  struct {
						Code string `json:"code"`
					} `json:"error"`
				}
				if err := json.Unmarshal(r.Body, &body); err != nil || body.Reason != "receipt-route" || body.Error.Code != "agent_tag_receipt_route" || body.Rule != r3.ID {
					t.Errorf("refusal body %s (%v)", r.Body, err)
				}
			}
		}
		if !strings.Contains(stderr, "personal mode") {
			t.Errorf("stderr:\n%s", stderr)
		}
		seen := f.up.seen()
		if len(seen) != 2 || seen[0].URI != "/v1/messages" || seen[1].URI != "/v1/messages/batches" {
			t.Errorf("the upstream saw %+v, want only the two requests inside the receipt", seen)
		}
		f.up.assertNoProof(t)

		recs := gw.wait(3)
		for i, r := range recs {
			if r.Verdict != "verified" || r.TagID != f.id || r.Receipt != r3.ID || r.Chain != r3.ChainHash || r.ChainDepth != 3 || r.SubAgent != "scribe" {
				t.Errorf("record %d: %+v", i, r)
			}
		}
		if recs[0].ReceiptRoute != "allow" || recs[2].ReceiptRoute != "deny" || recs[2].DenyReason != "receipt-route" || recs[2].Decision != "rejected" || recs[2].Status != 403 {
			t.Errorf("records %+v", recs)
		}

		// The launch log carries the chain: the launch id, the chain hash and the receipts, root to leaf.
		var start *receiptLaunchRecord
		for _, r := range readLaunchLog(t, f.e) {
			if r.Event == "start" && r.LaunchID == out.LaunchID {
				r := r
				start = &r
			}
		}
		if start == nil || start.TagID != f.id || start.Receipt != r3.ID || start.Chain != r3.ChainHash || start.ChainDepth != 3 || start.SubAgent != "scribe" || len(start.Receipts) != 3 || start.Receipts[2] != r3.ID {
			t.Errorf("launch log start record %+v", start)
		}
	})

	t.Run("observe mode logs the refusal and forwards", func(t *testing.T) {
		f := newGWFixture(t, bin)
		r := f.issueReceipt(f.id, "reader", "--route", "/anthropic/v1/messages", "--ttl", "10m")
		f.launch = []string{"--receipt", r.ID}
		gw := startGateway(t, f.e, f.up.srv.URL, "observe")
		out, _ := f.runAgent(gw.url, []gwStep{{Name: "outside", Method: "GET", Path: "/v1/models"}})
		if out.Results[0].Status != 200 {
			t.Fatalf("observe mode refused: %d %s", out.Results[0].Status, out.Results[0].Body)
		}
		rec := gw.wait(1)[0]
		if rec.ReceiptRoute != "deny" || rec.Decision != "forwarded" || rec.DenyReason != "" || rec.Receipt != r.ID {
			t.Errorf("record %+v", rec)
		}
	})

	t.Run("crafted chains are refused at the gateway", func(t *testing.T) {
		f := newGWFixture(t, bin)
		r1, r2, r3 := threeHops(t, f)
		_, toks := f.chainOf(r3.ID)
		owner := f.ownerKey()
		// A fourth, unrelated chain under the same tag: its receipt hashes to another chain.
		other := f.issueReceipt(f.id, "other", "--route", "/anthropic/")
		f.e.mustDo("revoke", r2.ID, "--reason", "task cancelled")

		gw := startGateway(t, f.e, f.up.srv.URL, "require")
		target := gw.url + "/anthropic/v1/messages"
		send := func(chain string, receipts []string) (int, string) {
			c := craft{signer: owner, cert: f.validCert("")}
			c.cert.Chain = chain
			req := f.request(c, target)
			if receipts != nil {
				req.Header.Set("Agent-Tag-Receipts", strings.Join(receipts, ","))
			}
			status, _, body := post(t, req)
			return status, errorCode(t, body)
		}
		_ = r1
		cases := []struct {
			name     string
			chain    string
			receipts []string
			code     string
		}{
			{"the receipts are missing", r3.ChainHash, nil, "agent_tag_receipt_missing"},
			{"a middle hop is revoked", r3.ChainHash, toks, "agent_tag_receipt_revoked"},
			{"a hop is left out", r3.ChainHash, []string{toks[0], toks[2]}, "agent_tag_receipt_parent_mismatch"},
			{"another chain's leaf under the right parent", r3.ChainHash, []string{toks[0], other.Token}, "agent_tag_receipt_parent_mismatch"},
			{"another chain of the same tag", r3.ChainHash, []string{other.Token}, "agent_tag_receipt_chain_mismatch"},
			{"not a receipt at all", r3.ChainHash, []string{"eyJhbGciOiJFZERTQSJ9.e30.AAAA"}, "agent_tag_receipt_malformed"},
			{"the first receipt alone, under the certificate of the last", r3.ChainHash, toks[:1], "agent_tag_receipt_chain_mismatch"},
		}
		for _, c := range cases {
			if status, code := send(c.chain, c.receipts); status != http.StatusForbidden || code != c.code {
				t.Errorf("%s: status %d, code %s, want 403 %s", c.name, status, code, c.code)
			}
		}
		if n := len(f.up.seen()); n != 0 {
			t.Errorf("the upstream saw %d requests, want none", n)
		}
		// The unrevoked chain of the same tag goes through.
		if status, code := send(other.ChainHash, []string{other.Token}); status != http.StatusOK {
			t.Errorf("an intact chain: status %d %s", status, code)
		}
	})

	t.Run("a chain file moves a chain to another machine", func(t *testing.T) {
		f := newGWFixture(t, bin)
		_, _, r3 := threeHops(t, f)
		file := filepath.Join(t.TempDir(), "chain.txt")
		f.e.mustDo("receipt", "export", r3.ID, "--out", file)
		code, res := f.verifyChainJSON(file)
		if code != 0 || res["chain_hash"] != r3.ChainHash {
			t.Fatalf("verify --chain <file>: exit %d %v", code, res)
		}
		// Another home that trusts the key but holds no receipts imports the chain and verifies it.
		other := newEnv(t, bin)
		pub, err := os.ReadFile(filepath.Join(f.e.home, "keys", f.kid[:12]+".pub"))
		if err != nil {
			t.Fatal(err)
		}
		pubFile := filepath.Join(t.TempDir(), "owner.pub")
		if err := os.WriteFile(pubFile, bytes.TrimSpace(pub), 0o600); err != nil {
			t.Fatal(err)
		}
		other.mustDo("trust", pubFile)
		other.mustDo("receipt", "import", file)
		out, _, code := other.do("verify", "--chain", r3.ID, "--json")
		if code != 0 || !strings.Contains(out, r3.ChainHash) {
			t.Errorf("verify --chain after import: exit %d %s", code, out)
		}
	})
}

// TestReceiptPassport exports the sub-agent of a chain as an Agent Passport
// with its Delegation Receipts, and checks them back with 'export verify
// --receipts': the draft's chain rules, the join to the native chain, and
// the refusals of a spliced chain and of a revoked middle receipt.
func TestReceiptPassport(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	r1 := f.issueReceipt(f.id, "planner", "--route", "/anthropic/", "--route", "/openai/", "--ttl", "30m")
	r2 := f.issueReceipt(r1.ID, "reviewer", "--route", "/anthropic/v1/", "--ttl", "20m")
	r3 := f.issueReceipt(r2.ID, "scribe", "--route", "/anthropic/v1/messages", "--ttl", "10m")

	holderPub, _, err := tag.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	holderFile := filepath.Join(dir, "holder.pub")
	if err := os.WriteFile(holderFile, []byte(tag.EncodePublicKey(holderPub)), 0o644); err != nil {
		t.Fatal(err)
	}
	passportFile, receiptsFile := filepath.Join(dir, "passport.jwt"), filepath.Join(dir, "receipts.txt")
	f.e.mustDo("export", "passport", "--receipt", r3.ID, "--issuer", "https://issuer.example.com", "--controller", "https://example.com",
		"--model", "examplevendor/model-2026-09", "--holder", holderFile, "--grant-host", "api.anthropic.com",
		"--sign", "--out", passportFile, "--receipts-out", receiptsFile)

	lines := strings.Fields(string(readFile(t, receiptsFile)))
	if len(lines) != 3 {
		t.Fatalf("the receipts file has %d receipts, want 3", len(lines))
	}

	t.Run("the receipts verify and are the exported form of the chain", func(t *testing.T) {
		out := f.e.mustDo("export", "verify", "--receipts", receiptsFile, passportFile)
		for _, want := range []string{"passport valid", "ok    delegation  the chain of 3 receipts", "ok    delegation  dlg_parent digests",
			"ok    delegation  each receipt narrows", "the exported form of the chain " + r3.ChainHash} {
			if !strings.Contains(out, want) {
				t.Errorf("export verify lacks %q:\n%s", want, out)
			}
		}
		// The first receipt is claimed by the issuer, the others by the key before them; grants carry the routes.
		var claims struct {
			DlgGrants []struct {
				Host    string   `json:"host"`
				Methods []string `json:"methods"`
				Paths   []string `json:"paths"`
			} `json:"dlg_grants"`
			DlgParent *struct{ Val string } `json:"dlg_parent"`
			Iss       string                `json:"iss"`
		}
		payload := strings.Split(lines[2], ".")[1]
		raw, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil || json.Unmarshal(raw, &claims) != nil {
			t.Fatalf("leaf receipt payload: %v", err)
		}
		if len(claims.DlgGrants) != 1 || claims.DlgGrants[0].Host != "api.anthropic.com" ||
			strings.Join(claims.DlgGrants[0].Paths, ",") != "/anthropic/v1/messages/*" || claims.DlgGrants[0].Methods[0] != "POST" || claims.DlgParent == nil {
			t.Errorf("leaf receipt claims: %+v", claims)
		}
	})

	t.Run("without the receipts the passport says they were not checked", func(t *testing.T) {
		out := f.e.mustDo("export", "verify", passportFile)
		if !strings.Contains(out, "skip  delegation  the Delegation Receipts are not given") {
			t.Errorf("export verify without --receipts:\n%s", out)
		}
	})

	t.Run("a spliced or reordered chain fails", func(t *testing.T) {
		for name, ordered := range map[string][]string{
			"reordered":                {lines[1], lines[0], lines[2]},
			"a missing middle receipt": {lines[0], lines[2]},
		} {
			file := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".txt")
			if err := os.WriteFile(file, []byte(strings.Join(ordered, "\n")+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			out, _, code := f.e.do("export", "verify", "--receipts", file, passportFile)
			if code != 1 || !strings.Contains(out, "fail  delegation") {
				t.Errorf("%s: exit %d\n%s", name, code, out)
			}
		}
	})

	t.Run("a tampered receipt fails its signature", func(t *testing.T) {
		// A receipt cannot be re-signed without the owner key: a changed one fails its signature.
		forged := lines[1][:len(lines[1])-4] + "AAAA"
		file := filepath.Join(dir, "forged.txt")
		if err := os.WriteFile(file, []byte(strings.Join([]string{lines[0], forged, lines[2]}, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, _, code := f.e.do("export", "verify", "--receipts", file, passportFile)
		if code != 1 || !strings.Contains(out, "signature does not verify") {
			t.Errorf("forged receipt: exit %d\n%s", code, out)
		}
	})

	t.Run("a revoked middle receipt fails passport and receipts", func(t *testing.T) {
		f.e.mustDo("revoke", r2.ID)
		out, _, code := f.e.do("export", "verify", "--receipts", receiptsFile, passportFile)
		if code != 1 || !strings.Contains(out, "fail  delegation") || !strings.Contains(out, "revoked") {
			t.Errorf("revoked middle receipt: exit %d\n%s", code, out)
		}
	})
}

// receiptLaunchRecord is a launch log line with the chain members.
type receiptLaunchRecord struct {
	Event      string   `json:"event"`
	LaunchID   string   `json:"launch_id"`
	TagID      string   `json:"tag_id"`
	Receipt    string   `json:"receipt"`
	Chain      string   `json:"chain"`
	ChainDepth int      `json:"chain_depth"`
	SubAgent   string   `json:"sub_agent"`
	Receipts   []string `json:"receipts"`
}

func readLaunchLog(t *testing.T, e *env) []receiptLaunchRecord {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(e.active), "launches.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []receiptLaunchRecord
	for _, line := range strings.Split(string(data), "\n") {
		var r receiptLaunchRecord
		if line != "" && json.Unmarshal([]byte(line), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}
