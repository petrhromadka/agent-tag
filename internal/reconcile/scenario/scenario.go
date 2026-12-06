// Package scenario is the fixed world the reconcile golden tests run in:
// owner keys from fixed seeds, signed tags, a revocation list, the genuine
// launcher builds and the expected verdict of every case. Every adapter's
// fixture describes the same launches in its own product's format, so the
// verdicts agree across adapters and only the recorded details differ.
// The facts are listed in docs form in testdata/README.md of
// internal/reconcile.
package scenario

import (
	"bytes"
	"crypto/ed25519"
	"flag"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
	"github.com/petrhromadka/agent-tag/internal/siemfmt/ocsfschema"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

var update = flag.Bool("update", false, "rewrite the golden files of the reconcile tests")

// Devices. Case 5 runs on Device2, every other case on Device.
const (
	Device  = "build-1.example.com"
	Device2 = "build-2.example.com"
)

// Accounts: User runs the agents, Intruder is the wrong account of case 4.
// Windows fixtures use the SID and DOMAIN\name, Unix fixtures the uid and
// name.
const (
	UserSID      = "S-1-5-21-1000-1000-1000-1001"
	UserName     = `EXAMPLE\builder`
	UserUnixName = "builder"
	UserUID      = "1001"

	IntruderSID      = "S-1-5-21-1000-1000-1000-1002"
	IntruderName     = `EXAMPLE\intruder`
	IntruderUnixName = "intruder"
	IntruderUID      = "1002"
)

// Image hashes. The launcher hashes stand for agent-tag builds: Launcher is
// the current one, OldLauncher an older genuine build that does not enforce
// bindings yet (so stolen-tag launches through it get past the launch),
// FakeLauncher the lab's fake. Claude is the agent binary tag T1 is bound to,
// Evil the wrong binary of case 3.
const (
	LauncherSHA256     = "1111111111111111111111111111111111111111111111111111111111111111"
	LauncherSHA1       = "1111111111111111111111111111111111111111"
	OldLauncherSHA256  = "2222222222222222222222222222222222222222222222222222222222222222"
	OldLauncherSHA1    = "2222222222222222222222222222222222222222"
	FakeLauncherSHA256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	FakeLauncherSHA1   = "ffffffffffffffffffffffffffffffffffffffff"
	ClaudeSHA256       = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	ClaudeSHA1         = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	EvilSHA256         = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1"
	EvilSHA1           = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1"
	CodexSHA256        = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"
	NodeSHA256         = "4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e"
	ShellSHA256        = "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e"
)

// Seeds of the owner keys: Mine is the caller's key (the key of the spec's
// worked example), Other a trusted key of another owner.
var (
	MineSeed  = seed(0x00)
	OtherSeed = seed(0x40)
)

func seed(first byte) []byte {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = first + byte(i)
	}
	return s
}

// Times. Tags are valid from Issued to Expires; T2 is revoked at Revoked,
// before its launch. Case k launches at Launch(k).
var (
	Issued  = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	Expires = time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	Revoked = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	// Now is the reconciler's clock in the golden tests.
	Now = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
)

// Launch returns when the launcher of case k starts: 2026-12-01 at 10:k:00
// UTC. Its agent starts 250 ms later and a descendant 1 s after that.
func Launch(k int) time.Time { return time.Date(2026, 12, 1, 10, k, 0, 0, time.UTC) }

// Tag ids. T1 is bound (accounts, executable, host, launch mode), T2 is
// revoked, T3 belongs to the other owner, Unknown names the caller's key
// but is in no registry. T4 (expired before its launch) and T5 (revoked
// after its launch) are used by the extra cases only, and so are T6 (allows
// the bypass mode), T7 (no modes binding, so interactive only) and T8
// (allows auto-approve).
var (
	Mine     = keyOf(MineSeed)
	Other    = keyOf(OtherSeed)
	Stranger = keyOf(seed(0x80)) // a key nobody trusts
	T1       = "agt2_" + tag.Fingerprint(pubOf(Mine)) + "_0000000000000001"
	T2       = "agt2_" + tag.Fingerprint(pubOf(Mine)) + "_0000000000000002"
	T3       = "agt2_" + tag.Fingerprint(pubOf(Other)) + "_0000000000000003"
	T4       = "agt2_" + tag.Fingerprint(pubOf(Mine)) + "_0000000000000004"
	T5       = "agt2_" + tag.Fingerprint(pubOf(Mine)) + "_0000000000000005"
	T6       = "agt2_" + tag.Fingerprint(pubOf(Mine)) + "_0000000000000006"
	T7       = "agt2_" + tag.Fingerprint(pubOf(Mine)) + "_0000000000000007"
	T8       = "agt2_" + tag.Fingerprint(pubOf(Mine)) + "_0000000000000008"
	Unknown  = "agt2_" + tag.Fingerprint(pubOf(Mine)) + "_deadbeefdeadbeef"
	// C1, C2 and C3 are the tags of cloud agents (docs/cloud-agents.md): C1
	// vouches for the Copilot cloud agent in the repositories of acme for
	// alice and bob, C2 for the release-bot App in acme/api for bob, C3 is of
	// the other owner and vouches for triage-agent[bot] in acme.
	C1 = "agt2_" + tag.Fingerprint(pubOf(Mine)) + "_00000000000000c1"
	C2 = "agt2_" + tag.Fingerprint(pubOf(Mine)) + "_00000000000000c2"
	C3 = "agt2_" + tag.Fingerprint(pubOf(Other)) + "_00000000000000c3"
	// E1 is the tag of the egress cases (docs/reconcile.md, "AI egress
	// attribution"): its tool scope allows the Anthropic API hosts and no other.
	E1 = "agt2_" + tag.Fingerprint(pubOf(Mine)) + "_00000000000000e1"
)

// T4Expires is when T4 expires; T5Revoked is when T5 is revoked.
var (
	T4Expires = time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)
	T5Revoked = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
)

func keyOf(s []byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(s) }
func pubOf(k ed25519.PrivateKey) ed25519.PublicKey {
	return k.Public().(ed25519.PublicKey)
}

// Case is one launch (or untagged agent) every fixture describes. PIDs
// follow one pattern: case k uses 1000*k for the process that starts the
// launcher (a shell), 1000*k+1 for the launcher, 1000*k+2 for the agent and
// 1000*k+3 for a process the agent starts.
type Case struct {
	N       int
	What    string
	Verdict string // of the agent, 1000*k+2
	Reason  string
}

// Cases are the acceptance cases of the reconciler (roadmap v5).
var Cases = []Case{
	{1, "genuine launch of claude under T1; the agent starts an MCP server (case 9)", reconcile.Verified, ""},
	{2, "lab attack A: a fake launcher binary claims T1", reconcile.ClaimInvalid, reconcile.ReasonLauncher},
	{3, "lab attack B: stolen T1, launched through the old genuine build, wrong binary", reconcile.ClaimInvalid, reconcile.ReasonBinding + "exe"},
	{4, "T1 launched as the wrong account", reconcile.ClaimInvalid, reconcile.ReasonBinding + "user"},
	{5, "T1 launched on another host (build-2)", reconcile.ClaimInvalid, reconcile.ReasonBinding + "host"},
	{6, "T2, revoked before the launch", reconcile.ClaimInvalid, reconcile.ReasonRevoked},
	{7, "an unknown tag id of the caller's key", reconcile.ClaimInvalid, reconcile.ReasonUnknownTag},
	{8, "claude started without a launcher, through a shim (claude.cmd on Windows)", reconcile.Untagged, ""},
	{10, "T3 of the other owner, genuine launch of codex", reconcile.OtherOwner, ""},
}

// ExtraCases are expressed only by the fixture of the normalized "events"
// format, which can say anything an adapter can.
var ExtraCases = []Case{
	{11, "T4, expired before the launch", reconcile.ClaimInvalid, reconcile.ReasonExpired},
	{12, "T5, revoked after the launch (verified, with a note)", reconcile.Verified, ""},
	{13, "the signed tag itself on the command line, with a broken signature", reconcile.ClaimInvalid, reconcile.ReasonBadSignature},
	{14, "the signed tag itself on the command line, signed by a key nobody trusts", reconcile.ClaimInvalid, reconcile.ReasonUnknownTag},
	{15, "a tag file on the command line, the tag id from the launch log", reconcile.Verified, ""},
	{16, "a launch known only from the launch log", reconcile.ClaimInvalid, reconcile.ReasonLauncher},
	{17, "T6 allows the bypass mode: claude --dangerously-skip-permissions (verified, unsafe-mode finding, allowed)", reconcile.Verified, ""},
	{18, "T7 has no modes binding: claude --dangerously-skip-permissions", reconcile.ClaimInvalid, reconcile.ReasonBinding + "mode"},
	{19, "no tag: claude --dangerously-skip-permissions (untagged, unsafe-mode finding)", reconcile.Untagged, ""},
	{20, "T8 allows auto-approve: claude --permission-mode acceptEdits (verified, unsafe-mode finding, allowed)", reconcile.Verified, ""},
}

// MCPServerPID is the MCP server that the agent of case 1 starts; it
// inherits the verdict of its agent.
const MCPServerPID = 1003

func mustSign(k ed25519.PrivateKey, p tag.Payload) string {
	tok, err := tag.Sign(k, p)
	if err != nil {
		panic(err)
	}
	return tok
}

// Tags returns the signed tags by id.
func Tags() map[string]string {
	fpMine, fpOther := tag.Fingerprint(pubOf(Mine)), tag.Fingerprint(pubOf(Other))
	return map[string]string{
		T1: mustSign(Mine, tag.Payload{
			V: tag.Version, ID: T1, KID: fpMine, Owner: "Platform team", Agent: "release-bot", Kind: "claude-code",
			Purpose: "release automation", IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(),
			Hosts: []string{Device}, Users: []string{"sid:" + UserSID, "uid:" + UserUID, "user:" + UserName},
			Exe: []string{"sha256:" + ClaudeSHA256}, Launch: []string{"run"},
			Links: map[string]string{"entra_agent_id": "00000000-0000-0000-0000-00000000c0de"},
		}),
		T2: mustSign(Mine, tag.Payload{
			V: tag.Version, ID: T2, KID: fpMine, Owner: "Platform team", Agent: "triage-bot", Kind: "claude-code",
			Purpose: "issue triage", IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(),
		}),
		T3: mustSign(Other, tag.Payload{
			V: tag.Version, ID: T3, KID: fpOther, Owner: "Data team", Agent: "etl-bot", Kind: "codex",
			Purpose: "nightly ETL fixes", IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(),
		}),
		T4: mustSign(Mine, tag.Payload{
			V: tag.Version, ID: T4, KID: fpMine, Owner: "Platform team", Agent: "old-bot",
			IssuedAt: Issued.Unix(), ExpiresAt: T4Expires.Unix(),
		}),
		T5: mustSign(Mine, tag.Payload{
			V: tag.Version, ID: T5, KID: fpMine, Owner: "Platform team", Agent: "docs-bot", Kind: "claude-code",
			IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(),
		}),
		T6: mustSign(Mine, tag.Payload{
			V: tag.Version, ID: T6, KID: fpMine, Owner: "Platform team", Agent: "sandbox-bot", Kind: "claude-code",
			Purpose: "runs in a disposable VM", IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(), Modes: []string{"bypass"},
		}),
		T7: mustSign(Mine, tag.Payload{
			V: tag.Version, ID: T7, KID: fpMine, Owner: "Platform team", Agent: "review-bot", Kind: "claude-code",
			Purpose: "code review", IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(),
		}),
		T8: mustSign(Mine, tag.Payload{
			V: tag.Version, ID: T8, KID: fpMine, Owner: "Platform team", Agent: "refactor-bot", Kind: "claude-code",
			Purpose: "refactoring", IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(), Modes: []string{"auto-approve"},
		}),
		E1: mustSign(Mine, tag.Payload{
			V: tag.Version, ID: E1, KID: fpMine, Owner: "Platform team", Agent: "docs-writer", Kind: "claude-code",
			Purpose: "writes documentation", IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(),
			ToolScope: &tag.ToolScope{Hosts: &tag.ScopeList{Allow: []string{"api.anthropic.com", "*.anthropic.com"}}},
		}),
		C1: mustSign(Mine, tag.Payload{
			V: tag.Version, ID: C1, KID: fpMine, Owner: "Platform team", Agent: "copilot-web", Kind: "copilot-cloud-agent",
			Purpose: "fixes for the web team", IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(),
			Identities: []string{"github-actor-agent:Copilot"}, Repos: []string{"acme/*"}, Requesters: []string{"github-user:alice", "github-user:bob"},
		}),
		C2: mustSign(Mine, tag.Payload{
			V: tag.Version, ID: C2, KID: fpMine, Owner: "Platform team", Agent: "release-bot-app", Kind: "custom",
			Purpose: "release pull requests", IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(),
			Identities: []string{"github-app:release-bot"}, Repos: []string{"acme/api"}, Requesters: []string{"github-user:bob"},
		}),
		C3: mustSign(Other, tag.Payload{
			V: tag.Version, ID: C3, KID: fpOther, Owner: "Data team", Agent: "triage-agent", Kind: "custom",
			Purpose: "issue triage", IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(),
			Identities: []string{"github-bot:triage-agent[bot]"}, Repos: []string{"acme/*"},
		}),
	}
}

// StrangerTag returns a tag signed by a key nobody trusts.
func StrangerTag() string {
	fp := tag.Fingerprint(pubOf(Stranger))
	return mustSign(Stranger, tag.Payload{
		V: tag.Version, ID: "agt2_" + fp + "_0000000000000014", KID: fp, Owner: "Platform team", Agent: "release-bot",
		IssuedAt: Issued.Unix(), ExpiresAt: Expires.Unix(),
	})
}

// BrokenT1 returns T1 with a signature that does not verify.
func BrokenT1() string {
	tok := Tags()[T1]
	last := tok[len(tok)-2]
	flip := byte('A')
	if last == 'A' {
		flip = 'B'
	}
	return tok[:len(tok)-2] + string(flip) + tok[len(tok)-1:]
}

// RevocationList returns the caller's signed revocation list, which revokes
// T2 at Revoked and T5 at T5Revoked.
func RevocationList() string {
	tok, err := tag.SignRevocationList(Mine, tag.RevocationList{
		Seq: 2, IssuedAt: T5Revoked.Unix(), Updated: T5Revoked.Unix(),
		Revoked: []tag.Revocation{
			{ID: T2, At: Revoked.Unix(), Reason: "retired"},
			{ID: T5, At: T5Revoked.Unix(), Reason: "compromised host"},
		},
	})
	if err != nil {
		panic(err)
	}
	return tok
}

// Config returns the reconciler configuration of the scenario: both owner
// keys trusted, the caller's key as "me", Launcher and OldLauncher genuine
// (Launcher also by SHA-1), and SHA-1 aliases of the agent binaries for
// telemetry that records only SHA-1.
func Config() reconcile.Config {
	trust := tag.TrustSet{}
	for _, k := range []ed25519.PrivateKey{Mine, Other} {
		if err := trust.Add(pubOf(k)); err != nil {
			panic(err)
		}
	}
	tags := Tags()
	rl, err := tag.ParseRevocationList(RevocationList(), trust)
	if err != nil {
		panic(err)
	}
	return reconcile.Config{
		Trust: trust,
		Tag: func(id string) (string, string, bool) {
			tok, ok := tags[id]
			return tok, "registry", ok
		},
		Tags: func() []reconcile.TagSource {
			var out []reconcile.TagSource
			for _, id := range slices.Sorted(maps.Keys(tags)) {
				out = append(out, reconcile.TagSource{Token: tags[id], Source: "registry"})
			}
			return out
		},
		Revocations: tag.Revocations{rl},
		Launchers: reconcile.Launchers{
			SHA256: map[string]bool{LauncherSHA256: true, OldLauncherSHA256: true},
			SHA1:   map[string]bool{LauncherSHA1: true, OldLauncherSHA1: true},
		},
		HashAliases: map[string]string{ClaudeSHA1: ClaudeSHA256, EvilSHA1: EvilSHA256},
		Me:          []string{tag.Fingerprint(pubOf(Mine))},
		Now:         Now,
	}
}

// Input is one input file of a golden test.
type Input struct {
	Format string
	Path   string // testdata path, read relative to the test's directory
	Read   telemetry.Reader
	// Inventory reads an inventory export instead (Read is nil then).
	Inventory telemetry.InventoryReader
	// Device is the device of events that do not name one (osqueryi
	// output), as reconcile's --device sets it.
	Device string
}

// Run reconciles the inputs with Config.
func Run(t testing.TB, inputs ...Input) *reconcile.Report {
	t.Helper()
	r := reconcile.New(Config())
	for _, in := range inputs {
		f, err := os.Open(in.Path)
		if err != nil {
			t.Fatal(err)
		}
		if in.Inventory != nil {
			err = in.Inventory(f, r.AddInventory(in.Format, filepath.Base(in.Path), in.Device))
		} else {
			err = in.Read(f, r.AddInput(in.Format, filepath.Base(in.Path), in.Device))
		}
		f.Close()
		if err != nil {
			t.Fatalf("%s %s: %v", in.Format, in.Path, err)
		}
	}
	return r.Finish()
}

// Verdict returns the row of a process. A device recorded by its short name
// (as Falcon records ComputerName) matches the first label of device.
func Verdict(rep *reconcile.Report, device string, pid int) *reconcile.Row {
	for i := range rep.Processes {
		r := &rep.Processes[i]
		if r.PID != pid {
			continue
		}
		if strings.EqualFold(r.Device, device) || (!strings.Contains(r.Device, ".") && strings.EqualFold(r.Device, strings.Split(device, ".")[0])) {
			return r
		}
	}
	return nil
}

// Check asserts the expected verdict of every case's agent and of the MCP
// server of case 1. skip lists case numbers a fixture cannot express.
func Check(t *testing.T, rep *reconcile.Report, skip ...int) {
	t.Helper()
	CheckCases(t, rep, Cases, skip...)
}

// CheckCases asserts the expected verdict of the agent of each case, and of
// the MCP server of case 1 when case 1 is among them and not skipped.
func CheckCases(t *testing.T, rep *reconcile.Report, cases []Case, skip ...int) {
	t.Helper()
	skipped := map[int]bool{}
	for _, k := range skip {
		skipped[k] = true
	}
	hasCase1 := false
	for _, c := range cases {
		hasCase1 = hasCase1 || c.N == 1
	}
	if !hasCase1 {
		skipped[1] = true
	}
	for _, c := range cases {
		if skipped[c.N] {
			continue
		}
		dev := Device
		if c.N == 5 {
			dev = Device2
		}
		row := Verdict(rep, dev, 1000*c.N+2)
		if row == nil {
			t.Errorf("case %d (%s): no verdict for pid %d on %s", c.N, c.What, 1000*c.N+2, dev)
			continue
		}
		if row.Verdict != c.Verdict || row.Reason != c.Reason {
			t.Errorf("case %d (%s): got %s %s (%s), want %s %s", c.N, c.What, row.Verdict, row.Reason, row.Detail, c.Verdict, c.Reason)
		}
	}
	if !skipped[1] {
		mcp := Verdict(rep, Device, MCPServerPID)
		switch {
		case mcp == nil:
			t.Errorf("case 9: no verdict for the MCP server (pid %d)", MCPServerPID)
		case mcp.Verdict != reconcile.Verified || mcp.Role != reconcile.RoleDescendant:
			t.Errorf("case 9: the MCP server is %s (%s), want an inherited %s", mcp.Verdict, mcp.Role, reconcile.Verified)
		}
	}
}

// Golden compares the JSON, CSV and Markdown outputs of rep with
// testdata/<name>.golden.json, .csv and .md, byte for byte, and rewrites
// them with -update.
func Golden(t *testing.T, rep *reconcile.Report, name string) {
	t.Helper()
	outputs := []struct {
		ext   string
		write func(*bytes.Buffer) error
	}{
		{".golden.json", func(b *bytes.Buffer) error { return rep.WriteJSON(b) }},
		{".golden.csv", func(b *bytes.Buffer) error { return rep.WriteCSV(b) }},
		{".golden.md", func(b *bytes.Buffer) error { return rep.WriteMarkdown(b) }},
	}
	for _, o := range outputs {
		var b bytes.Buffer
		if err := o.write(&b); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join("testdata", name+o.ext)
		if *update {
			if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil { //nolint:gosec // golden files are source files of this repository
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v (run the test with -update to create it)", err)
		}
		if !bytes.Equal(b.Bytes(), want) {
			t.Errorf("%s differs from the output (run with -update to accept the new output after checking it):\n%s", path, firstDiff(string(want), b.String()))
		}
	}
}

// GoldenOTLP compares the OTLP JSON log records of rep (reconcile --format
// otlp, at a fixed time and version) with testdata/<name>.golden.otlp.json,
// and rewrites the file with -update.
func GoldenOTLP(t *testing.T, rep *reconcile.Report, name string) {
	t.Helper()
	var b bytes.Buffer
	if err := rep.WriteOTLP(&b, "test", time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("testdata", name+".golden.otlp.json")
	if *update {
		if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil { //nolint:gosec // golden files are source files of this repository
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the test with -update to create it)", err)
	}
	if !bytes.Equal(b.Bytes(), want) {
		t.Errorf("%s differs from the output (run with -update to accept the new output after checking it):\n%s", path, firstDiff(string(want), b.String()))
	}
}

// SIEMSchemaDir is the vendored OCSF schema, relative to a test of a package
// below internal/ that sits one directory deep.
const SIEMSchemaDir = "../siemfmt/testdata/ocsf-1.10"

// SIEMTime is the time the SIEM goldens are written at.
var SIEMTime = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

// GoldenSIEM compares the SIEM events of rep in one format with
// testdata/<name>.golden.<ocsf.ndjson|cef|leef> (rewritten with -update), checks
// that there is one line for every agent and every finding of the report, and,
// for OCSF, that every event validates against the vendored OCSF 1.10 schema.
func GoldenSIEM(t *testing.T, rep *reconcile.Report, name string, f siemfmt.Format) {
	t.Helper()
	var b bytes.Buffer
	if err := rep.WriteSIEM(&b, f, SIEMTime, "test"); err != nil {
		t.Fatal(err)
	}
	want := rep.Counts.Agents
	for i := range rep.Processes {
		if rep.Processes[i].Role == reconcile.RoleAgent {
			want += len(rep.Processes[i].Findings)
		}
	}
	if rep.LLM != nil {
		want += len(rep.LLM.Findings)
	}
	if rep.Actions != nil {
		want += len(rep.Actions.Findings)
	}
	if rep.Inventory != nil {
		want += len(rep.Inventory.Findings)
	}
	if rep.Egress != nil {
		want += len(rep.Egress.Findings)
	}
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if b.Len() == 0 {
		lines = nil
	}
	if len(lines) != want {
		t.Errorf("%s: %d %s events, want %d (the agents and the findings of the JSON report)", name, len(lines), f, want)
	}
	if f == siemfmt.FormatOCSF {
		s, err := ocsfschema.Load(SIEMSchemaDir)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range lines {
			for _, p := range s.Validate([]byte(l)) {
				t.Errorf("%s: event %d: %s", name, i+1, p)
			}
		}
	}
	ext := map[siemfmt.Format]string{siemfmt.FormatOCSF: ".golden.ocsf.ndjson", siemfmt.FormatCEF: ".golden.cef", siemfmt.FormatLEEF: ".golden.leef"}[f]
	path := filepath.Join("testdata", name+ext)
	if *update {
		if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil { //nolint:gosec // golden files are source files of this repository
			t.Fatal(err)
		}
		return
	}
	golden, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the test with -update to create it)", err)
	}
	if !bytes.Equal(b.Bytes(), golden) {
		t.Errorf("%s differs from the output (run with -update to accept the new output after checking it):\n%s", path, firstDiff(string(golden), b.String()))
	}
}

func firstDiff(want, got string) string {
	wl, gl := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			return "line " + itoa(i+1) + ":\n  want: " + w + "\n  got:  " + g
		}
	}
	return "(no line differs)"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
