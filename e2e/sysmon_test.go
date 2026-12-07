package e2e

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
)

// sysmonLog is the event log Sysmon writes to.
const sysmonLog = "Microsoft-Windows-Sysmon/Operational"

// sysmonSkip skips the test, or fails it when AGENT_TAG_REQUIRE_SYSMON is
// set (CI sets it on the Windows job, where a missing prerequisite is a
// broken job, not a reason to skip).
func sysmonSkip(t *testing.T, format string, args ...any) {
	t.Helper()
	if os.Getenv("AGENT_TAG_REQUIRE_SYSMON") != "" {
		t.Fatalf(format+", and AGENT_TAG_REQUIRE_SYSMON is set", args...)
	}
	t.Skipf(format, args...)
}

// sysmonHas reports whether Sysmon has logged an event of this id for this
// process id.
func sysmonHas(eventID, pid int) bool {
	q := "/q:*[System[(EventID=" + strconv.Itoa(eventID) + ")] and EventData[Data[@Name='ProcessId']='" + strconv.Itoa(pid) + "']]"
	out, err := exec.Command("wevtutil", "qe", sysmonLog, q, "/c:1", "/f:xml").Output()
	return err == nil && strings.Contains(string(out), "<Event")
}

// sysmonText returns Sysmon's text rendering of the events of one process,
// for the log of a failure.
func sysmonText(pid int) string {
	q := "/q:*[EventData[Data[@Name='ProcessId']='" + strconv.Itoa(pid) + "']]"
	out, err := exec.Command("wevtutil", "qe", sysmonLog, q, "/c:20", "/f:text").CombinedOutput()
	if err != nil {
		return "wevtutil: " + err.Error() + "\n" + string(out)
	}
	return string(out)
}

// chainsawDetection is one detection of 'chainsaw hunt --json'.
type chainsawDetection struct {
	Name     string `json:"name"`
	ID       string `json:"id"`
	Level    string `json:"level"`
	Document struct {
		Data struct {
			Event struct {
				System struct {
					EventID int `json:"EventID"`
				} `json:"System"`
				EventData struct {
					ProcessID   int    `json:"ProcessId"`
					Image       string `json:"Image"`
					CommandLine string `json:"CommandLine"`
					QueryName   string `json:"QueryName"`
					Target      string `json:"TargetFilename"`
				} `json:"EventData"`
			} `json:"Event"`
		} `json:"data"`
	} `json:"document"`
}

func (d chainsawDetection) pid() int      { return d.Document.Data.Event.EventData.ProcessID }
func (d chainsawDetection) image() string { return d.Document.Data.Event.EventData.Image }

// ruleCopy copies a Sigma rule of rules/sigma into dir, replacing each
// placeholder with its list of replacement lines, and returns the rule's id.
func ruleCopy(t *testing.T, dir, name string, replace map[string][]string) string {
	t.Helper()
	text := string(readFile(t, filepath.Join("..", "rules", "sigma", name)))
	for placeholder, with := range replace {
		if !strings.Contains(text, placeholder) {
			t.Fatalf("%s no longer holds the placeholder %s", name, placeholder)
		}
		text = strings.ReplaceAll(text, placeholder, strings.Join(with, "\n            - "))
	}
	writeFile(t, filepath.Join(dir, name), text)
	m := regexp.MustCompile(`(?m)^id: (\S+)$`).FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("%s has no id", name)
	}
	return m[1]
}

// TestSysmonChainsaw is the acceptance test of the Sigma rules against
// recorded Windows telemetry (roadmap v8). On a Windows machine with Sysmon
// installed with rules/sysmon/agent-tag-sysmon.xml it runs the four
// scenarios of TestScan, a refused launch of a revoked tag and a custom
// program that resolves a model API host, exports the Sysmon log to an EVTX
// file and hunts through it with Chainsaw and the Sigma rules of
// rules/sigma, with the launcher hashes of the genuine builds filled in:
//
//  1. the genuine launch: no alert for the launcher or for its agent;
//  2. the lab's fake launcher: the launcher hash rule fires for it (the
//     agent it starts looks tagged to Sigma, which only reads the parent);
//  3. the stolen tag run through an older build the owner vouches for: no
//     rule fires, because the build is published and its agent is unknown
//     to the catalog; only reconcile finds the binding mismatch;
//  4. an untagged claude: the untagged rule fires;
//  5. a refused launch of a revoked tag: the revoked id rule fires;
//  6. a custom program that resolves api.anthropic.com: the egress rule
//     fires, and does not for the same program named chrome.exe;
//  7. a stub that writes .claude\settings.json: the agent configuration rule
//     fires, and does not for the same stub named claude.exe.
//
// It needs AGENT_TAG_SYSMON=1, a Chainsaw binary in AGENT_TAG_CHAINSAW and
// its mapping file (sigma-event-logs-all.yml) in AGENT_TAG_CHAINSAW_MAPPING,
// and an administrator (wevtutil reads the Sysmon log). With
// AGENT_TAG_SYSMON_ARTIFACTS set to a directory it also leaves the EVTX file
// and the detections there. With AGENT_TAG_REQUIRE_SYSMON set a missing
// prerequisite fails the test instead of skipping it.
func TestSysmonChainsaw(t *testing.T) {
	if runtime.GOOS != "windows" || os.Getenv("AGENT_TAG_SYSMON") != "1" {
		t.Skip("needs Windows with Sysmon and AGENT_TAG_SYSMON=1")
	}
	chainsaw, mapping := os.Getenv("AGENT_TAG_CHAINSAW"), os.Getenv("AGENT_TAG_CHAINSAW_MAPPING")
	if chainsaw == "" || !exists(chainsaw) {
		sysmonSkip(t, "AGENT_TAG_CHAINSAW does not name a chainsaw binary (%q)", chainsaw)
	}
	if mapping == "" || !exists(mapping) {
		sysmonSkip(t, "AGENT_TAG_CHAINSAW_MAPPING does not name a mapping file (%q)", mapping)
	}
	if out, err := exec.Command("wevtutil", "gl", sysmonLog).CombinedOutput(); err != nil {
		sysmonSkip(t, "the Sysmon event log is not readable (is Sysmon installed, and are you an administrator?): %v\n%s", err, out)
	}

	// The scenarios. Every process has its own image file, so that the
	// events can be told apart by process id and image name.
	bin := buildBinary(t)
	e := newEnv(t, bin)
	kid := e.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	claude := fakeAgent(t, "claude")
	id, _ := e.issue("--kind", "claude-code", "--purpose", "e2e", "--ttl", "1h", "--this-user", "--exe-file", claude, "--host", host, "--launch", "run")
	fake := buildStub(t, "fake", "agent-tag")
	old := buildStub(t, "old", "agent-tag")
	evil := buildStub(t, "evil", "evil")
	helper := buildStub(t, "detach", "detach-helper")
	forgedAgent, untaggedAgent := fakeAgent(t, "claude"), fakeAgent(t, "claude")

	s := newStubs(t)
	genuineCmd := e.cmd("run", "--tag", id, "--", claude)
	genuine := s.start("genuine", genuineCmd)
	forgedCmd := exec.Command(fake, "run", "--tag", id, "--", forgedAgent)
	forged := s.start("forged", forgedCmd)
	stolenCmd := exec.Command(old, "run", "--tag", id, "--", evil)
	stolen := s.start("stolen", stolenCmd)
	untagged := s.start("untagged", detached(helper, untaggedAgent))
	// Every other agent of the catalog that has a Windows image name, started
	// without a launcher: the untagged rule must fire for each of them, so a
	// catalog entry that the generated rules miss fails here.
	catalogUntagged := map[string]int{}
	for _, a := range catalog.Default().Agents {
		if a.IsRunner() {
			continue // a runner is a server, in the runner rules and in no untagged-agent rule
		}
		for _, n := range a.ProcessNames {
			if strings.HasSuffix(n, ".exe") && !strings.EqualFold(n, "claude.exe") {
				catalogUntagged[n] = s.start("untagged-"+a.Kind, detached(helper, fakeAgent(t, strings.TrimSuffix(n, ".exe"))))
				break
			}
		}
	}
	// wrap, the launch an IDE's process wrapper setting makes: the agent is the
	// launcher's child, as with run, and is tagged.
	wrapID, _ := e.issue("--kind", "claude-code", "--purpose", "e2e", "--ttl", "1h", "--launch", "wrap")
	wrappedAgent := fakeAgent(t, "claude")
	wrapCmd := e.cmd("wrap", "--tag", wrapID, "--", wrappedAgent)
	wrapped := s.start("wrapped", wrapCmd)

	// Permission bypass: an untagged claude started with the flag, and the same flag on a claude that
	// the genuine launcher starts for a tag whose modes binding allows it. The first is the s1ngularity
	// shape, the second a start the owner signed for.
	const bypassFlag = "--dangerously-skip-permissions"
	unsafeUntagged := s.start("unsafe-untagged", detached(helper, fakeAgent(t, "claude"), bypassFlag))
	// The same bypass with its value in quotes, as cmd.exe leaves it on the command line.
	const quotedFlag = `--permission-mode "bypassPermissions"`
	unsafeQuoted := s.start("unsafe-quoted", detachedRaw(helper, fakeAgent(t, "claude"), quotedFlag))
	bypassAgent := fakeAgent(t, "claude")
	bypassID, _ := e.issue("--kind", "claude-code", "--purpose", "e2e", "--ttl", "1h", "--this-user", "--exe-file", bypassAgent, "--mode", "bypass")
	unsafeVerifiedCmd := e.cmd("run", "--tag", bypassID, "--", bypassAgent, bypassFlag)
	unsafeVerified := s.start("unsafe-verified", unsafeVerifiedCmd)

	// A tag that is revoked: the genuine launcher refuses it (exit 125), and
	// the attempt is on its command line all the same.
	revoked, _ := e.issue("--kind", "claude-code", "--ttl", "1h")
	e.mustDo("revoke", revoked, "--reason", "e2e")
	refusedCmd := e.cmd("run", "--tag", revoked, "--", claude)
	if err := refusedCmd.Start(); err != nil {
		t.Fatal(err)
	}
	refusedPID := refusedCmd.Process.Pid
	if err := refusedCmd.Wait(); err == nil {
		t.Fatal("the launch of a revoked tag succeeded")
	} else if ee := (*exec.ExitError)(nil); !errors.As(err, &ee) || ee.ExitCode() != 125 {
		t.Fatalf("the launch of a revoked tag: %v, want exit code 125", err)
	}

	// A custom program that resolves a model API host, and the same program
	// under a browser's name.
	probe := filepath.Join(t.TempDir(), "llmprobe.exe")
	if out, err := exec.Command("go", "build", "-C", "..", "-buildvcs=false", "-o", probe, "./e2e/testdata/llmprobe").CombinedOutput(); err != nil {
		t.Fatalf("go build llmprobe: %v\n%s", err, out)
	}
	browser := filepath.Join(t.TempDir(), "chrome.exe")
	writeFile(t, browser, string(readFile(t, probe)))
	if err := os.Chmod(browser, 0o755); err != nil {
		t.Fatal(err)
	}
	// The probe stays alive after the lookup, until its input is closed:
	// Sysmon gets DNS queries from an event trace that can deliver them
	// seconds late, and a query that arrives after its process has exited is
	// logged without a process (ProcessGuid all zeros, Image
	// "<unknown process>"), which no rule can attribute. So the probes exit
	// only once Sysmon has logged their query.
	var probes []func()
	resolve := func(exe string) int {
		c := exec.Command(exe, "api.anthropic.com")
		in, err := c.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := c.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		c.Stderr = os.Stderr
		if err := c.Start(); err != nil {
			t.Fatalf("%s: %v", exe, err)
		}
		t.Cleanup(func() { _ = c.Process.Kill() })
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err != nil {
			t.Fatalf("%s: no output after the lookup: %v", exe, err)
		}
		t.Logf("%s: %s", filepath.Base(exe), strings.TrimSpace(line))
		probes = append(probes, func() {
			_ = in.Close()
			_ = c.Wait()
		})
		return c.Process.Pid
	}
	probePID, browserPID := resolve(probe), resolve(browser)

	// Agent configuration: a stub that writes .claude\settings.json (an install script planting a
	// hook) and the same stub under the agent's own name (the agent changing its settings). Both
	// write below a temporary directory: no real configuration is touched.
	cfgStub := filepath.Join(t.TempDir(), "cfgwrite.exe")
	if out, err := exec.Command("go", "build", "-C", "..", "-buildvcs=false", "-o", cfgStub, "./e2e/testdata/cfgwrite").CombinedOutput(); err != nil {
		t.Fatalf("go build cfgwrite: %v\n%s", err, out)
	}
	cfgAgent := filepath.Join(t.TempDir(), "claude.exe")
	writeFile(t, cfgAgent, string(readFile(t, cfgStub)))
	if err := os.Chmod(cfgAgent, 0o755); err != nil {
		t.Fatal(err)
	}
	runCfg := func(exe string) int {
		c := exec.Command(exe, t.TempDir())
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", exe, err, out)
		}
		return c.Process.Pid
	}
	cfgPID, cfgAgentPID := runCfg(cfgStub), runCfg(cfgAgent)

	// Wait for Sysmon, which writes its events a little after the fact: for
	// the process creation of every launcher and agent that its config
	// logs, and the DNS queries.
	expected := []struct {
		event, pid int
		what       string
	}{
		{1, genuineCmd.Process.Pid, "the genuine launcher"}, {1, genuine, "the genuine agent"},
		{1, forgedCmd.Process.Pid, "the fake launcher"}, {1, forged, "the fake launcher's agent"},
		{1, stolenCmd.Process.Pid, "the old build"},
		{1, untagged, "the untagged claude"},
		{1, wrapCmd.Process.Pid, "the wrap launcher"}, {1, wrapped, "the wrapped agent"},
		{1, unsafeUntagged, "the untagged claude with the bypass flag"},
		{1, unsafeQuoted, "the untagged claude with the quoted bypass flag"},
		{1, unsafeVerifiedCmd.Process.Pid, "the launcher of the allowed bypass"}, {1, unsafeVerified, "the claude with the allowed bypass flag"},
		{1, refusedPID, "the refused launch"},
		{22, probePID, "the llmprobe DNS query"}, {22, browserPID, "the chrome.exe DNS query"},
		{11, cfgPID, "the agent configuration written by a stub"}, {11, cfgAgentPID, "the agent configuration written by claude.exe"},
	}
	for image, pid := range catalogUntagged {
		expected = append(expected, struct {
			event, pid int
			what       string
		}{1, pid, "the untagged " + image})
	}
	deadline := time.Now().Add(90 * time.Second)
	for _, x := range expected {
		for !sysmonHas(x.event, x.pid) {
			if time.Now().After(deadline) {
				t.Fatalf("Sysmon has no event %d for %s (pid %d) after 90 s: is it installed with rules/sysmon/agent-tag-sysmon.xml?\n%s",
					x.event, x.what, x.pid, sysmonText(x.pid))
			}
			time.Sleep(500 * time.Millisecond)
		}
	}

	// Sysmon has logged the DNS queries with their processes alive: let the
	// probes exit.
	for _, release := range probes {
		release()
	}

	// Export the log.
	work := t.TempDir()
	evtx := filepath.Join(work, "sysmon.evtx")
	if out, err := exec.Command("wevtutil", "epl", sysmonLog, evtx, "/ow:true").CombinedOutput(); err != nil {
		t.Fatalf("wevtutil epl: %v\n%s", err, out)
	}

	// The rules, with the REPLACE placeholders filled in: the published
	// launcher builds (the genuine one, and the old one the owner vouches
	// for), the revoked tag id, and this key as the own key.
	rules := filepath.Join(work, "sigma")
	if err := os.Mkdir(rules, 0o755); err != nil {
		t.Fatal(err)
	}
	entries, err := filepath.Glob(filepath.Join("..", "rules", "sigma", "*.yml"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("no Sigma rules found: %v", err)
	}
	zeros := func(n int) string { return strings.Repeat("0", n) }
	published := []string{
		"'SHA256=" + strings.ToUpper(sha256File(t, bin)) + "'",
		"'SHA256=" + strings.ToUpper(sha256File(t, old)) + "'",
	}
	ids := map[string]string{}
	for _, f := range entries {
		name := filepath.Base(f)
		var replace map[string][]string
		switch name {
		case "agent-tag-launcher-hash-not-published.yml":
			replace = map[string][]string{"'SHA256=" + zeros(64) + "'": published}
		case "agent-tag-revoked-tag-id.yml":
			replace = map[string][]string{"'agt2_" + zeros(32) + "_" + zeros(16) + "'": {"'" + revoked + "'"}}
		case "foreign-agent-tag.yml":
			replace = map[string][]string{"'agt_000000000000_'": {"'agt_" + kid[:12] + "_'"}, "'agt2_000000000000'": {"'agt2_" + kid[:12] + "'"}}
		}
		ids[name] = ruleCopy(t, rules, name, replace)
	}

	// Hunt.
	detectionsFile := filepath.Join(work, "detections.json")
	hunt := exec.Command(chainsaw, "hunt", evtx, "-s", rules, "--mapping", mapping, "--json", "--output", detectionsFile)
	out, err := hunt.CombinedOutput()
	t.Logf("chainsaw hunt:\n%s", out)
	if err != nil {
		t.Fatalf("chainsaw hunt: %v", err)
	}
	var detections []chainsawDetection
	if err := json.Unmarshal(readFile(t, detectionsFile), &detections); err != nil {
		t.Fatalf("chainsaw output: %v", err)
	}

	if dir := os.Getenv("AGENT_TAG_SYSMON_ARTIFACTS"); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "sysmon.evtx"), string(readFile(t, evtx)))
		writeFile(t, filepath.Join(dir, "detections.json"), string(readFile(t, detectionsFile)))
	}

	// What fired, by rule file and process id.
	nameOf := map[string]string{}
	for file, rid := range ids {
		nameOf[rid] = strings.TrimSuffix(file, ".yml")
	}
	fired := map[string]map[int]chainsawDetection{}
	for _, d := range detections {
		rule := nameOf[d.ID]
		if rule == "" {
			rule = d.ID
		}
		if fired[rule] == nil {
			fired[rule] = map[int]chainsawDetection{}
		}
		fired[rule][d.pid()] = d
	}
	var failed bool
	fail := func(format string, args ...any) {
		failed = true
		t.Errorf(format, args...)
	}
	mustFire := func(rule string, pid int, image, what string) {
		d, ok := fired[rule][pid]
		if !ok {
			fail("%s did not fire for %s (pid %d)", rule, what, pid)
		} else if !strings.EqualFold(filepath.Base(strings.ReplaceAll(d.image(), `\`, "/")), image) {
			fail("%s fired for pid %d, but its image is %s, want %s", rule, pid, d.image(), image)
		}
	}
	mustStaySilent := func(rule string, pid int, what string) {
		if _, ok := fired[rule][pid]; ok {
			fail("%s fired for %s (pid %d), which is a valid or unknown-to-Sigma process", rule, what, pid)
		}
	}

	hash, untaggedRule := "agent-tag-launcher-hash-not-published", "untagged-ai-agent-windows"
	// 2. The fake launcher is not a published build.
	mustFire(hash, forgedCmd.Process.Pid, "agent-tag.exe", "the fake launcher")
	// 1. The genuine launch: no alert, only the informational inventory
	// rule, which proves that the events reached the rules.
	// The genuine wrap launch is the same: wrap starts the agent as its child.
	genuinePID, wrapPID := genuineCmd.Process.Pid, wrapCmd.Process.Pid
	mustFire("agent-tag-inventory", genuinePID, "agent-tag.exe", "the genuine launcher (inventory)")
	mustFire("agent-tag-inventory", wrapPID, "agent-tag.exe", "the genuine wrap launcher (inventory)")
	for _, pid := range []int{genuinePID, genuine, wrapPID, wrapped, unsafeVerifiedCmd.Process.Pid, unsafeVerified} {
		for rule, byPID := range fired {
			if d, ok := byPID[pid]; ok && d.Level != "info" {
				fail("%s (%s) fired for the genuine launch (pid %d, %s)", rule, d.Level, pid, d.image())
			}
		}
	}
	// 3. The stolen tag through the old build: nothing, by design.
	// 4. The untagged claude.
	mustFire(untaggedRule, untagged, "claude.exe", "the untagged claude")
	for image, pid := range catalogUntagged {
		mustFire(untaggedRule, pid, image, "the untagged "+image+" (a catalog agent)")
	}
	mustStaySilent(untaggedRule, genuine, "the genuine agent")
	mustStaySilent(untaggedRule, wrapped, "the agent of the genuine wrap launch")
	// 4b. The permission bypass flag: the rule fires for the untagged start, and stays silent for the
	// start that the genuine launcher made for a tag whose modes allow it.
	unsafeRule := "unsafe-permission-bypass-windows"
	mustFire(unsafeRule, unsafeUntagged, "claude.exe", "the untagged claude with "+bypassFlag)
	mustFire(unsafeRule, unsafeQuoted, "claude.exe", "the untagged claude with "+quotedFlag)
	mustStaySilent(unsafeRule, unsafeVerified, "the claude that a launcher started for a tag that allows the mode")
	for _, pid := range []int{genuine, wrapped, untagged, forged} {
		mustStaySilent(unsafeRule, pid, "an agent started without a permission flag")
	}
	// 5. The refused launch of a revoked tag.
	mustFire("agent-tag-revoked-tag-id", refusedPID, "agent-tag.exe", "the refused launch of a revoked tag")
	mustStaySilent(hash, refusedPID, "the refused launch (a genuine build)")
	mustStaySilent(hash, genuinePID, "the genuine launcher")
	mustStaySilent(hash, wrapPID, "the genuine wrap launcher")
	mustStaySilent(hash, stolenCmd.Process.Pid, "the old build the owner vouches for")
	// 6. The egress heuristic.
	mustFire("llm-egress-unknown-process", probePID, "llmprobe.exe", "the llmprobe DNS query")
	mustStaySilent("llm-egress-unknown-process", browserPID, "the DNS query of chrome.exe")
	// 7. Agent configuration: written by a stub, the rule fires; written by claude.exe, it stays silent.
	cfgRule := "agent-config-written-windows"
	mustFire(cfgRule, cfgPID, "cfgwrite.exe", "the stub that writes .claude\\settings.json")
	mustStaySilent(cfgRule, cfgAgentPID, "the agent writing its own settings")
	for _, pid := range []int{genuinePID, genuine, wrapPID, wrapped, untagged, forgedCmd.Process.Pid, probePID} {
		mustStaySilent(cfgRule, pid, "a process that wrote no agent configuration")
	}
	// Own key: the foreign key rule stays silent for every scenario.
	for _, pid := range []int{genuinePID, wrapPID, forgedCmd.Process.Pid, stolenCmd.Process.Pid, refusedPID} {
		mustStaySilent("foreign-agent-tag", pid, "a launch of this key's tag")
	}

	// What the rules say about the scenarios that Sigma cannot judge.
	t.Logf("stolen tag (old build pid %d, wrong binary pid %d): %s", stolenCmd.Process.Pid, stolen, firedBy(fired, stolenCmd.Process.Pid, stolen))
	t.Logf("fake launcher's agent (pid %d), which looks tagged to Sigma: %s", forged, firedBy(fired, forged))
	t.Logf("fake launcher (pid %d): %s", forgedCmd.Process.Pid, firedBy(fired, forgedCmd.Process.Pid))
	t.Logf("marker rule fired for pids: %v", pidsOf(fired["agent-tag-marker"]))

	if failed {
		t.Logf("all detections:")
		for _, d := range detections {
			t.Logf("  [%s] %s: event %d pid %d %s %s%s%s", d.Level, d.Name, d.Document.Data.Event.System.EventID, d.pid(), d.image(),
				d.Document.Data.Event.EventData.CommandLine, d.Document.Data.Event.EventData.QueryName, d.Document.Data.Event.EventData.Target)
		}
		for _, p := range []struct {
			pid  int
			what string
		}{{genuinePID, "genuine launcher"}, {genuine, "genuine agent"}, {unsafeUntagged, "untagged claude with the bypass flag"}, {unsafeQuoted, "untagged claude with the quoted bypass flag"}, {unsafeVerified, "claude with the allowed bypass flag"}, {wrapPID, "wrap launcher"}, {wrapped, "wrapped agent"}, {forgedCmd.Process.Pid, "fake launcher"}, {untagged, "untagged claude"}, {refusedPID, "refused launch"}, {probePID, "llmprobe"}} {
			t.Logf("raw Sysmon events of the %s (pid %d):\n%s", p.what, p.pid, sysmonText(p.pid))
		}
	}
}

// firedBy lists the rules that fired for any of the process ids.
func firedBy(fired map[string]map[int]chainsawDetection, pids ...int) string {
	var rules []string
	for rule, byPID := range fired {
		for _, pid := range pids {
			if _, ok := byPID[pid]; ok {
				rules = append(rules, rule+" (pid "+strconv.Itoa(pid)+")")
			}
		}
	}
	if len(rules) == 0 {
		return "no rule fired"
	}
	sort.Strings(rules)
	return strings.Join(rules, ", ")
}

func pidsOf(byPID map[int]chainsawDetection) []int {
	var pids []int
	for pid := range byPID {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	return pids
}
