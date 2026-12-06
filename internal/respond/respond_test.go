package respond

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/proc"
)

const sum = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"

var started = time.Date(2026, 12, 4, 10, 30, 0, 400_000_000, time.UTC)

// fake is a machine with one process, 4701, and a record of what was done to it.
type fake struct {
	proc        proc.Info
	hash        string
	alive       bool
	terminated  []bool // force of each call
	exitOnTerm  bool   // SIGTERM ends the process
	terminateEr error
}

func (f *fake) system() System {
	return System{
		Host: "build-1", Self: []int{99, 98}, Catalog: catalog.Default(), Sleep: func(time.Duration) {},
		Inspect: func(pid int) (proc.Info, error) {
			if pid != f.proc.PID || !f.alive {
				return proc.Info{}, errors.New("no such process")
			}
			return f.proc, nil
		},
		Hash:  func(string) (string, error) { return f.hash, nil },
		Alive: func(int) bool { return f.alive },
		Terminate: func(pid int, force bool) error {
			f.terminated = append(f.terminated, force)
			if f.exitOnTerm || force {
				f.alive = false
			}
			return f.terminateEr
		},
	}
}

func newFake() *fake {
	return &fake{proc: proc.Info{PID: 4701, Start: started, Exe: "/home/builder/.local/bin/claude", Name: "claude"}, hash: sum, alive: true}
}

func request() Request {
	return Request{Event: "agent-start", Host: "build-1", Verdict: "untagged", PID: 4701, Start: started, ExePath: "/home/builder/.local/bin/claude", ExeSHA256: sum}
}

func TestAct(t *testing.T) {
	for _, c := range []struct {
		name       string
		edit       func(*Request, *Policy, *fake)
		result     string
		reason     string // a part of the reason
		terminated int    // calls of Terminate
	}{
		{"flag", func(r *Request, p *Policy, f *fake) {}, Flagged, "", 0},
		{"kill, the agent exits on SIGTERM", func(r *Request, p *Policy, f *fake) { p.Action = Kill; f.exitOnTerm = true }, Killed, "", 1},
		{"kill, the agent has to be killed forcibly", func(r *Request, p *Policy, f *fake) { p.Action = Kill }, Killed, "forcibly", 2},
		{"kill, signalling fails", func(r *Request, p *Policy, f *fake) {
			p.Action = Kill
			f.terminateEr = errors.New("operation not permitted")
		}, Failed, "operation not permitted", 1},
		{"another verdict than the policy", func(r *Request, p *Policy, f *fake) { r.Verdict = "verified" }, Skipped, "verdict", 0},
		{"a gateway record", func(r *Request, p *Policy, f *fake) { r.Event = "" }, Skipped, "not a verdict about an agent process", 0},
		{"another machine", func(r *Request, p *Policy, f *fake) { r.Host = "build-2" }, Skipped, "this machine", 0},
		{"a fully qualified name of this machine", func(r *Request, p *Policy, f *fake) { r.Host = "BUILD-1.example.com" }, Flagged, "", 0},
		{"no hash", func(r *Request, p *Policy, f *fake) { r.ExeSHA256 = "" }, Skipped, "does not name a process", 0},
		{"process id 1", func(r *Request, p *Policy, f *fake) { r.PID = 1 }, Skipped, "does not name a process", 0},
		{"this response", func(r *Request, p *Policy, f *fake) { r.PID = 99 }, Skipped, "this response", 0},
		{"the process is gone", func(r *Request, p *Policy, f *fake) { f.alive = false }, Skipped, "no process", 0},
		{"the process id was reused", func(r *Request, p *Policy, f *fake) { f.proc.Start = started.Add(time.Hour) }, Skipped, "reused", 0},
		{"another executable", func(r *Request, p *Policy, f *fake) { f.hash = strings.Repeat("0", 64) }, Skipped, "SHA-256", 0},
		{"not an agent of the catalog", func(r *Request, p *Policy, f *fake) { f.proc.Name = "sshd" }, Skipped, "catalog", 0},
		{"a bad action", func(r *Request, p *Policy, f *fake) { p.Action = "stop" }, Failed, "flag or kill", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			req, pol, f := request(), Policy{Action: Flag, Grace: 200 * time.Millisecond}, newFake()
			c.edit(&req, &pol, f)
			res := Act(req, pol, f.system())
			if res.Result != c.result || !strings.Contains(res.Reason, c.reason) {
				t.Errorf("result %q (%s), want %q (%s)", res.Result, res.Reason, c.result, c.reason)
			}
			if len(f.terminated) != c.terminated {
				t.Errorf("Terminate called %d times, want %d", len(f.terminated), c.terminated)
			}
			if res.Result == Flagged && res.Agent != "Claude Code" {
				t.Errorf("agent %q, want the catalog's name", res.Agent)
			}
		})
	}
}

// Only the verdicts of the policy are acted on.
func TestActVerdicts(t *testing.T) {
	req, f := request(), newFake()
	req.Verdict = "claim-invalid"
	if res := Act(req, Policy{Action: Flag, Verdicts: []string{"untagged", "claim-invalid"}}, f.system()); res.Result != Flagged {
		t.Errorf("claim-invalid with that verdict selected: %q (%s)", res.Result, res.Reason)
	}
	if res := Act(req, Policy{Action: Flag}, f.system()); res.Result != Skipped {
		t.Errorf("claim-invalid with the default policy: %q", res.Result)
	}
}

// A message as Wazuh's execd writes it: the alert's decoded fields are text, and extra_args are those of the command.
func TestReadMessage(t *testing.T) {
	line := `{"version":1,"origin":{"name":"node01","module":"wazuh-execd"},"command":"add","parameters":{"extra_args":["--action","kill"],` +
		`"alert":{"rule":{"id":"100813","level":7},"agent":{"id":"000"},"data":{"event":"agent-start","host":"build-1","verdict":"untagged",` +
		`"agent_pid":"4701","agent_start":"2026-12-04T10:30:00.4Z","exe_path":"/home/builder/.local/bin/claude","exe_sha256":"` + sum + `","tag_id":"x"}}}}` + "\n"
	m, err := ReadMessage(strings.NewReader(line + "ignored"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Command != "add" || len(m.Parameters.ExtraArgs) != 2 {
		t.Errorf("message: %+v", m)
	}
	req, err := m.Request()
	if err != nil {
		t.Fatal(err)
	}
	if want := request(); req.PID != want.PID || !req.Start.Equal(started) || req.Host != want.Host || req.ExeSHA256 != sum || req.Rule != "100813" || req.Verdict != "untagged" {
		t.Errorf("request: %+v", req)
	}
	if _, err := ReadMessage(strings.NewReader("")); err == nil {
		t.Error("an empty message was accepted")
	}
	if _, err := ReadMessage(strings.NewReader("not json\n")); err == nil {
		t.Error("a message that is no JSON was accepted")
	}
	bad, _ := ReadMessage(strings.NewReader(strings.Replace(line, `"4701"`, `"abc"`, 1)))
	if _, err := bad.Request(); err == nil {
		t.Error("a process id that is no number was accepted")
	}
}
