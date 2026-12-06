package proc

import (
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "127.1.2.3": true, "::1": true, "[::1]": true, "::ffff:127.0.0.1": true,
		"0.0.0.0": false, "::": false, "192.0.2.10": false, "10.1.2.3": false, "fe80::1": false,
		"": false, "localhost": false, "*": false,
	} {
		if got := LoopbackAddr(addr); got != want {
			t.Errorf("LoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestParseLsof(t *testing.T) {
	out := "p123\nn127.0.0.1:11434\nn*:1234\np456\nn[::1]:8080\nn[::]:9000\nn192.0.2.5:8000->192.0.2.9:51000\np789\nnbad\n"
	got := parseLsof([]byte(out))
	want := []Listener{
		{PID: 123, Addr: "127.0.0.1", Port: 11434},
		{PID: 123, Addr: "0.0.0.0", Port: 1234},
		{PID: 456, Addr: "::1", Port: 8080},
		{PID: 456, Addr: "::", Port: 9000},
	}
	if len(got) != len(want) {
		t.Fatalf("parseLsof = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("listener %d = %v, want %v", i, got[i], want[i])
		}
	}
	if got[1].Loopback() || !got[0].Loopback() || got[3].Loopback() {
		t.Errorf("loopback flags wrong: %v", got)
	}
}

func TestParseProcArgs2(t *testing.T) {
	buf := []byte{2, 0, 0, 0}
	buf = append(buf, "/usr/bin/tool\x00\x00\x00tool\x00--flag\x00HOME=/Users/u\x00AGENT_TAG_LAUNCH_ID=abc123\x00\x00junk"...)
	exe, args, env := parseProcArgs2(buf)
	if exe != "/usr/bin/tool" || len(args) != 2 || args[1] != "--flag" || len(env) != 2 {
		t.Fatalf("parseProcArgs2 = %q %q %q", exe, args, env)
	}
	if v, ok := envValue(env, "AGENT_TAG_LAUNCH_ID", false); !ok || v != "abc123" {
		t.Errorf("envValue = %q, %v", v, ok)
	}
	if _, ok := envValue(env, "agent_tag_launch_id", false); ok {
		t.Error("an exact name matched with a different case")
	}
	if v, ok := envValue(env, "agent_tag_launch_id", true); !ok || v != "abc123" {
		t.Errorf("case-folded envValue = %q, %v", v, ok)
	}
}

// A listener of this very process on loopback and on the wildcard address is
// found with its port, and only the wildcard one is not loopback. On Linux
// this reads /proc, on Windows GetExtendedTcpTable, on macOS lsof.
func TestListenersOfThisProcess(t *testing.T) {
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("lsof"); err != nil {
			t.Skip("lsof is not installed")
		}
	}
	lo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lo.Close()
	any4, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer any4.Close()
	loPort := lo.Addr().(*net.TCPAddr).Port
	anyPort := any4.Addr().(*net.TCPAddr).Port

	var got map[int]Listener
	for range 20 { // lsof and the socket tables can lag a moment
		ls, err := Listeners([]int{os.Getpid()})
		if err != nil {
			t.Fatalf("Listeners: %v", err)
		}
		got = map[int]Listener{}
		for _, l := range ls {
			got[l.Port] = l
		}
		if len(got) >= 2 && got[loPort].PID != 0 && got[anyPort].PID != 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	l, ok := got[loPort]
	if !ok || l.PID != os.Getpid() || !l.Loopback() || l.Addr != "127.0.0.1" {
		t.Errorf("the loopback listener is %+v (found: %v)", l, ok)
	}
	w, ok := got[anyPort]
	if !ok || w.PID != os.Getpid() || w.Loopback() {
		t.Errorf("the wildcard listener is %+v (found: %v)", w, ok)
	}
	if ok && w.Addr != "0.0.0.0" && w.Addr != "::" {
		t.Errorf("the wildcard listener has the address %q", w.Addr)
	}
	// A process that is not asked about has no listeners.
	other, err := Listeners([]int{os.Getpid() + 1_000_000})
	if err != nil || len(other) != 0 {
		t.Errorf("Listeners of an unknown process = %v, %v", other, err)
	}
}

// EnvValue reads one variable of another process's environment, the way the
// detached-daemon join reads the launch marker, and nothing else of it.
func TestEnvValueOfAChild(t *testing.T) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(t.Context(), "cmd.exe", "/c", "ping -n 20 127.0.0.1 >nul")
	} else {
		cmd = exec.CommandContext(t.Context(), "sleep", "20")
	}
	cmd.Env = append(os.Environ(), "AGENT_TAG_TEST_MARKER=m-"+strconv.Itoa(os.Getpid()))
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start a child: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	var v string
	var err error
	for range 20 {
		if v, err = EnvValue(cmd.Process.Pid, "AGENT_TAG_TEST_MARKER"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("EnvValue: %v", err)
	}
	if want := "m-" + strconv.Itoa(os.Getpid()); v != want {
		t.Errorf("EnvValue = %q, want %q", v, want)
	}
	if _, err := EnvValue(cmd.Process.Pid, "AGENT_TAG_NOT_SET_ANYWHERE"); err == nil || strings.Contains(err.Error(), "m-") {
		t.Errorf("an unset variable gave %v", err)
	}
}
