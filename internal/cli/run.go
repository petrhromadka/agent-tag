package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// HeaderName is the HTTP header that carries the tag for proxies.
const HeaderName = "X-Agent-Tag"

// injected environment variable names; any inherited value is replaced.
var envNames = []string{
	"AGENT_TAG_ID", "AGENT_TAG_KID", "AGENT_TAG_OWNER", "AGENT_TAG_AGENT",
	"AGENT_TAG_EXPIRES", "AGENT_TAG_MARKER", "AGENT_TAG_TOKEN", "AGENT_TAG_HEADER",
}

func (a *App) run(args []string) int {
	fs, home := a.flags("run")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag run --tag <id|file|token> [flags] -- <command> [args...]\n\nFlags:\n")
		fs.PrintDefaults()
	}
	ref := fs.String("tag", "", "tag to launch under: a tag id from the store, a tag file, or the token (required)")
	var pub, revs repeated
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable)")
	fs.Var(&revs, "revocations", "also read this revocation list file (repeatable)")
	headerEnv := fs.String("header-env", "", "also set this environment variable to \""+HeaderName+": <token>\" for tools that read custom headers from the environment")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	cmdArgs := fs.Args()
	if *ref == "" || len(cmdArgs) == 0 {
		fs.Usage()
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitLauncher
	}
	host, _ := os.Hostname()
	t, err := a.verifyRef(s, *ref, pub, revs, host)
	if err != nil {
		a.errorf("refusing to run: %v", err)
		return exitLauncher
	}
	if !tag.IDPattern.MatchString(*ref) {
		a.errorf("note: the tag id is not on this command line, so EDR command-line telemetry will not show it; pass --tag %s to include it", t.ID)
	}
	bin, err := exec.LookPath(cmdArgs[0])
	if err != nil {
		a.errorf("%v", err)
		if errors.Is(err, exec.ErrNotFound) {
			return exitNotFound
		}
		return exitNoExec
	}

	dir, err := marker.Dir()
	if err != nil {
		a.errorf("refusing to run: cannot locate marker directory: %v", err)
		return exitLauncher
	}
	now := time.Now()
	markerPath, err := marker.Write(dir, marker.Marker{
		TagID: t.ID, KID: t.KID, Owner: t.Owner, Agent: t.Agent, Kind: t.Kind, Purpose: t.Purpose,
		Command: filepath.Base(bin), Host: host, LauncherPID: os.Getpid(),
		Started: marker.Now(now), Expires: marker.Now(t.Expires()), Token: t.Token, Hosts: t.Hosts,
	})
	if err != nil {
		a.errorf("refusing to run: cannot write marker file: %v", err)
		return exitLauncher
	}
	defer marker.Remove(markerPath)

	header := HeaderName + ": " + t.Token
	env := withoutEnv(os.Environ(), append([]string{*headerEnv}, envNames...))
	env = append(env,
		"AGENT_TAG_ID="+t.ID, "AGENT_TAG_KID="+t.KID, "AGENT_TAG_OWNER="+t.Owner,
		"AGENT_TAG_AGENT="+t.Agent, "AGENT_TAG_EXPIRES="+marker.Now(t.Expires()),
		"AGENT_TAG_MARKER="+markerPath, "AGENT_TAG_TOKEN="+t.Token, "AGENT_TAG_HEADER="+header,
	)
	if *headerEnv != "" {
		env = append(env, *headerEnv+"="+header)
	}

	cmd := exec.Command(bin, cmdArgs[1:]...)
	cmd.Args[0] = cmdArgs[0]
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr

	// Ctrl-C reaches the agent through the terminal's process group; the
	// launcher must survive it so the marker is cleaned up, and must not
	// forward it a second time (some agents treat a double Ctrl-C as "quit").
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		a.errorf("%v", err)
		return exitNoExec
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigs:
				if sig == os.Interrupt {
					continue
				}
				if runtime.GOOS == "windows" {
					_ = cmd.Process.Kill()
				} else {
					_ = cmd.Process.Signal(sig)
				}
			case <-done:
				return
			}
		}
	}()
	err = cmd.Wait()
	close(done)
	return exitCode(cmd, err)
}

func exitCode(cmd *exec.Cmd, err error) int {
	if err == nil {
		return exitOK
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return exitLauncher
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	if c := ee.ExitCode(); c >= 0 {
		return c
	}
	return exitLauncher
}

// withoutEnv drops entries whose name is in names (case-insensitively, as
// Windows treats environment names).
func withoutEnv(env, names []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		drop := false
		for _, n := range names {
			if n != "" && strings.EqualFold(name, n) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, kv)
		}
	}
	return out
}
