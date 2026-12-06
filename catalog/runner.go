package catalog

import (
	"fmt"
	"strings"
)

// ClassRunner is a local model runner: a program that serves a model on a
// network port (Ollama, LM Studio, llama-server, vLLM, Jan, GPT4All). It is
// not an agent that acts, but it is the long-lived listener agents talk to,
// and an exposed one is a finding of 'agent-tag scan' (docs/runners.md).
const ClassRunner = "runner"

// Runner says how a local model runner listens and where it keeps its models,
// as the vendor documents it.
type Runner struct {
	// Ports are the TCP ports the runner listens on by default.
	Ports []int `json:"ports"`
	// DefaultBind is the address the runner binds by default, as the vendor
	// documents it ("127.0.0.1").
	DefaultBind string `json:"default_bind"`
	// BindEnv names the environment variables that set the address (and, for
	// Ollama, the port) the runner binds ("OLLAMA_HOST"); BindFlags the
	// command line flags that do ("--host", "--bind"). The rules look for a
	// non-loopback value in them.
	BindEnv   []string `json:"bind_env,omitempty"`
	BindFlags []string `json:"bind_flags,omitempty"`
	// Env lists the other environment variables that matter for the runner's
	// exposure and storage.
	Env []EnvVar `json:"env,omitempty"`
	// ModelDirs are the documented places the runner keeps its models, per
	// operating system: what 'agent-tag inventory' counts.
	ModelDirs []ModelDir `json:"model_dirs,omitempty"`
}

// EnvVar is an environment variable of a runner.
type EnvVar struct {
	Name string `json:"name"`
	// Purpose says what it sets, in a few words.
	Purpose string `json:"purpose"`
	Source  string `json:"source,omitempty"`
}

// ModelDir is a documented place a runner keeps models.
type ModelDir struct {
	// OS is "linux", "macos" or "windows"; empty means every one.
	OS string `json:"os,omitempty"`
	// Path is where it is: "~" is the user's home directory, "%VAR%" a
	// Windows variable.
	Path string `json:"path"`
	// Env is the environment variable that moves it, when there is one.
	Env    string `json:"env,omitempty"`
	Source string `json:"source,omitempty"`
}

// Daemon is a documented long-lived mode of an agent: a background server
// the agent starts and leaves running after its terminal is gone. Such a
// process is reparented to the service manager, so the parent chain no
// longer reaches the launch that started it; 'agent-tag scan' joins it to
// its launch by the launch marker in its environment, and reports a
// catalogued daemon that has no launch (docs/runners.md).
type Daemon struct {
	// Name is the daemon's name in messages ("app-server", "hub").
	Name string `json:"name"`
	// ProcessNames are image file names of the daemon; empty means the
	// agent's own process names.
	ProcessNames []string `json:"process_names,omitempty"`
	// Args are words that must all be on the command line ("app-server").
	Args []string `json:"args,omitempty"`
	// CmdlineMarkers identify the daemon on any command line; a command
	// line with one of them is the daemon whatever its image is.
	CmdlineMarkers []string `json:"cmdline_markers,omitempty"`
	// Ports are the TCP ports it listens on by default, PortEnv the
	// environment variable that sets the port.
	Ports   []int  `json:"ports,omitempty"`
	PortEnv string `json:"port_env,omitempty"`
	Source  string `json:"source"`
}

func (a *Agent) checkRunner() error {
	if a.ClassOf() == ClassRunner && a.Runner == nil {
		return fmt.Errorf("agent %s: a runner needs a runner member (ports, default_bind, model_dirs)", a.Name)
	}
	if a.Runner != nil {
		r := a.Runner
		if a.ClassOf() != ClassRunner {
			return fmt.Errorf("agent %s: only a runner has a runner member", a.Name)
		}
		if len(r.Ports) == 0 || r.DefaultBind == "" {
			return fmt.Errorf("agent %s: a runner needs ports and default_bind", a.Name)
		}
		for _, p := range r.Ports {
			if p < 1 || p > 65535 {
				return fmt.Errorf("agent %s: runner port %d is not a port", a.Name, p)
			}
		}
		for _, e := range r.Env {
			if e.Name == "" || e.Purpose == "" {
				return fmt.Errorf("agent %s: an environment variable needs a name and a purpose", a.Name)
			}
		}
		for _, d := range r.ModelDirs {
			switch d.OS {
			case "", "linux", "macos", "windows":
			default:
				return fmt.Errorf("agent %s: model dir os must be linux, macos or windows, not %q", a.Name, d.OS)
			}
			if d.Path == "" || d.Source == "" {
				return fmt.Errorf("agent %s: a model dir needs a path and a source", a.Name)
			}
		}
	}
	for _, d := range a.Daemons {
		if d.Name == "" || d.Source == "" {
			return fmt.Errorf("agent %s: a daemon needs a name and a source", a.Name)
		}
		if len(d.Args) == 0 && len(d.CmdlineMarkers) == 0 {
			return fmt.Errorf("agent %s: daemon %s has nothing that recognizes it (args or cmdline_markers)", a.Name, d.Name)
		}
		for _, p := range d.Ports {
			if p < 1 || p > 65535 {
				return fmt.Errorf("agent %s: daemon %s port %d is not a port", a.Name, d.Name, p)
			}
		}
	}
	return nil
}

// ModelDirsFor returns the runner's model directories for an operating
// system ("linux", "macos" or "windows"), in catalog order.
func (a *Agent) ModelDirsFor(os string) []ModelDir {
	if a.Runner == nil {
		return nil
	}
	var out []ModelDir
	for _, d := range a.Runner.ModelDirs {
		if d.OS == "" || d.OS == os {
			out = append(out, d)
		}
	}
	return out
}

// IsRunner reports whether the agent is a local model runner.
func (a *Agent) IsRunner() bool { return a.ClassOf() == ClassRunner }

// Runners returns the local model runners, in catalog order.
func (c *Catalog) Runners() []*Agent {
	var out []*Agent
	for i := range c.Agents {
		if c.Agents[i].IsRunner() {
			out = append(out, &c.Agents[i])
		}
	}
	return out
}

// DaemonAgents returns the agents that document a long-lived daemon, in
// catalog order.
func (c *Catalog) DaemonAgents() []*Agent {
	var out []*Agent
	for i := range c.Agents {
		if len(c.Agents[i].Daemons) > 0 {
			out = append(out, &c.Agents[i])
		}
	}
	return out
}

// MatchDaemon reports which documented daemon a process is, if any: by a
// command line marker, or by the agent's (or the daemon's) image name
// together with the arguments the daemon needs on its command line. name is
// the image file name.
func (c *Catalog) MatchDaemon(name, commandLine string) (*Agent, *Daemon) {
	lname := strings.TrimSuffix(strings.ToLower(name), ".exe")
	cl := normalize(commandLine)
	words := strings.Fields(cl)
	for i := range c.Agents {
		a := &c.Agents[i]
		for j := range a.Daemons {
			d := &a.Daemons[j]
			for _, m := range d.CmdlineMarkers {
				if m = normalize(m); m != "" && strings.Contains(cl, m) {
					return a, d
				}
			}
			if len(d.Args) == 0 {
				continue
			}
			names := d.ProcessNames
			if len(names) == 0 {
				names = a.ProcessNames
			}
			if !containsName(names, lname) {
				continue
			}
			if len(words) > 0 && hasAllWords(words[1:], d.Args) {
				return a, d
			}
		}
	}
	return nil, nil
}

func containsName(names []string, lname string) bool {
	for _, n := range names {
		if strings.TrimSuffix(strings.ToLower(n), ".exe") == lname {
			return true
		}
	}
	return false
}

// hasAllWords reports whether every wanted word is one of words (a quoted
// word counts without its quotes).
func hasAllWords(words, want []string) bool {
	for _, w := range want {
		found := false
		for _, x := range words {
			if strings.Trim(x, `"'`) == strings.ToLower(w) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
