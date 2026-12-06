package cli

import (
	"fmt"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
)

// wazuhAgentDir returns the installation directory of the Wazuh agent on this machine, or "" when there is
// none. Tests replace it.
var wazuhAgentDir = findWazuhAgent

func findWazuhAgent() string {
	var dirs []string
	switch runtime.GOOS {
	case "windows":
		dirs = []string{`C:\Program Files (x86)\ossec-agent`, `C:\Program Files\ossec-agent`}
	case "darwin":
		dirs = []string{"/Library/Ossec"}
	default:
		dirs = []string{"/var/ossec"}
	}
	for _, d := range dirs {
		if _, err := os.Stat(filepath.Join(d, "ossec.conf")); err == nil { // Windows
			return d
		}
		if _, err := os.Stat(filepath.Join(d, "etc", "ossec.conf")); err == nil {
			return d
		}
	}
	return ""
}

var locationRe = regexp.MustCompile(`(?s)<location>\s*(.*?)\s*</location>`)
var commentRe = regexp.MustCompile(`(?s)<!--.*?-->`)

// wazuhLocations returns the log file locations (the <location> of every <localfile>) the Wazuh agent in dir
// collects, from its own ossec.conf and from the shared configuration the manager pushed (agent.conf), with
// the file each came from.
func wazuhLocations(dir string) (locs, from []string) {
	files := []string{
		filepath.Join(dir, "etc", "ossec.conf"), filepath.Join(dir, "ossec.conf"),
		filepath.Join(dir, "etc", "shared", "agent.conf"), filepath.Join(dir, "shared", "agent.conf"),
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		text := commentRe.ReplaceAllString(string(b), "")
		for _, m := range locationRe.FindAllStringSubmatch(text, -1) {
			locs = append(locs, m[1])
			from = append(from, f)
		}
	}
	return locs, from
}

// wazuhCoverage reports whether the Wazuh agent in dir collects the file at path: some <location> of its
// configuration names it or matches it as a glob. It returns that location and the file it is in.
func wazuhCoverage(dir, path string) (location, file string, covered bool) {
	locs, from := wazuhLocations(dir)
	for i, l := range locs {
		if strings.Contains(l, "%") { // strftime names, not matched here
			continue
		}
		// Slash-separated on every system, so that * stops at a separator on Windows too; Windows names
		// are case-insensitive.
		pat, name := filepath.ToSlash(l), filepath.ToSlash(path)
		if runtime.GOOS == "windows" {
			pat, name = strings.ToLower(pat), strings.ToLower(name)
		}
		if ok, err := pathpkg.Match(pat, name); err == nil && ok {
			return l, from[i], true
		}
	}
	return "", "", false
}

// wazuhLaunchLog returns the launch log of this account, where its records are written.
func wazuhLaunchLog() (string, bool) {
	dir, err := marker.Dir()
	if err != nil {
		return "", false
	}
	return launchlog.Path(dir), true
}

// wazuhFix is the sentence that says how a Wazuh agent comes to collect the launch log.
const wazuhFix = "add the localfile entries of deploy/wazuh/agent.conf to the shared agent.conf of the agent's group on the manager (docs/connectors/wazuh.md)"

// wazuh checks, on a machine with a Wazuh agent, that the agent collects the launch log: without it the
// Wazuh rules never see what agent-tag records here.
func (r *doctorRun) wazuh() {
	dir := wazuhAgentDir()
	if dir == "" {
		return
	}
	path, ok := wazuhLaunchLog()
	if !ok {
		return
	}
	if loc, file, covered := wazuhCoverage(dir, path); covered {
		r.pass("Wazuh agent", "%s collects the launch log %s (%s, in %s)", dir, path, loc, file)
	} else {
		r.warn("Wazuh agent", wazuhFix, "%s is installed but no localfile of its configuration collects the launch log %s, so Wazuh sees none of what agent-tag records here", dir, path)
	}
	script := filepath.Join(dir, "active-response", "bin", "agent-tag-ar")
	if _, err := os.Stat(script); err == nil {
		r.pass("Wazuh active response", "%s is installed (it acts only when the manager's ossec.conf enables an <active-response> for it)", script)
	}
}

// wazuhNote is the line 'init' prints on a machine with a Wazuh agent that does not collect the launch log
// yet, or "".
func wazuhNote() string {
	dir := wazuhAgentDir()
	if dir == "" {
		return ""
	}
	path, ok := wazuhLaunchLog()
	if !ok {
		return ""
	}
	if _, _, covered := wazuhCoverage(dir, path); covered {
		return ""
	}
	return fmt.Sprintf("A Wazuh agent is installed (%s), and it does not collect the launch log %s yet: %s. 'agent-tag doctor' checks it.", dir, path, wazuhFix)
}
