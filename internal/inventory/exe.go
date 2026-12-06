package inventory

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// resolveExe finds the executable an MCP server's command runs, the way the
// agent's environment would: a path as it is (relative paths from dir), a
// bare name through PATH. It returns the resolved path as shown, the hash of
// the file and a note when it could not be found or read.
func (c *collector) resolveExe(command, dir string) (exe, hash, note string) {
	cmd := strings.ReplaceAll(command, "${workspaceFolder}", c.opt.Project)
	cmd = strings.ReplaceAll(cmd, "${userHome}", c.userHome())
	if rest, ok := strings.CutPrefix(cmd, "~"); ok && (rest == "" || rest[0] == '/' || rest[0] == '\\') && c.userHome() != "" {
		cmd = c.userHome() + rest
	}
	path := c.lookExe(cmd, dir)
	if path == "" && strings.ContainsAny(cmd, " \t") {
		// A command line in the command member: the program is its first word.
		if f := strings.Fields(cmd); len(f) > 0 {
			path = c.lookExe(f[0], dir)
		}
	}
	if path == "" {
		return "", "", "executable not found: the command is not a file and not on PATH, so its hash is not recorded"
	}
	f, ok := c.exeCache[path]
	if !ok {
		h, err := fileSHA256(path)
		f = exeFacts{hash: h, err: err}
		c.exeCache[path] = f
	}
	exe = c.shortPath(path)
	if f.err != nil {
		return exe, "", fmt.Sprintf("cannot hash the executable: %v", simplifyErr(f.err))
	}
	return exe, f.hash, ""
}

func simplifyErr(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// lookExe resolves a command to an existing regular file, "" when it cannot.
func (c *collector) lookExe(cmd, dir string) string {
	if cmd == "" {
		return ""
	}
	isFile := func(p string) bool {
		fi, err := os.Stat(p)
		return err == nil && fi.Mode().IsRegular()
	}
	if filepath.IsAbs(cmd) {
		if isFile(cmd) {
			return cmd
		}
		return ""
	}
	if strings.ContainsAny(cmd, `/\`) {
		p := filepath.Join(dir, filepath.FromSlash(cmd))
		if isFile(p) {
			return p
		}
		return ""
	}
	exts := []string{""}
	if c.opt.OS == "windows" {
		exts = []string{"", ".exe", ".cmd", ".bat", ".com"}
	}
	for _, d := range filepath.SplitList(c.opt.Path) {
		if d == "" {
			continue
		}
		for _, e := range exts {
			if p := filepath.Join(d, cmd+e); isFile(p) {
				return p
			}
		}
	}
	return ""
}

// shortPath shows a path the way a source is shown: "~/..." below an
// account's home directory (with the account's name when several are read),
// relative to the project directory below it, otherwise as it is.
func (c *collector) shortPath(path string) string {
	for _, h := range c.opt.Homes {
		if rel, err := filepath.Rel(h.Dir, path); err == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
			if len(c.opt.Homes) > 1 {
				return "~" + h.User + "/" + filepath.ToSlash(rel)
			}
			return "~/" + filepath.ToSlash(rel)
		}
	}
	if c.opt.Project != "" {
		if rel, err := filepath.Rel(c.opt.Project, path); err == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(path)
}

// userHome is the home directory of the account being read, for a project's
// files the first account.
func (c *collector) userHome() string {
	if c.home.Dir != "" {
		return c.home.Dir
	}
	if len(c.opt.Homes) > 0 {
		return c.opt.Homes[0].Dir
	}
	return ""
}

// interpreters run the script their first argument names: the server is that
// script, so it is hashed as well.
func isInterpreter(command string) bool {
	b := strings.ToLower(strings.TrimSuffix(strings.ToLower(filepath.Base(command)), ".exe"))
	switch b {
	case "node", "nodejs", "bun", "deno", "ruby", "perl", "php", "sh", "bash", "zsh", "dash", "java", "dotnet", "tsx", "ts-node":
		return true
	}
	return strings.HasPrefix(b, "python") || strings.HasPrefix(b, "pypy")
}

// resolveScript finds the script file an interpreter's arguments name (the
// first argument that is not a flag, after "run" for deno and "-jar" for
// java) and hashes it. It returns "" for a command that is not an
// interpreter, for "-m module" and "-c code", and for an argument that is not
// a file.
func (c *collector) resolveScript(command string, args []string, dir string) (script, hash string) {
	if !isInterpreter(command) {
		return "", ""
	}
	skipNext := map[string]bool{"-r": true, "--require": true, "--import": true, "--loader": true, "--experimental-loader": true, "-I": true, "-W": true, "-X": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-m" || a == "-c" || a == "-e" || a == "--eval" || a == "-p" || a == "--print":
			return "", ""
		case a == "-jar" || (a == "run" && strings.HasPrefix(strings.ToLower(filepath.Base(command)), "deno")):
			continue
		case skipNext[a]:
			i++
			continue
		case strings.HasPrefix(a, "-"):
			continue
		}
		p := strings.ReplaceAll(a, "${workspaceFolder}", c.opt.Project)
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, filepath.FromSlash(p))
		}
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			return "", ""
		}
		h, err := fileSHA256(p)
		if err != nil {
			return "", ""
		}
		return c.shortPath(p), strings.TrimPrefix(h, hashPrefix)
	}
	return "", ""
}
