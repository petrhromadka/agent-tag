// Package git reads the commits of a repository, with the commit trailers
// that agents add, and turns them into telemetry.CloudEvent.
//
// It runs 'git log --format=raw' (a fixed format) in the repository and parses
// the output itself; there is no git library. The raw format prints each
// commit's headers, then its message with every line indented by four
// spaces, so nothing a commit message says can be taken for the start of
// another commit. A hostile commit can still say anything in its own author,
// committer and message: those are text, and git does not authenticate them.
// What the reconciler makes of them is described in docs/cloud-agents.md.
package git

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Limits of what is read from one repository.
const (
	// MaxCommits is how many commits are read; the newest come first.
	MaxCommits = 200000
	// MaxTrailers is how many trailers of one commit are kept.
	MaxTrailers = 32
	maxText     = 300
	// timeout bounds one git command.
	timeout = 5 * time.Minute
)

// ErrNoGit is returned when the git program is not on the path.
var ErrNoGit = errors.New("git is not installed or not on the path")

// Stats says what a read found.
type Stats struct {
	telemetry.CloudStats
	// Repo is "owner/name" of the origin remote, "" when it names none.
	Repo string
	// Truncated is set when the repository has more commits than MaxCommits.
	Truncated bool
}

// Read reads the commits of the repository at path (every branch, remote
// branch and tag) and calls emit for each. The repository's name comes from
// its origin remote.
func Read(path string, emit func(telemetry.CloudEvent) error) (Stats, error) {
	var st Stats
	if _, err := exec.LookPath("git"); err != nil {
		return st, ErrNoGit
	}
	fi, err := os.Stat(path)
	if err != nil {
		return st, err
	}
	if !fi.IsDir() {
		return st, fmt.Errorf("%s is not a directory: name the repository, the directory that holds .git", path)
	}
	st.Repo = remoteName(path)
	out, cleanup, err := start(path)
	if err != nil {
		return st, err
	}
	defer cleanup()
	n, truncated, err := parse(out, st.Repo, emit, &st.CloudStats)
	if err != nil {
		return st, err
	}
	st.Records = n
	st.Truncated = truncated
	return st, nil
}

// gitCmd builds a git command for the repository with settings that keep a
// repository's own configuration from running anything or paging.
func gitCmd(ctx context.Context, path string, args ...string) *exec.Cmd {
	base := []string{"--no-pager", "-C", path, "-c", "core.quotepath=off", "-c", "log.showSignature=false", "-c", "core.fsmonitor=false"}
	cmd := exec.CommandContext(ctx, "git", append(base, args...)...) //nolint:gosec // git with fixed arguments and the repository path as a value of -C
	cmd.Env = append(os.Environ(), "GIT_PAGER=cat", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0")
	return cmd
}

// remoteName returns "owner/name" for the origin remote of the repository, or
// "" when it has none or names a path that is not a hosted repository.
func remoteName(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := gitCmd(ctx, path, "config", "--get", "remote.origin.url").Output()
	if err != nil {
		return ""
	}
	return RepoOfRemote(strings.TrimSpace(string(out)))
}

var scpLike = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:(.+)$`)

// RepoOfRemote returns "owner/name" from the URL of a remote:
// https://github.com/owner/name.git, ssh://git@github.com/owner/name and
// git@github.com:owner/name.git; "" for anything else.
func RepoOfRemote(remote string) string {
	var p string
	switch {
	case strings.Contains(remote, "://"):
		u, err := url.Parse(remote)
		if err != nil || u.Host == "" {
			return ""
		}
		p = u.Path
	case scpLike.MatchString(remote):
		p = scpLike.FindStringSubmatch(remote)[1]
	default:
		return ""
	}
	p = strings.TrimSuffix(strings.Trim(p, "/"), ".git")
	parts := strings.Split(p, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	// clip trims, drops control characters and cuts: what is left must still
	// be two names ("0@0: /0" is a blank owner, a very long owner has no name).
	repo := clip(parts[0] + "/" + parts[1])
	if owner, name, ok := strings.Cut(repo, "/"); !ok || owner == "" || name == "" {
		return ""
	}
	return repo
}

// start runs git log and returns its output.
func start(path string) (io.ReadCloser, func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	cmd := gitCmd(ctx, path, "log", "--all", "--format=raw", "--no-abbrev-commit", "--decorate=no", "--no-notes", "--no-color",
		"--max-count="+strconv.Itoa(MaxCommits+1))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, nil, err
	}
	pr, pw := io.Pipe()
	go func() {
		_, cerr := io.Copy(pw, out)
		werr := cmd.Wait()
		switch {
		case cerr != nil:
			pw.CloseWithError(cerr)
		case werr != nil:
			msg := strings.TrimSpace(stderr.String())
			if i := strings.IndexByte(msg, '\n'); i >= 0 {
				msg = msg[:i]
			}
			pw.CloseWithError(fmt.Errorf("git log: %w: %s", werr, clip(msg)))
		default:
			pw.Close()
		}
	}()
	return pr, func() { cancel(); _ = pr.Close() }, nil
}

var shaPattern = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// commit is one commit as it is read.
type commit struct {
	sha                           string
	author, committer             string
	message                       []string
	headersDone, sawAuthor, valid bool
}

// parse reads the output of git log --format=raw.
func parse(r io.Reader, repo string, emit func(telemetry.CloudEvent) error, st *telemetry.CloudStats) (n int, truncated bool, err error) {
	br := bufio.NewReaderSize(r, 1<<20)
	var cur *commit
	flush := func() error {
		if cur == nil {
			return nil
		}
		c := cur
		cur = nil
		if n >= MaxCommits {
			truncated = true
			return nil
		}
		n++
		if !c.valid || !c.sawAuthor {
			st.Skipped++
			if st.SkippedWhy == "" {
				st.SkippedWhy = "a commit without an author"
			}
			return nil
		}
		return emit(eventOf(c, repo))
	}
	for {
		line, rerr := readLine(br)
		if len(line) > 0 || rerr == nil {
			switch {
			case strings.HasPrefix(line, "commit "):
				if err := flush(); err != nil {
					return n, truncated, err
				}
				fields := strings.Fields(line)
				cur = &commit{}
				if len(fields) >= 2 && shaPattern.MatchString(fields[1]) {
					cur.sha, cur.valid = fields[1], true
				}
			case cur == nil:
			case !cur.headersDone && line == "":
				cur.headersDone = true
			case !cur.headersDone:
				switch {
				case strings.HasPrefix(line, "author "):
					cur.author = strings.TrimPrefix(line, "author ")
					cur.sawAuthor = true
				case strings.HasPrefix(line, "committer "):
					cur.committer = strings.TrimPrefix(line, "committer ")
				}
			default:
				// every line of the message is indented by four spaces
				cur.message = append(cur.message, strings.TrimPrefix(line, "    "))
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				return n, truncated, rerr
			}
			if err := flush(); err != nil {
				return n, truncated, err
			}
			return n, truncated, nil
		}
	}
}

// readLine reads one line without its newline. A line longer than the buffer
// is cut at 1 MiB: only the start of a long message line matters.
func readLine(br *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		part, isPrefix, err := br.ReadLine()
		if sb.Len() < 1<<20 {
			sb.Write(part)
		}
		if err != nil {
			return sb.String(), err
		}
		if !isPrefix {
			return sb.String(), nil
		}
	}
}

var signaturePattern = regexp.MustCompile(`^(.*?)\s*<([^<>]*)>\s+(\d+)\s+([+-]\d{4})$`)

// splitSignature reads "Name <email> 1764000000 +0100".
func splitSignature(s string) (p telemetry.Person, at time.Time) {
	m := signaturePattern.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return telemetry.Person{Name: clip(s)}, time.Time{}
	}
	p = telemetry.Person{Name: clip(m[1]), Email: clip(m[2])}
	if sec, err := strconv.ParseInt(m[3], 10, 64); err == nil && sec > 0 {
		at = time.Unix(sec, 0).UTC()
	}
	return p, at
}

func eventOf(c *commit, repo string) telemetry.CloudEvent {
	ev := telemetry.CloudEvent{Source: telemetry.SourceGit, ID: c.sha, Repo: repo}
	ev.Author, ev.Time = splitSignature(c.author)
	if c.committer != "" {
		ev.Committer, _ = splitSignature(c.committer)
	}
	if len(c.message) > 0 {
		ev.Subject = clip(c.message[0])
	}
	ev.Trailers = Trailers(c.message)
	return ev
}

var trailerLine = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]*)[ \t]*:[ \t]*(.*)$`)

// Trailers returns the trailers of a commit message, in order. A trailer
// block is a paragraph after the first one whose every line is a "Key: value"
// line (a line that starts with a blank continues the previous value). Unlike
// 'git interpret-trailers' it reads every such paragraph, not only the last,
// because agents write "Co-authored-by" and "Copilot-Session" in two blocks
// (github/copilot-cli#5032), which git then does not read as trailers.
func Trailers(message []string) []telemetry.Trailer {
	var out []telemetry.Trailer
	var para []string
	first := true
	flush := func() {
		if !first {
			out = append(out, blockTrailers(para)...)
		}
		first = false
		para = para[:0]
	}
	for _, l := range message {
		if strings.TrimSpace(l) == "" {
			if len(para) > 0 {
				flush()
			}
			continue
		}
		para = append(para, l)
	}
	if len(para) > 0 {
		flush()
	}
	if len(out) > MaxTrailers {
		out = out[:MaxTrailers]
	}
	return out
}

// blockTrailers returns the trailers of a paragraph, or nothing when a line
// of it is not one.
func blockTrailers(para []string) []telemetry.Trailer {
	var out []telemetry.Trailer
	for _, l := range para {
		if l != "" && (l[0] == ' ' || l[0] == '\t') {
			if len(out) == 0 {
				return nil
			}
			out[len(out)-1].Value = clip(out[len(out)-1].Value + " " + strings.TrimSpace(l))
			continue
		}
		m := trailerLine.FindStringSubmatch(l)
		if m == nil {
			return nil
		}
		out = append(out, telemetry.Trailer{Key: clip(m[1]), Value: clip(m[2])})
	}
	return out
}

// ParsePerson reads "Name <email>" (a Co-authored-by value).
func ParsePerson(v string) telemetry.Person {
	v = strings.TrimSpace(v)
	if i := strings.LastIndexByte(v, '<'); i >= 0 {
		if j := strings.IndexByte(v[i:], '>'); j > 0 {
			return telemetry.Person{Name: clip(strings.TrimSpace(v[:i])), Email: clip(v[i+1 : i+j])}
		}
	}
	return telemetry.Person{Name: clip(v)}
}

// clip bounds a string and drops control and bidirectional control
// characters, so that it is safe in a table, a terminal and Markdown.
func clip(s string) string {
	if len(s) > maxText*4 {
		s = s[:maxText*4]
	}
	n := 0
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			r = ' '
		case r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			continue
		}
		if n++; n > maxText {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
