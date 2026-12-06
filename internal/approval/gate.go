package approval

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Gate decides, for one tool call that the hook sees before it runs, whether
// a require_approval rule holds it and whether a person has approved it.
type Gate struct {
	Policy *HookPolicy
	// Facts are the facts of the call, when the caller has read them already
	// (HookPolicy.Facts); nil reads them.
	Facts *Facts
	// Dir is the approvals directory.
	Dir string
	// Approvers returns the approver keys to trust; it is called only for a
	// call that a rule gates, so that the common call pays nothing for it.
	Approvers func() (tag.TrustSet, error)
	// Now is the clock (time.Now when nil).
	Now func() time.Time
}

// Who says whose call it is, as far as the hook knows.
type Who struct {
	TagID     string
	LaunchID  string
	SessionID string
	Kind      string
	Host      string
}

// Outcome of Gate.Check.
type Outcome struct {
	// Matched says a rule gates the call; the rest is set only then.
	Matched bool
	Rule    string
	// Deny says the hook must refuse the call (enforce mode and no valid
	// approval).
	Deny bool
	// Granted is the approval that let the call through.
	Granted *tag.Approval
	// Request is the request of the call, written when it was refused.
	Request Request
	// Message is what the hook tells the agent and the person when it
	// refuses the call.
	Message string
}

// Check evaluates a tool call. rec is the record the hook is about to write
// (the digest of the arguments and the cleaned tool name come from it). An
// error is returned only for a gated call whose approval state could not be
// determined; the outcome then says to deny (the call is gated and nobody
// vouched for it).
func (g Gate) Check(c audit.Call, rec audit.Record, who Who) (Outcome, error) {
	var rule *Rule
	if g.Facts != nil && g.Policy != nil {
		rule = firstMatch(g.Policy.Rules, g.Facts)
	} else {
		rule = g.Policy.Match(c, WorkspaceOf(c))
	}
	if rule == nil {
		return Outcome{}, nil
	}
	out := Outcome{Matched: true, Rule: rule.ID}
	if !g.Policy.Enforced() {
		return out, nil
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	digest := CallDigest(who.TagID, CallFacts{Tool: rec.Tool, MCPServer: rec.MCPServer, MCPTool: rec.MCPTool, ArgsSHA256: rec.ArgsSHA256})
	req := Request{
		ID: tag.RequestID(digest), Digest: digest, Surface: SurfaceHook,
		Tag: who.TagID, Launch: who.LaunchID, Session: who.SessionID, Kind: who.Kind, Host: who.Host,
		Tool: rec.Tool, Class: rec.Class, Detail: Detail(c), Rule: rule.ID, Message: cut(rule.Message, MaxMessage),
	}
	req.Tag, req.Launch = valid(req.Tag, audit.ValidTagID), valid(req.Launch, audit.ValidLaunchID)
	out.Request = req

	approvers, err := g.approvers()
	var why error
	if err == nil {
		var a *tag.Approval
		if a, err = Lookup(g.Dir, "", digest, who.TagID, approvers, now()); err == nil {
			out.Granted = a
			return out, nil
		}
		why = err
	} else {
		why = fmt.Errorf("the approver keys could not be loaded: %w", err)
	}
	out.Deny = true
	if put, perr := Put(g.Dir, req, now()); perr == nil {
		out.Request = put
	} else {
		why = errors.Join(why, fmt.Errorf("the request could not be written: %w", perr))
	}
	out.Message = refusal(out.Request, rule, why)
	if errors.Is(why, ErrNone) {
		return out, nil
	}
	if errors.Is(why, ErrUsed) || errors.Is(why, ErrExpired) || errors.Is(why, ErrWrongRequest) || errors.Is(why, tag.ErrApprovalBad) {
		return out, nil // an approval was there and does not count: an ordinary refusal
	}
	return out, why
}

func (g Gate) approvers() (tag.TrustSet, error) {
	if g.Approvers == nil {
		return tag.TrustSet{}, nil
	}
	return g.Approvers()
}

func valid(s string, ok func(string) bool) string {
	if ok(s) {
		return s
	}
	return ""
}

// refusal is what the agent reads when a call is held: the reason, the call,
// and the command that lets a person approve it.
func refusal(r Request, rule *Rule, why error) string {
	var b strings.Builder
	fmt.Fprintf(&b, "agent-tag: this tool call needs a human approval and was not run (rule %s", r.Rule)
	if rule != nil && rule.Message != "" {
		b.WriteString(": " + cut(rule.Message, MaxMessage))
	}
	b.WriteString(").\n")
	fmt.Fprintf(&b, "  call:    %s\n", r.What())
	fmt.Fprintf(&b, "  request: %s\n", r.ID)
	if why != nil && !errors.Is(why, ErrNone) {
		fmt.Fprintf(&b, "  note:    %s\n", firstLine(why.Error()))
	}
	fmt.Fprintf(&b, "An approver runs:  %s --ttl 10m   (add --once for a single use)\n", r.Command())
	b.WriteString("Then retry the same call.\n")
	return b.String()
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return cut(line, 240)
}

func cut(s string, n int) string {
	s, _ = audit.Clean(s, n)
	return s
}

// Detail describes what a call does for a person who must decide on it: the
// command, the path, the URL without its query, or the MCP server and tool.
// Values that look like secrets are replaced by "***" and the text is bounded
// and cleaned of control characters. It is a convenience for the approver,
// not a guarantee that no secret appears: write rules that match on commands
// that carry none.
func Detail(c audit.Call) string {
	var s string
	switch {
	case c.Class == audit.ClassShell && c.Command() != "":
		s = redact(c.Command())
	case c.Class == audit.ClassMCP:
		s = strings.Trim(c.MCPServer+"/"+c.MCPTool, "/")
	case c.Class == audit.ClassWeb && c.URL() != "":
		s = stripURL(c.URL())
	case c.Path() != "":
		s = c.Path()
	default:
		s = c.Summary
	}
	return cut(strings.Join(strings.Fields(s), " "), MaxDetail)
}

var (
	secretAssign = regexp.MustCompile(`(?i)\b([A-Za-z0-9_]*(?:token|secret|password|passwd|pwd|api[_-]?key|apikey|auth|credential|private[_-]?key)[A-Za-z0-9_]*)=("[^"]*"|'[^']*'|\S+)`)
	secretFlag   = regexp.MustCompile(`(?i)(--?(?:token|password|passwd|secret|api[_-]?key|apikey|auth|authorization|bearer)(?:[= ]))("[^"]*"|'[^']*'|\S+)`)
	bearer       = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	urlUserinfo  = regexp.MustCompile(`(://)[^/\s:@]+:[^/\s@]*@`)
	tokenShapes  = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`)
)

// redact replaces the values that look like secrets in a command line.
func redact(cmd string) string {
	cmd = urlUserinfo.ReplaceAllString(cmd, "${1}***@")
	cmd = secretAssign.ReplaceAllString(cmd, "${1}=***")
	cmd = secretFlag.ReplaceAllString(cmd, "${1}***")
	cmd = bearer.ReplaceAllString(cmd, "${1} ***")
	return tokenShapes.ReplaceAllString(cmd, "***")
}

// stripURL drops the user info, the query and the fragment of a URL.
func stripURL(u string) string {
	u = urlUserinfo.ReplaceAllString(strings.TrimSpace(u), "${1}")
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	return u
}

// WorkspaceOf returns the directory a hook measures a workspace from when the
// policy names none: the working directory of the hook input, the project
// directory the agent's environment names, or the hook's own.
func WorkspaceOf(c audit.Call) string {
	if c.Cwd != "" {
		return c.Cwd
	}
	if v := os.Getenv("CLAUDE_PROJECT_DIR"); v != "" {
		return v
	}
	wd, _ := os.Getwd()
	return wd
}
