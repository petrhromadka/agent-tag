// Package approval holds the human approvals of docs/approvals.md: a tool call
// or a gateway route that a require_approval rule gates is refused until a
// person with an approver key signs a short-lived approval for it.
//
// The files sit in one directory, next to the action log:
//
//	requests/<id>.json  what was refused and is waiting for a person; written
//	                    by the hook or the gateway, one file per request id
//	grants/<id>.jws     the signed approval of a request ('agent-tag approve')
//	used/<approval id>  marks a once-approval as used up
//
// A request id (apr_ and 16 hex digits) is the start of the SHA-256 of what
// is gated, so the same call is the same request however often it is retried.
// An approval is bound to that digest: it cannot be moved to another call.
package approval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// EnvDir overrides the approvals directory.
const EnvDir = "AGENT_TAG_APPROVALS"

// DirName is the directory's name, next to the launch log's directory.
const DirName = "approvals"

// Surfaces a request can come from.
const (
	SurfaceHook    = "hook"
	SurfaceGateway = "gateway"
)

// Times.
const (
	// DefaultTTL is how long 'agent-tag approve' makes an approval last.
	DefaultTTL = 10 * time.Minute
	// RequestTTL is how long a request nobody answered stays on the pending
	// list: a refusal from a day ago is not something to approve now.
	RequestTTL = 24 * time.Hour
	// pruneAfter is how old a request file must be before the writer of a
	// new request deletes it.
	pruneAfter = 7 * 24 * time.Hour
)

// RequestVersion is the version of the request file format.
const RequestVersion = 1

// Limits on what a request file holds, in bytes.
const (
	MaxDetail  = 300
	MaxField   = 128
	MaxMessage = 512
)

// Errors of looking for an approval of a request. They are the reasons a
// gated call stays refused; each wraps what is behind it.
var (
	// ErrNone: nobody has approved the request.
	ErrNone = errors.New("no approval for this request")
	// ErrExpired: the approval's time is over.
	ErrExpired = errors.New("the approval has expired")
	// ErrUsed: the approval was for one use and has been used.
	ErrUsed = errors.New("the approval was for one use and is used up")
	// ErrWrongRequest: the approval is for another request than the one gated.
	ErrWrongRequest = errors.New("the approval is for another request")
)

// DirFor returns the approvals directory for the launch log's directory
// (marker.Dir): $AGENT_TAG_APPROVALS, or "approvals" next to the action log.
func DirFor(markerDir string) string {
	if v := os.Getenv(EnvDir); v != "" {
		return v
	}
	return filepath.Join(filepath.Dir(markerDir), DirName)
}

// Request is one refused call or route that waits for an approval.
type Request struct {
	V       int    `json:"v"`
	ID      string `json:"id"`
	Digest  string `json:"digest"`
	Surface string `json:"surface"`
	// Created is when it was first refused, Last the latest refusal, Count
	// the number of refusals (RFC 3339 UTC).
	Created string `json:"created"`
	Last    string `json:"last"`
	Count   int    `json:"count"`
	// Tag, Launch, Session, Kind and Host say who asked: claims of the
	// agent's environment until reconcile checks them.
	Tag     string `json:"tag_id,omitempty"`
	Launch  string `json:"launch_id,omitempty"`
	Session string `json:"session_id,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Host    string `json:"host,omitempty"`
	// Tool and Class say what is gated; Detail is the command, the path, the
	// host or the route as far as a person needs it to decide, with
	// secret-looking values replaced.
	Tool   string `json:"tool"`
	Class  string `json:"tool_class,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Rule is the id of the require_approval rule and Message the operator's
	// note of that rule.
	Rule    string `json:"rule"`
	Message string `json:"message,omitempty"`
}

// Validate checks a request as read from a file or given by a person.
func (r *Request) Validate() error {
	switch {
	case r.V != RequestVersion:
		return fmt.Errorf("unsupported request version %d", r.V)
	case !tag.RequestIDPattern.MatchString(r.ID):
		return fmt.Errorf("%q is not a request id", r.ID)
	case len(r.Digest) != 64 || strings.Trim(r.Digest, "0123456789abcdef") != "":
		return errors.New("digest is not 64 lowercase hex digits")
	case r.ID != tag.RequestID(r.Digest):
		return errors.New("the request id does not belong to the digest")
	case r.Surface != SurfaceHook && r.Surface != SurfaceGateway:
		return fmt.Errorf("unknown surface %q", r.Surface)
	case r.Rule == "":
		return errors.New("no rule")
	}
	for _, t := range []string{r.Created, r.Last} {
		if _, err := time.Parse(time.RFC3339Nano, t); err != nil {
			return fmt.Errorf("time: %w", err)
		}
	}
	return nil
}

// What describes the request in one line, for an approval and for lists.
func (r *Request) What() string {
	w := r.Tool
	if r.Detail != "" {
		w += ": " + r.Detail
	}
	return w
}

// LastTime returns the time of the latest refusal.
func (r *Request) LastTime() time.Time {
	t, _ := time.Parse(time.RFC3339Nano, r.Last)
	return t
}

// Command returns the command a person runs to approve the request.
func (r *Request) Command() string { return "agent-tag approve " + r.ID }

// digestOf returns the SHA-256 of the canonical form of what is gated: the
// parts of a call or a route that an approval must cover, in a fixed layout,
// so that any change to them is another digest.
func digestOf(v any) string {
	raw, _ := json.Marshal(v) // fixed structs of strings: cannot fail
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// CallFacts are the parts of a tool call that its digest covers.
type CallFacts struct {
	Tool      string
	MCPServer string
	MCPTool   string
	// ArgsSHA256 is the digest of the canonical arguments (audit.Record).
	ArgsSHA256 string
}

// CallDigest returns the digest of a tool call of the agent under a tag: the
// same call under the same tag has the same digest, so an approval covers a
// retry; another command, another path or another tag does not.
func CallDigest(tagID string, f CallFacts) string {
	return digestOf(struct {
		V       int    `json:"v"`
		Surface string `json:"surface"`
		Tag     string `json:"tag"`
		Tool    string `json:"tool"`
		Server  string `json:"mcp_server"`
		MCPTool string `json:"mcp_tool"`
		Args    string `json:"args"`
	}{1, SurfaceHook, tagID, f.Tool, f.MCPServer, f.MCPTool, f.ArgsSHA256})
}

// RouteDigest returns the digest of a gateway rule for a tag: an approval
// lets the agent under that tag use the routes of that rule for as long as it
// lasts (or for one request).
func RouteDigest(tagID, rule string) string {
	return digestOf(struct {
		V       int    `json:"v"`
		Surface string `json:"surface"`
		Tag     string `json:"tag"`
		Rule    string `json:"rule"`
	}{1, SurfaceGateway, tagID, rule})
}

// invalidName is the file name of an id that is not of the shape of one: the path helpers never put
// text of a request, a token or a file into a path unless it matches the id patterns, so that a
// forged id cannot name a file outside the directory.
const invalidName = "invalid-id"

func requestPath(dir, id string) string {
	if !tag.RequestIDPattern.MatchString(id) {
		return filepath.Join(dir, "requests", invalidName)
	}
	return filepath.Join(dir, "requests", id+".json")
}

func grantPath(dir, id string) string {
	if !tag.RequestIDPattern.MatchString(id) {
		return filepath.Join(dir, "grants", invalidName)
	}
	return filepath.Join(dir, "grants", id+".jws")
}

func usedPath(dir, id string) string {
	if !tag.ApprovalIDPattern.MatchString(id) {
		return filepath.Join(dir, "used", invalidName)
	}
	return filepath.Join(dir, "used", id)
}

// Put records that a request was refused: it writes the request, or, when a
// request with the same id is there, counts one more refusal on it. A request
// file that nobody has answered for a week is removed on the way.
func Put(dir string, r Request, now time.Time) (Request, error) {
	r.V = RequestVersion
	if err := os.MkdirAll(filepath.Join(dir, "requests"), 0o700); err != nil {
		return r, err
	}
	stamp := now.UTC().Format(time.RFC3339Nano)
	r.Created, r.Last, r.Count = stamp, stamp, 1
	if old, err := Read(requestPath(dir, r.ID)); err == nil {
		r.Created, r.Count = old.Created, old.Count+1
	}
	if err := r.Validate(); err != nil {
		return r, err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return r, err
	}
	if err := safefile.Write(requestPath(dir, r.ID), append(data, '\n'), 0o600); err != nil {
		return r, err
	}
	prune(dir, now)
	return r, nil
}

// prune removes requests that were last refused long ago, with their grants.
// It is best effort.
func prune(dir string, now time.Time) {
	files, _ := safefile.List(filepath.Join(dir, "requests"), "", ".json")
	for _, f := range files {
		r, err := Read(f)
		if err != nil || now.Sub(r.LastTime()) < pruneAfter {
			continue
		}
		_ = os.Remove(f)
		_ = os.Remove(grantPath(dir, r.ID))
	}
}

// maxFile bounds a request or approval file that is read.
const maxFile = 64 << 10

// Read reads and validates a request file.
func Read(path string) (Request, error) {
	var r Request
	data, err := readBounded(path)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return r, fmt.Errorf("%s: %w", path, err)
	}
	if err := r.Validate(); err != nil {
		return r, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxFile)
	}
	return data, nil
}

// Find resolves what a person gave 'agent-tag approve': a request id of the
// directory, or the path of a request file (written on another machine).
func Find(dir, ref string) (Request, error) {
	if tag.RequestIDPattern.MatchString(ref) {
		r, err := Read(requestPath(dir, ref))
		if errors.Is(err, os.ErrNotExist) {
			return r, fmt.Errorf("no request %s in %s (it may be on another machine, or older than %s)", ref, dir, RequestTTL)
		}
		return r, err
	}
	return Read(ref)
}

// State of an entry in a scan.
const (
	// Pending: refused and not (or no longer) approved: waits for a person.
	Pending = "pending"
	// Approved: a valid approval is in place and has not been used up.
	Approved = "approved"
)

// Entry is a request with what has become of it.
type Entry struct {
	Request Request
	State   string
	// Approval is the valid approval of an approved request.
	Approval *tag.Approval
	// Previous says why an earlier approval no longer counts, for a pending
	// request that had one: "expired", "used" or an error text.
	Previous string
	// Grant is the approval that was stored for the request, valid or not
	// (a pending request whose approval expired or was used up has one):
	// RunOf asks whether the call ran after it.
	Grant *tag.Approval
}

// Scan lists the requests of the directory, newest refusal first. A request
// is approved when its grant verifies with approvers, is inside its window,
// is for the digest of the request and, if it was for one use, is not used
// up; otherwise it is pending, unless nobody asked for RequestTTL, when it
// is left out. A file that cannot be read is skipped. approvers may be nil:
// then no request counts as approved.
func Scan(dir string, now time.Time, approvers tag.TrustSet) ([]Entry, error) {
	files, err := safefile.List(filepath.Join(dir, "requests"), "", ".json")
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, f := range files {
		r, err := Read(f)
		if err != nil {
			continue
		}
		e := Entry{Request: r, State: Pending}
		a, err := grantOf(dir, r, approvers, now)
		if a != nil && (err == nil || errors.Is(err, ErrUsed) || errors.Is(err, ErrExpired)) {
			e.Grant = a
		}
		switch {
		case err == nil:
			e.State, e.Approval = Approved, a
		case errors.Is(err, ErrNone):
		case errors.Is(err, ErrUsed):
			e.Previous = "used"
		case errors.Is(err, ErrExpired):
			e.Previous = "expired"
		default:
			e.Previous = err.Error()
		}
		if e.State == Pending && now.Sub(r.LastTime()) > RequestTTL {
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Request.LastTime().After(out[j].Request.LastTime()) })
	return out, nil
}

// grantOf checks the stored grant of a request.
func grantOf(dir string, r Request, approvers tag.TrustSet, now time.Time) (*tag.Approval, error) {
	data, err := readBounded(grantPath(dir, r.ID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNone
	}
	if err != nil {
		return nil, err
	}
	a, err := Verify(string(data), r.Digest, r.Tag, approvers, now)
	if err != nil {
		return nil, err
	}
	if a.Once && IsUsed(dir, a.ID) {
		return a, ErrUsed
	}
	return a, nil
}

// Verify checks an approval token for a request: the signature with the
// trusted approver keys, the validity window, and that it covers the digest
// (and the tag, when the approval names one). It does not look at whether a
// once-approval has been used: see Use.
func Verify(token, digest, subject string, approvers tag.TrustSet, now time.Time) (*tag.Approval, error) {
	a, err := tag.ParseApproval(strings.TrimSpace(token), approvers)
	if err != nil {
		return nil, err
	}
	if err := a.CheckTime(now); err != nil {
		if now.Unix() >= a.ExpiresAt {
			return a, fmt.Errorf("%w (%s)", ErrExpired, a.Expires().Format(time.RFC3339))
		}
		return a, err
	}
	if a.Digest != digest {
		return a, fmt.Errorf("%w: it was signed for request %s", ErrWrongRequest, a.Request)
	}
	if a.Subject != "" && a.Subject != subject {
		return a, fmt.Errorf("%w: it was signed for the tag %s", ErrWrongRequest, a.Subject)
	}
	return a, nil
}

// IsUsed reports whether a once-approval was used up.
func IsUsed(dir, approvalID string) bool {
	_, err := os.Stat(usedPath(dir, approvalID))
	return err == nil
}

// Use takes the approval for the call that is about to run. An approval for
// repeated use is simply good; a once-approval is marked used by creating a
// file that only one caller can create, so two calls that retry at once do
// not both pass. It returns ErrUsed for a once-approval that was used.
func Use(dir string, a *tag.Approval) error {
	if !a.Once {
		return nil
	}
	if !tag.ApprovalIDPattern.MatchString(a.ID) {
		return fmt.Errorf("%w: the approval id %q is not of the shape of one", tag.ErrApprovalBad, a.ID)
	}
	if err := os.MkdirAll(filepath.Join(dir, "used"), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(usedPath(dir, a.ID), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return ErrUsed
	}
	if err != nil {
		return err
	}
	return f.Close()
}

// Install verifies an approval token against the trusted approver keys and
// stores it as the grant of its request, in the directory the hook and the
// gateway read. The request file need not exist (the approval may come from
// another machine).
func Install(dir, token string, approvers tag.TrustSet, now time.Time) (*tag.Approval, error) {
	a, err := tag.ParseApproval(strings.TrimSpace(token), approvers)
	if err != nil {
		return nil, err
	}
	if err := a.CheckTime(now); err != nil {
		if now.Unix() >= a.ExpiresAt {
			return a, fmt.Errorf("%w (%s)", ErrExpired, a.Expires().Format(time.RFC3339))
		}
		return a, err
	}
	return a, WriteGrant(dir, a)
}

// WriteGrant stores a signed approval as the grant of its request, replacing
// an earlier one. It checks nothing: the readers verify what they read.
func WriteGrant(dir string, a *tag.Approval) error {
	if err := os.MkdirAll(filepath.Join(dir, "grants"), 0o700); err != nil {
		return err
	}
	return safefile.Write(grantPath(dir, a.Request), []byte(a.Token+"\n"), 0o600)
}

// Lookup finds an approval for a request: the token the caller gave (the
// gateway's request field), else the grant in the directory. It returns the
// valid approval after taking it with Use, or an error that says why the
// request is not approved: ErrNone, ErrUsed, ErrWrongRequest, or the error of
// the approval (expired, from a key that is not trusted, signature).
func Lookup(dir, token, digest, subject string, approvers tag.TrustSet, now time.Time) (*tag.Approval, error) {
	if token == "" {
		data, err := readBounded(grantPath(dir, tag.RequestID(digest)))
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNone
		}
		if err != nil {
			return nil, err
		}
		token = string(data)
	}
	a, err := Verify(token, digest, subject, approvers, now)
	if err != nil {
		return a, err
	}
	if err := Use(dir, a); err != nil {
		return a, err
	}
	return a, nil
}

// Short returns an id cut to a length that reads in a line.
func Short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
