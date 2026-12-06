// Package binding checks a tag's bindings (which accounts may run it, which
// executables it may start, how it may be launched) against the facts of a
// launch. The launcher checks the facts it reads from the operating system;
// a verifier can check the same bindings against facts an EDR recorded.
package binding

import (
	"errors"
	"fmt"
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/codesign"
	"github.com/petrhromadka/agent-tag/internal/identity"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// ErrNotSatisfied is wrapped by every binding failure.
var ErrNotSatisfied = errors.New("tag binding not satisfied")

// Launch modes. An attach is "attach:<agent kind>"; a tag's "attach" entry
// allows every kind.
const (
	LaunchRun  = "run"
	LaunchWrap = "wrap"
)

// ModeFacts turns the unsafe flags found on an agent's command line into the
// mode and the reason for Facts: the loosest mode among the hits, and the
// flags that ask for it. No hits is interactive mode.
func ModeFacts(hits []catalog.UnsafeHit) (mode, why string) {
	mode = catalog.WorstMode(hits)
	var flags []string
	for _, h := range hits {
		if h.Mode == mode {
			flags = append(flags, h.Spelling)
		}
	}
	return mode, strings.Join(flags, ", ")
}

// ModeMessage says that an agent runs in a permission mode its tag does not
// allow: "the command line asks for bypass mode (--yolo); the tag allows
// interactive".
func ModeMessage(t *tag.Tag, mode, why string) string {
	allows := "interactive (the default: the tag has no modes binding)"
	if len(t.Modes) > 0 {
		allows = strings.Join(t.Modes, "; ")
	}
	asks := mode + " mode"
	if why != "" {
		asks += " (" + why + ")"
	}
	return fmt.Sprintf("the agent is started in %s; the tag allows %s", asks, allows)
}

// ListenMessage says that a process listens on addresses its tag does not
// allow: "the process listens on 0.0.0.0:11434; the tag allows loopback only".
func ListenMessage(t *tag.Tag, exposed []string) string {
	allows := "loopback addresses only"
	if t.Listen == tag.ListenAny {
		allows = "any address"
	}
	return fmt.Sprintf("the process listens on %s; the tag allows %s (listen: %s)", strings.Join(exposed, ", "), allows, t.Listen)
}

// LaunchMatches reports whether a tag's launch entry allows a launch mode.
func LaunchMatches(entry, mode string) bool { return launchMatches(entry, mode) }

// Exe is the executable a launch starts: the image the OS runs and, for a
// script, the script file.
type Exe struct {
	Path   string
	SHA256 string
	// Sign is the image's code signature; SignErr is set when it was not
	// or could not be read (on Linux executables are not signed).
	Sign    codesign.Info
	SignErr error

	ScriptPath   string
	ScriptSHA256 string
}

// ErrSignatureNotRead marks an Exe whose signature was not inspected.
var ErrSignatureNotRead = errors.New("signature not read")

// InspectExe gathers the facts about the command file at path (absolute):
// the image the OS runs for it, the SHA-256 of the image and of a script,
// and, when withSignature is set, the image's code signature.
func InspectExe(path string, withSignature bool) (*Exe, error) {
	img, err := proc.ResolveImage(path)
	if err != nil {
		return nil, err
	}
	x := &Exe{Path: img.Path, SignErr: ErrSignatureNotRead}
	if x.SHA256, err = proc.FileSHA256(img.Path); err != nil {
		return nil, err
	}
	if img.Script != "" {
		x.ScriptPath = img.Script
		if x.ScriptSHA256, err = proc.FileSHA256(img.Script); err != nil {
			return nil, err
		}
	}
	if withSignature {
		x.Sign, x.SignErr = codesign.Inspect(img.Path)
	}
	return x, nil
}

// Signer returns the publisher of a valid signature, or "".
func (x *Exe) Signer() string {
	if x.SignErr != nil || !x.Sign.Valid {
		return ""
	}
	return x.Sign.Signer
}

// Describe summarizes the executable for messages.
func (x *Exe) Describe() string {
	return x.Path + " (" + describeExe(x) + ")"
}

// Facts are what is known about one launch. A nil or empty member is not
// checked.
type Facts struct {
	User *proc.User
	Exe  *Exe
	// Launch is the launch mode: "run", "wrap" or "attach:<kind>".
	Launch string
	// Mode is the permission mode the agent's command line asks for
	// (catalog.ModeInteractive, ModeAutoApprove or ModeBypass); empty is not
	// checked. Why says which flags it comes from, for the message.
	Mode string
	Why  string
	// Exposed lists the non-loopback sockets the agent process listens on
	// ("0.0.0.0:11434"), as a scan read them. Only a reconciler can say: the
	// launcher checks before the agent has bound anything.
	Exposed []string
	// Link is what the launcher found out about the tag's identity link
	// (identity.StateVerified, StateMismatch, StateClaimed, or LinkNone when
	// it had no usable token); empty is not checked. LinkWhy says why it is
	// not verified, for the message. Only a launcher can say: EDR telemetry
	// carries no identity token.
	Link    string
	LinkWhy string
}

// LinkNone is Facts.Link of a launch that has no usable identity token.
const LinkNone = "none"

// NeedsSignature reports whether checking t's exe bindings needs the code
// signature of the executable (reading it can be slow on macOS).
func NeedsSignature(t *tag.Tag) bool {
	for _, e := range t.Exe {
		if strings.HasPrefix(e, "signer:") || strings.HasPrefix(e, "team:") {
			return true
		}
	}
	return false
}

// NeedsUPN reports whether checking t's user bindings needs the account's
// user principal name.
func NeedsUPN(t *tag.Tag) bool {
	for _, u := range t.Users {
		if strings.HasPrefix(u, "upn:") {
			return true
		}
	}
	return false
}

// Check returns nil when the facts satisfy every binding of t. A binding
// list is satisfied when at least one entry matches; entries of a kind this
// version does not know never match.
func Check(t *tag.Tag, f Facts) error {
	if len(t.Launch) > 0 && f.Launch != "" && !matchAny(t.Launch, func(e string) bool { return launchMatches(e, f.Launch) }) {
		return fmt.Errorf("%w: launch mode %q is not allowed (tag allows %s)", ErrNotSatisfied, f.Launch, strings.Join(t.Launch, "; "))
	}
	if f.Mode != "" && !catalog.ModeAllowed(t.Modes, f.Mode) {
		return fmt.Errorf("%w: %s", ErrNotSatisfied, ModeMessage(t, f.Mode, f.Why))
	}
	if t.Listen == tag.ListenLoopback && len(f.Exposed) > 0 {
		return fmt.Errorf("%w: %s", ErrNotSatisfied, ListenMessage(t, f.Exposed))
	}
	if t.Identity == tag.IdentityRequired && f.Link != "" && f.Link != identity.StateVerified {
		return fmt.Errorf("%w: the tag requires a verified identity token (identity: required) and %s; pass --identity-token and --identity-keys", ErrNotSatisfied, linkWhy(f))
	}
	if len(t.Users) > 0 && f.User != nil && !matchAny(t.Users, func(e string) bool { return UserMatches(e, *f.User) }) {
		return fmt.Errorf("%w: account %s is not allowed (tag allows %s)", ErrNotSatisfied, describeUser(*f.User), strings.Join(t.Users, "; "))
	}
	if len(t.Exe) > 0 && f.Exe != nil && !matchAny(t.Exe, func(e string) bool { return ExeMatches(e, f.Exe) }) {
		return fmt.Errorf("%w: executable %s is not allowed (tag allows %s)", ErrNotSatisfied, f.Exe.Describe(), strings.Join(t.Exe, "; "))
	}
	return nil
}

func linkWhy(f Facts) string {
	if f.LinkWhy != "" {
		return f.LinkWhy
	}
	return "the identity link is " + f.Link
}

func matchAny(entries []string, match func(string) bool) bool {
	for _, e := range entries {
		if match(e) {
			return true
		}
	}
	return false
}

func launchMatches(entry, mode string) bool {
	if entry == mode {
		return true
	}
	// "attach" allows attaching from any agent kind.
	return entry == "attach" && strings.HasPrefix(mode, "attach:")
}

// UserMatches reports whether a users entry matches an account:
//
//	uid:<n>       the numeric Unix uid
//	sid:<S-1-..>  the Windows SID (case-insensitive)
//	user:<name>   the account name; a Windows DOMAIN\name also matches
//	              by name alone, case-insensitively
//	upn:<x@y>     the user principal name (case-insensitive)
func UserMatches(entry string, u proc.User) bool {
	kind, v, _ := strings.Cut(entry, ":")
	switch kind {
	case "uid":
		return u.ID != "" && v == u.ID && !strings.HasPrefix(u.ID, "S-")
	case "sid":
		return u.ID != "" && strings.HasPrefix(u.ID, "S-") && strings.EqualFold(v, u.ID)
	case "user":
		if u.Name == "" {
			return false
		}
		if v == u.Name {
			return true
		}
		if domain, name, ok := strings.Cut(u.Name, `\`); ok && domain != "" {
			return strings.EqualFold(v, u.Name) || strings.EqualFold(v, name)
		}
		return false
	case "upn":
		return u.UPN != "" && strings.EqualFold(v, u.UPN)
	}
	return false
}

// ExeMatches reports whether an exe entry matches an executable:
//
//	sha256:<hex>   the SHA-256 of the image, or of the script for a script
//	signer:<name>  a valid code signature of the image whose publisher is
//	               name (case-insensitive): the subject common name of the
//	               Authenticode signer on Windows, the leaf certificate name
//	               without "Developer ID Application: " and the team suffix
//	               on macOS
//	team:<id>      a valid macOS code signature with this team id
func ExeMatches(entry string, x *Exe) bool {
	kind, v, _ := strings.Cut(entry, ":")
	switch kind {
	case "sha256":
		return (x.SHA256 != "" && v == x.SHA256) || (x.ScriptSHA256 != "" && v == x.ScriptSHA256)
	case "signer":
		return x.Signer() != "" && strings.EqualFold(v, x.Signer())
	case "team":
		return x.SignErr == nil && x.Sign.Valid && x.Sign.TeamID != "" && v == x.Sign.TeamID
	}
	return false
}

// CurrentUserEntry returns the users entry that matches exactly the given
// account: its SID on Windows, its uid elsewhere.
func CurrentUserEntry(u proc.User) string {
	if strings.HasPrefix(u.ID, "S-") {
		return "sid:" + u.ID
	}
	return "uid:" + u.ID
}

func describeUser(u proc.User) string {
	if u.Name != "" {
		return fmt.Sprintf("%s (%s)", u.Name, u.ID)
	}
	return u.ID
}

func describeExe(x *Exe) string {
	parts := []string{"sha256:" + x.SHA256}
	if x.ScriptPath != "" {
		parts = append(parts, "script "+x.ScriptPath+" sha256:"+x.ScriptSHA256)
	}
	switch {
	case errors.Is(x.SignErr, ErrSignatureNotRead):
	case x.SignErr != nil && errors.Is(x.SignErr, errors.ErrUnsupported):
		parts = append(parts, "no code signatures on this system")
	case x.SignErr != nil:
		parts = append(parts, "signature unreadable: "+x.SignErr.Error())
	case !x.Sign.Signed:
		parts = append(parts, "unsigned")
	case !x.Sign.Valid:
		parts = append(parts, "invalid signature")
	default:
		if x.Sign.Signer != "" {
			parts = append(parts, "signer:"+x.Sign.Signer)
		}
		if x.Sign.TeamID != "" {
			parts = append(parts, "team:"+x.Sign.TeamID)
		}
	}
	return strings.Join(parts, "; ")
}
