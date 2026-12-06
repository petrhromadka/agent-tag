//go:build darwin

package codesign

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	codesignBin     = "/usr/bin/codesign"
	codesignTimeout = 10 * time.Second
)

var authorityPrefixes = []string{
	"Developer ID Application: ",
	"Apple Development: ",
	"Apple Distribution: ",
}

// trustedAnchor is the code requirement a signature must satisfy to count as
// valid: a certificate chain that ends in Apple's root, which covers Apple's
// own binaries and Developer ID signatures. Ad-hoc and self-signed
// signatures pass a plain "codesign --verify" but not this requirement.
const trustedAnchor = "anchor apple generic"

// Inspect returns the code signature of the file at path, using the system
// codesign tool. Signer is the leaf certificate name without the certificate
// kind prefix and trailing team ID.
func Inspect(path string) (Info, error) {
	// codesign echoes the path in its output ("Executable=<path>"), which is
	// parsed line by line: a path with a line break could forge lines.
	if strings.ContainsAny(path, "\r\n") {
		return Info{}, fmt.Errorf("%q: path contains a line break", path)
	}
	// "--" is not accepted by every codesign version, so guard against
	// option-looking paths instead.
	if strings.HasPrefix(path, "-") {
		path = "./" + path
	}

	// "-R=<text>": the argument after -R starts with "=", which tells
	// codesign it is requirement text rather than a file name.
	_, verifyErr := runCodesign("--verify", "--strict", "-R="+trustedAnchor, path)
	var exitErr *exec.ExitError
	if verifyErr != nil && !errors.As(verifyErr, &exitErr) {
		return Info{}, verifyErr
	}
	valid := verifyErr == nil

	out, err := runCodesign("-d", "--verbose=2", path)
	if err != nil {
		if !errors.As(err, &exitErr) {
			return Info{}, err
		}
		if strings.Contains(out, "not signed at all") {
			return Info{}, nil
		}
		if !strings.Contains(out, "Identifier=") && !strings.Contains(out, "Signature=") {
			// Unreadable or unsupported object: nothing to report.
			return Info{}, nil
		}
	}
	if strings.Contains(out, "not signed at all") {
		return Info{}, nil
	}

	info := Info{Signed: true, Valid: valid}
	haveAuthority := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "TeamIdentifier="):
			id := strings.TrimSpace(strings.TrimPrefix(line, "TeamIdentifier="))
			if id != "not set" {
				info.TeamID = id
			}
		case strings.HasPrefix(line, "Authority=") && !haveAuthority:
			haveAuthority = true
			info.Signer = signerName(strings.TrimPrefix(line, "Authority="))
		}
	}
	return info, nil
}

func signerName(authority string) string {
	authority = strings.TrimSpace(authority)
	for _, p := range authorityPrefixes {
		if strings.HasPrefix(authority, p) {
			authority = strings.TrimPrefix(authority, p)
			break
		}
	}
	return stripTeamSuffix(authority)
}

// stripTeamSuffix removes a trailing " (XXXXXXXXXX)" team ID.
func stripTeamSuffix(s string) string {
	if !strings.HasSuffix(s, ")") {
		return s
	}
	i := strings.LastIndex(s, " (")
	if i <= 0 {
		return s
	}
	id := s[i+2 : len(s)-1]
	if id == "" || strings.ContainsAny(id, " ()") {
		return s
	}
	return s[:i]
}

// runCodesign runs codesign and returns combined stdout and stderr.
func runCodesign(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), codesignTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, codesignBin, args...) //nolint:gosec // codesignBin is a fixed path and the arguments are file paths, never a shell
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	if ctx.Err() != nil {
		return buf.String(), fmt.Errorf("codesign %s: %w", args[0], ctx.Err())
	}
	return buf.String(), err
}
