package approval

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Outcomes of an approval, as far as the action log says (RunOf).
const (
	// OutcomeRan: the call finished and its post record says it succeeded.
	OutcomeRan = "ran"
	// OutcomeFailed: the call finished and its post record says it failed.
	OutcomeFailed = "failed"
	// OutcomeNotRun: the log holds no post record of the call after the
	// approval was signed.
	OutcomeNotRun = "not-run"
	// OutcomeUnknown: the log could not be read, or the surface (the
	// gateway) has no post record of its own.
	OutcomeUnknown = "unknown"
)

// Run is one finished tool call of the action log: the post record of a call
// that an approval may have let through.
type Run struct {
	At       time.Time
	Status   string
	ExitCode *int
}

// Runs are the finished calls of an action log, by the request digest of the
// call (CallDigest of the tag and the call's facts): the same call under the
// same tag has the same digest as the request that was held and approved.
type Runs struct {
	// Read is false when no action log could be read, so that "not run" is
	// not claimed for want of a log.
	Read   bool
	ByCall map[string][]Run
}

// ReadRuns reads the post records of the action logs (the rotated file first)
// whose call digest is one of want. A missing file is skipped, an unreadable
// one is an error; lines that are not action records are skipped, as every
// reader of the log does.
func ReadRuns(paths []string, want map[string]bool) (Runs, error) {
	out := Runs{ByCall: map[string][]Run{}}
	for _, p := range paths {
		f, err := os.Open(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return out, err
		}
		out.Read = true
		rerr := telemetry.EachLine(f, func(_ int, line []byte) error {
			if chain.IsCheckpoint(line) {
				return nil
			}
			rec, at, derr := audit.Decode(line)
			if derr != nil || rec.Phase != audit.Post {
				return nil //nolint:nilerr // a line that is not a post record of a call is not of interest, never fatal
			}
			d := CallDigest(rec.TagID, CallFacts{Tool: rec.Tool, MCPServer: rec.MCPServer, MCPTool: rec.MCPTool, ArgsSHA256: rec.ArgsSHA256})
			if want[d] {
				out.ByCall[d] = append(out.ByCall[d], Run{At: at, Status: rec.Status, ExitCode: rec.ExitCode})
			}
			return nil
		})
		f.Close()
		if rerr != nil {
			return out, fmt.Errorf("%s: %w", p, rerr)
		}
	}
	return out, nil
}

// Ran is what became of an approved request: whether the call ran after the
// approval was signed, and how it ended.
type Ran struct {
	// Outcome is OutcomeRan, OutcomeFailed, OutcomeNotRun or OutcomeUnknown.
	Outcome string
	// Count is the number of post records of the call since the approval
	// was signed (an approval for repeated use lets the call run again).
	Count int
	// Last is the latest of them, with its status and exit code.
	Last     time.Time
	Status   string
	ExitCode *int
}

// Text says it in the words of 'approve --list': "approved, ran (exit 0)",
// "approved, ran, failed (exit 1)" or "approved, not run".
func (r Ran) Text() string {
	var s string
	switch r.Outcome {
	case OutcomeNotRun:
		return "approved, not run"
	case OutcomeFailed:
		s = "approved, ran, failed"
		if r.ExitCode != nil {
			s += fmt.Sprintf(" (exit %d)", *r.ExitCode)
		}
	case OutcomeRan:
		s = "approved, ran"
		switch {
		case r.ExitCode != nil:
			s += fmt.Sprintf(" (exit %d)", *r.ExitCode)
		case r.Status == audit.StatusUnknown:
			s += " (status unknown)"
		default:
			s += " (ok)"
		}
	default:
		return "approved, outcome unknown"
	}
	if r.Count > 1 {
		s += fmt.Sprintf(", %d runs", r.Count)
	}
	return s
}

// RunOf says whether the call of an approved request ran: it looks for the
// post records of the same call (same tag, tool and arguments) at or after
// the second the approval was signed. Without an approval on file, or for a
// gateway request (the gateway's own log records those), or when no action
// log was read, the outcome is OutcomeUnknown or empty; a call that has no post
// record is OutcomeNotRun, which also holds for an agent whose after-tool hook
// is not set up (docs/approvals.md#did-the-approved-call-run).
func (e Entry) RunOf(runs Runs) (Ran, bool) {
	if e.Grant == nil {
		return Ran{}, false
	}
	if e.Request.Surface != SurfaceHook || !runs.Read {
		return Ran{Outcome: OutcomeUnknown}, true
	}
	since := time.Unix(e.Grant.IssuedAt, 0)
	var r Ran
	for _, run := range runs.ByCall[e.Request.Digest] {
		if run.At.Before(since) {
			continue
		}
		r.Count++
		if r.Count == 1 || !run.At.Before(r.Last) {
			r.Last, r.Status, r.ExitCode = run.At, run.Status, run.ExitCode
		}
	}
	switch {
	case r.Count == 0:
		r.Outcome = OutcomeNotRun
	case r.Status == audit.StatusError || (r.ExitCode != nil && *r.ExitCode != 0):
		r.Outcome = OutcomeFailed
	default:
		r.Outcome = OutcomeRan
	}
	return r, true
}
