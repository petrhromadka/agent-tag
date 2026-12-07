package enforce

import (
	"fmt"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// The circuit breaker of --enforce=stop (docs/enforce.md). Stopping a process
// cannot be undone, and the verdicts it acts on come from a clock and from
// lists that can be wrong in bulk: a clock that jumps ahead makes every tag
// expire in one pass, and a revocation list that was replaced by a wrong one
// revokes every agent. The guard limits how much one pass may stop.

// Reasons of an enforce-suspended record.
const (
	// ReasonClockJump: most of the verified agents turned expired in one pass.
	ReasonClockJump = "clock-jump"
	// ReasonMaxStops: more agents fail than --max-stops lets one pass stop.
	ReasonMaxStops = "max-stops"
)

// DefaultMaxStops is the number of agents one pass of --enforce=stop ends
// when --max-stops is not given.
const DefaultMaxStops = 10

// minClockJump is the fewest agents that can look like a clock jump: one or
// two agents whose tags expire together are an ordinary expiry, which is what
// the enforcer is for.
const minClockJump = 3

// Guard limits what one pass may stop.
type Guard struct {
	// MaxStops is the most agents one pass stops; 0 is no limit.
	MaxStops int
	// NoClockGuard turns the clock jump check off.
	NoClockGuard bool
}

// Suspension says that a pass stopped less than it found.
type Suspension struct {
	// Reason is ReasonClockJump or ReasonMaxStops.
	Reason string
	// Detail says it in words, with the numbers.
	Detail string
	// Held are the findings that were not acted on.
	Held []Finding
}

// Verified reports whether a row is an agent whose tag verified, or would
// have if the clock were not past its expiry: the population a clock jump is
// measured against.
func Verified(row *reconcile.Row) bool {
	if row.Role != reconcile.RoleAgent {
		return false
	}
	switch row.Verdict {
	case reconcile.Verified, reconcile.OtherOwner:
		return true
	case reconcile.ClaimInvalid:
		return row.Reason == reconcile.ReasonExpired
	}
	return false
}

// Check returns the findings a pass may stop and, when it holds some back,
// why. verified is the number of agents of the pass whose tag verified
// (Verified of each row). The findings of an emergency halt are never held
// back: a person ordered them, and the point of a halt is that it is
// immediate.
func (g Guard) Check(findings []Finding, verified int) (allowed []Finding, s *Suspension) {
	var rest []Finding
	expired := 0
	for _, f := range findings {
		if f.Reason == ReasonHalted {
			allowed = append(allowed, f)
			continue
		}
		rest = append(rest, f)
		if f.Reason == reconcile.ReasonExpired {
			expired++
		}
	}
	if !g.NoClockGuard && expired >= minClockJump && expired*2 > verified {
		return allowed, &Suspension{
			Reason: ReasonClockJump, Held: rest,
			Detail: fmt.Sprintf("%d of %d verified agents turned expired in one pass, which is what a clock that jumped ahead looks like: nothing was stopped (check the clock; "+
				"if the tags really expired together, renew them, or run with --no-clock-guard)", expired, verified),
		}
	}
	if g.MaxStops > 0 && len(rest) > g.MaxStops {
		return append(allowed, rest[:g.MaxStops]...), &Suspension{
			Reason: ReasonMaxStops, Held: rest[g.MaxStops:],
			Detail: fmt.Sprintf("%d agents fail their tag and --max-stops is %d: %d were stopped and %d are held for the next pass "+
				"(a wrong revocation list or a wrong clock would fail many at once; raise --max-stops, or 0 for no limit, when that many is right)",
				len(rest), g.MaxStops, g.MaxStops, len(rest)-g.MaxStops),
		}
	}
	return append(allowed, rest...), nil
}
