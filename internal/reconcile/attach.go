package reconcile

// An attach claim comes from a process below the agent, not above it: the
// agent's own hook ran 'agent-tag attach'. The attach is placed once every
// process has its group, because the agent's group changes when the attach
// takes it over.

// attachDepth bounds the walk from an attach process up to its agent, as
// far as 'agent-tag attach' itself looks.
const attachDepth = 16

// placeAttaches finds the agent of every attach claim, in the order the
// claims were assigned, and gives the agent and the processes below it the
// attach's group:
//
//   - an agent that a run or wrap launch started keeps that launch's verdict;
//     the attach is judged on its own row only;
//   - a second attach to the same agent becomes an alternative, and the
//     first valid claim decides (decideAttach);
//   - any other agent (an untagged catalog agent, a process inside another
//     agent's group, a process outside any group) becomes the agent of the
//     attach.
//
// nodes are all processes, ordered by device, start time and process id.
func (r *Reconciler) placeAttaches(nodes []*node) {
	var byID map[string]*node
	for _, A := range r.attaches {
		g := A.group
		C := r.attachAgent(A, g.claim, nodes, &byID)
		if C == nil {
			continue
		}
		g.agent = C
		if C.observed {
			if a, via := r.cat.Match(C.img.name, C.img.original, C.img.cmdline); a != nil {
				g.catalog, g.via = a, via
			}
		}
		cg := C.group
		switch {
		case cg != nil && cg.agent == C && cg.launcher != nil && cg.claim.mode == modeAttach:
			cg.alts = append(cg.alts, g)
		case cg != nil && cg.agent == C && cg.launcher != nil:
			g.shadow = true
		default:
			r.regroup(C, cg, g)
			C.role = RoleAgent
		}
	}
}

// attachAgent returns the agent an attach process attached to: walking up
// its recorded parents, the process the launch log names as the agent of
// this attach, or the nearest one the catalog recognizes (as the kind the
// attach names, when the catalog knows that kind), or, for a kind the
// catalog does not know (an editor's built-in agent), the nearest one that
// is not a shell. This is how 'agent-tag attach' itself finds the agent.
//
// An attach process no telemetry records has no recorded parents; the
// launch log's link then names the agent, and the claim fails as not
// genuine, as a run known only from the launch log does.
func (r *Reconciler) attachAgent(A *node, c claim, nodes []*node, byID *map[string]*node) *node {
	if !A.observed {
		if A.launchID == "" {
			return nil
		}
		// The earliest process on the device that a record of this launch
		// id names; nodes are in a fixed order, so the choice is too.
		if *byID == nil {
			*byID = map[string]*node{}
			for _, n := range nodes {
				for _, id := range n.attachIDs {
					if k := n.device + "\x00" + id; (*byID)[k] == nil {
						(*byID)[k] = n
					}
				}
			}
		}
		if C := (*byID)[A.device+"\x00"+A.launchID]; C != nil && C != A {
			return C
		}
		return nil
	}
	known := c.kind == "" || r.cat.Kind(c.kind) != nil
	m := A.parent
	for depth := 0; m != nil && m != A && depth < attachDepth; m, depth = m.parent, depth+1 {
		if A.launchID != "" && m.hasAttachID(A.launchID) {
			return m
		}
		if !m.observed {
			continue
		}
		a, _ := r.cat.Match(m.img.name, m.img.original, m.img.cmdline)
		if a != nil && (c.kind == "" || a.Kind == c.kind) {
			return m
		}
		if !known && !r.cat.IsShell(m.img.name) {
			return m
		}
	}
	return nil
}

func (n *node) hasAttachID(id string) bool {
	for _, have := range n.attachIDs {
		if have == id {
			return true
		}
	}
	return false
}

// regroup moves C and the processes below it that belong to old (or to no
// group) into g. Processes of other groups, a launch or an agent of their
// own, keep theirs with everything below them, and so do launchers, which
// own their group.
func (r *Reconciler) regroup(C *node, old, g *group) {
	stack := []*node{C}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.state != 2 {
			continue
		}
		if n != C && (n.group != old || n.role == RoleLauncher) {
			continue
		}
		n.group = g
		if n != C {
			n.role = RoleDescendant
		}
		stack = append(stack, n.children...)
	}
}

// decideAttach decides an agent's attach claims: the first valid one wins,
// otherwise the first one. The others are noted on the winner, so that a
// claim that does not hold (a fake attach, a revoked tag) still shows on the
// agent; each attach process also has its own row.
func (r *Reconciler) decideAttach(p *group) {
	all := append([]*group{p}, p.alts...)
	for _, g := range p.alts {
		r.decide(g)
	}
	best := p
	if !valid(p.verdict) {
		for _, g := range p.alts {
			if valid(g.verdict) {
				best = g
				break
			}
		}
	}
	for _, g := range all {
		if g == best {
			continue
		}
		best.verdict.notes = append(best.verdict.notes, sprintf("another attach (pid %d) claims %s", g.launcher.pid, g.verdict.outcome()))
	}
	p.alts = nil
	if best != p {
		r.regroup(p.agent, p, best)
	}
}

func valid(v verdict) bool { return v.verdict == Verified || v.verdict == OtherOwner }

// outcome describes a claim's verdict for a note on another row: "tag
// <id>: <verdict> (<reason>)".
func (v verdict) outcome() string {
	s := "a tag it does not name"
	if v.tagID != "" {
		s = "tag " + v.tagID
	}
	s += ": " + v.verdict
	if v.reason != "" {
		s += " (" + v.reason + ")"
	}
	return s
}

// agentKind is the kind an attach is judged as: the catalog kind of the
// recorded agent process, else the kind the attach names.
func (r *Reconciler) agentKind(C *node, c claim) string {
	if C != nil && C.observed {
		if a, _ := r.cat.Match(C.img.name, C.img.original, C.img.cmdline); a != nil {
			return a.Kind
		}
	}
	return c.kind
}
