package cli

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/halt"
	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// haltPlaces returns the places a halt order may sit in: the machine policy
// directory (checked: administrator-owned, writable by nobody else) and the
// user's store.
func haltPlaces(root string) []halt.Place {
	var out []halt.Place
	if dir, err := policy.Dir(); err == nil {
		out = append(out, halt.Place{Source: halt.SourceMachine, Dir: dir, Check: policy.CheckFile})
	}
	return append(out, halt.Place{Source: halt.SourceUser, Dir: root})
}

// haltState reads what is halted: the orders in the machine policy directory
// and in the user's store, verified with the owner keys this machine trusts.
// Nothing but a stat is spent when no order is there, so the hook can ask on
// every tool call.
func haltState(s *store.Store) halt.State {
	return halt.Read(haltPlaces(s.Root), func() (tag.TrustSet, error) {
		roots, err := loadRoots(s, nil)
		if err != nil {
			return nil, err
		}
		return roots.base, nil
	})
}

// haltStateOf is haltState for a state directory that may not open: an
// account whose store cannot be located has no halt order of its own, and the
// machine's is still read.
func haltStateOf(home string) halt.State {
	s, err := store.Open(home)
	if err != nil {
		return nil
	}
	return haltState(s)
}

// haltMessage is what an agent is told when a halt refuses its work.
func haltMessage(e *halt.Entry) string {
	who := "every agent on this machine"
	if e.Halt != nil && e.Halt.Owner != "" {
		who = "the agents of owner key " + e.Halt.Owner
	}
	msg := "agent-tag: halted (" + e.ID() + "): " + who + " must not work until a person clears the halt"
	if r := e.Reason(); r != "" {
		msg += ". Reason: " + r
	}
	return msg + ". Clear it with 'agent-tag halt --clear'.\n"
}

// haltWhy says in a line who is halted and why, for a refusal.
func haltWhy(e *halt.Entry) string {
	who := "no agent may start"
	if e.Halt != nil && e.Halt.Owner != "" {
		who = "no agent of owner key " + e.Halt.Owner + " may start"
	}
	if r := e.Reason(); r != "" {
		return who + ". Reason: " + r
	}
	return who
}

// haltRow is an order in the output of 'halt --status' and of 'halt --json'.
type haltRow struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Path   string `json:"path"`
	// Owner is the short key id of the owner whose agents are halted; empty
	// halts every agent.
	Owner  string `json:"owner,omitempty"`
	Reason string `json:"reason,omitempty"`
	// SignedBy is the short key id of the owner key that signed it.
	SignedBy string `json:"signed_by,omitempty"`
	Issued   string `json:"issued,omitempty"`
	// Invalid says why a file that is there counts for nothing but halts
	// every agent anyway.
	Invalid string `json:"invalid,omitempty"`
}

func haltRows(st halt.State) []haltRow {
	rows := make([]haltRow, 0, len(st))
	for _, e := range st {
		r := haltRow{ID: e.ID(), Source: e.Source, Path: e.Path}
		if e.Halt != nil {
			r.Owner, r.Reason, r.SignedBy, r.Issued = e.Halt.Owner, e.Halt.Reason, tag.ShortKeyID(e.Halt.KID), stampOf(e.Halt.IssuedAt)
		} else {
			r.Invalid = firstLineOf(e.Err)
		}
		rows = append(rows, r)
	}
	return rows
}

func firstLineOf(err error) string {
	if err == nil {
		return ""
	}
	line, _, _ := strings.Cut(err.Error(), "\n")
	return line
}

// halt writes, shows and clears the emergency halt order (docs/halt.md).
func (a *App) halt(args []string) int {
	fs, home := a.flags("halt")
	owner := fs.String("owner", "", "halt only the agents whose tag was issued by this owner key (a key id or fingerprint); default: every agent")
	reason := fs.String("reason", "", "why, for the agents' refusals and the log (at most "+strconv.Itoa(tag.MaxHaltReason)+" characters)")
	keyRef := fs.String("key", "", "owner key that signs the order: key id, fingerprint or key file (default: the only owner key in the store)")
	machine := fs.Bool("machine", false, "keep the order in the machine policy directory, which every account's agents obey and an agent's account cannot remove (needs an administrator)")
	clearFlag := fs.Bool("clear", false, "remove the halt order, in the store and in the machine policy directory, so that the agents work again")
	status := fs.Bool("status", false, "show the orders in force and sign nothing")
	a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("halt takes no arguments")
		return exitUsage
	}
	if *clearFlag && *status {
		a.errorf("--clear and --status exclude each other")
		return exitUsage
	}
	if (*clearFlag || *status) && (*owner != "" || *reason != "" || *keyRef != "" || *machine) {
		a.errorf("--owner, --reason, --key and --machine write an order; they do not go with --clear or --status")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	switch {
	case *status:
		return a.haltStatus(s)
	case *clearFlag:
		return a.haltClear(s)
	}
	return a.haltSet(s, *owner, *reason, *keyRef, *machine)
}

func (a *App) haltSet(s *store.Store, owner, reason, keyRef string, machine bool) int {
	owner = strings.ToLower(strings.TrimSpace(owner))
	if owner != "" {
		if (len(owner) != 12 && len(owner) != 32) || strings.Trim(owner, "0123456789abcdef") != "" {
			a.errorf("--owner %q is not a key id (12 hex characters) or a fingerprint (32)", owner)
			return exitUsage
		}
	}
	priv, err := s.LoadPrivate(keyRef)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	roots, err := loadRoots(s, nil)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	pub := priv.Public().(ed25519.PublicKey)
	if _, trusted := roots.base.Lookup(tag.Fingerprint(pub)); !trusted {
		a.failf("trust the key ('agent-tag trust <its .pub file>'), or under a machine policy add it to the policy directory's trusted/", "this machine does not trust the owner key %s, so a halt signed by it would not count", tag.KeyID(pub))
		return exitInvalid
	}
	id, err := tag.NewHaltID()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	reason = strings.TrimSpace(reason)
	token, err := tag.SignHalt(priv, tag.Halt{ID: id, Owner: owner, Reason: reason, IssuedAt: a.clock().Unix()})
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	places := haltPlaces(s.Root)
	place := places[len(places)-1] // the user's store
	if machine {
		dir, derr := policy.Dir()
		if derr != nil {
			a.errorf("this system has no machine policy directory: %v", derr)
			return exitInvalid
		}
		if fi, serr := os.Stat(dir); serr != nil || !fi.IsDir() {
			a.failf("create it as an administrator (docs/reference/policy.md), or halt without --machine", "the machine policy directory %s does not exist", dir)
			return exitInvalid
		}
		place = halt.Place{Source: halt.SourceMachine, Dir: dir, Check: policy.CheckFile}
	}
	// One order at a time: replacing one could lift a halt that someone else put up (an order for one
	// owner over an order for every agent), and an emergency stop must never narrow by accident.
	if _, serr := os.Lstat(place.Path()); serr == nil {
		a.failf("'agent-tag halt --status' shows it; clear it with 'agent-tag halt --clear' first if you mean to replace it", "a halt order is in force already (%s)", place.Path())
		return exitInvalid
	}
	if err := halt.Write(place, token); err != nil {
		if machine && errors.Is(err, os.ErrPermission) {
			a.failf("run it as an administrator (sudo agent-tag halt --machine ...)", "cannot write %s: %v", place.Path(), err)
		} else {
			a.errorf("cannot write %s: %v", place.Path(), err)
		}
		return exitInvalid
	}
	st := haltState(s)
	rows := haltRows(st)
	if a.jsonMode() {
		return a.printJSON(map[string]any{"halted": true, "written": place.Path(), "orders": rows})
	}
	out := a.outStyle()
	who := "every agent"
	if owner != "" {
		who = "the agents of owner key " + tag.ShortKeyID(owner)
	}
	fmt.Fprintf(a.Stdout, "%s %s (%s)\n", out.red("halted"), who, id)
	fields := []field{{"stored", place.Path() + " (" + place.Source + ")"}, {"signed by", tag.KeyID(pub)}}
	if reason != "" {
		fields = append(fields, field{"reason", reason})
	}
	writeFields(a.Stdout, out, "  ", fields)
	fmt.Fprintf(a.Stdout, "\nWhile it holds, the hook refuses their tool calls, run and wrap refuse to start them, and the gateway answers 503 (halted).\nA running 'agent-tag watch --enforce=stop' ends the tagged agents that run.\nClear it with: agent-tag halt --clear\n")
	if !machine {
		a.errorf("note: this order is in your own store, so an agent that runs as you can remove it; for a halt it cannot, use 'sudo agent-tag halt --machine'")
	}
	return exitOK
}

func (a *App) haltStatus(s *store.Store) int {
	st := haltState(s)
	rows := haltRows(st)
	if a.jsonMode() {
		return a.printJSON(map[string]any{"halted": len(rows) > 0, "orders": rows})
	}
	out := a.outStyle()
	if len(rows) == 0 {
		fmt.Fprintln(a.Stdout, "not halted")
		return exitOK
	}
	for _, r := range rows {
		who := "every agent"
		if r.Owner != "" {
			who = "the agents of owner key " + r.Owner
		}
		fmt.Fprintf(a.Stdout, "%s %s: %s\n", out.red("halted"), out.bold(r.ID), who)
		fields := []field{{"stored", r.Path + " (" + r.Source + ")"}}
		if r.Invalid != "" {
			fields = append(fields, field{"invalid", r.Invalid + " (it halts every agent until it is fixed or cleared)"})
		} else {
			fields = append(fields, field{"signed by", r.SignedBy}, field{"since", r.Issued})
		}
		if r.Reason != "" {
			fields = append(fields, field{"reason", r.Reason})
		}
		writeFields(a.Stdout, out, "  ", fields)
	}
	return exitOK
}

func (a *App) haltClear(s *store.Store) int {
	removed, err := halt.Clear(haltPlaces(s.Root))
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			a.failf("run it as an administrator (sudo agent-tag halt --clear)", "cannot remove the halt order: %v", err)
		} else {
			a.errorf("cannot remove the halt order: %v", err)
		}
		return exitInvalid
	}
	if a.jsonMode() {
		if removed == nil {
			removed = []string{}
		}
		return a.printJSON(map[string]any{"halted": false, "removed": removed, "cleared": stampOf(time.Now().Unix())})
	}
	out := a.outStyle()
	if len(removed) == 0 {
		fmt.Fprintln(a.Stdout, "not halted: there was no halt order to clear")
		return exitOK
	}
	fmt.Fprintf(a.Stdout, "%s: the agents may work again\n", out.green("cleared"))
	for _, p := range removed {
		fmt.Fprintf(a.Stdout, "  removed %s\n", p)
	}
	return exitOK
}
