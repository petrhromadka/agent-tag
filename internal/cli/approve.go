package cli

import (
	"bufio"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/registry"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// approvalDir returns the directory of pending requests and approvals: the
// flag when given, else next to the action log.
func approvalDir(flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	dir, err := marker.Dir()
	if err != nil {
		return "", fmt.Errorf("cannot locate the state directory: %w", err)
	}
	return approval.DirFor(dir), nil
}

// approverTrust returns the approver keys this machine accepts approvals
// from: the machine policy's approvers/ directory when the machine has a
// policy, otherwise the user's trusted approvers, plus the approvers of the
// unexpired trust bundles that were pulled. A cache entry that fails
// verification is skipped: fewer approvers can only refuse more.
func approverTrust(s *store.Store) (tag.TrustSet, error) {
	roots, err := loadRoots(s, nil)
	if err != nil {
		return nil, err
	}
	regs, err := registry.Load(roots.caches(), registry.LoadOptions{
		Base: roots.base, BaseApprovers: roots.approvers, Orgs: roots.orgs, Now: time.Now(), Lenient: true})
	if err != nil {
		return nil, err
	}
	return regs.Approvers, nil
}

// cachedApprovers returns a function that loads the approver keys (see
// approverTrust) at most once every 30 seconds, for the gateway, which asks
// for every gated request, and the screens, which refresh every few seconds.
func cachedApprovers(s *store.Store) func() (tag.TrustSet, error) {
	var mu sync.Mutex
	var cached tag.TrustSet
	var loaded time.Time
	return func() (tag.TrustSet, error) {
		mu.Lock()
		defer mu.Unlock()
		if cached != nil && time.Since(loaded) < 30*time.Second {
			return cached, nil
		}
		t, err := approverTrust(s)
		if err != nil {
			return nil, err
		}
		cached, loaded = t, time.Now()
		return t, nil
	}
}

// approve signs a human approval for a request that the hook or the gateway
// refused, lists the pending requests, or installs an approval signed
// elsewhere.
func (a *App) approve(args []string) int {
	fs, home := a.flags("approve")
	ttl := fs.String("ttl", "10m", "how long the approval lasts, e.g. 10m, 2h (at most 24h)")
	once := fs.Bool("once", false, "the approval is good for one use only")
	keyRef := fs.String("key", "", "approver key id, fingerprint or key file (default: the only approver key in the store)")
	dirFlag := fs.String("dir", "", "approvals directory (default $AGENT_TAG_APPROVALS or approvals/ next to the action log)")
	yes := fs.Bool("yes", false, "do not ask for confirmation (needed when not run from a terminal)")
	list := fs.Bool("list", false, "list the requests waiting for an approval and the approvals in force, and whether the approved calls ran, and sign nothing")
	actionLog := fs.String("action-log", "", "action log that --list reads to tell whether an approved call ran (default $AGENT_TAG_ACTION_LOG or actions.jsonl next to the launch log)")
	install := fs.String("install", "", "verify an approval token signed elsewhere (a file, or - for stdin) and store it for the hook and the gateway")
	out := fs.String("out", "", "also write the approval token to this file")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	dir, err := approvalDir(*dirFlag)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	switch {
	case *list:
		if len(pos) != 0 {
			a.errorf("approve --list takes no request")
			return exitUsage
		}
		return a.approveList(s, dir, *actionLog, *asJSON)
	case *install != "":
		if len(pos) != 0 {
			a.errorf("approve --install takes the approval, not a request")
			return exitUsage
		}
		return a.approveInstall(s, dir, *install, *asJSON)
	}
	if len(pos) != 1 {
		a.failf("'agent-tag approve --list' shows the pending requests and the exact command for each", "approve needs one request id (apr_...) or a request file")
		return exitUsage
	}
	d, err := parseTTL(*ttl)
	switch {
	case err != nil:
		a.errorf("%v", err)
		return exitUsage
	case d > tag.MaxApprovalLifetime:
		a.errorf("--ttl %s is longer than the %s an approval may last", *ttl, tag.MaxApprovalLifetime)
		return exitUsage
	}
	req, err := approval.Find(dir, pos[0])
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	priv, err := s.LoadApproverPrivate(*keyRef)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	return a.approveSign(s, dir, req, priv, d, *once, *yes, *out, *asJSON)
}

// approvalWindow returns the iat and exp of an approval signed at now for d. The token counts whole
// seconds, so exp is rounded up: truncating it made a --ttl 1s approval last anywhere from a
// moment to one second, depending on where in the second it was signed, and --ttl a minimum of
// what was asked for is the only reading a person can rely on. An approval is therefore valid for
// at least d and less than d plus one second, except at the longest lifetime a token may claim.
func approvalWindow(now time.Time, d time.Duration) (issued, expires int64) {
	issued = now.Unix()
	end := now.Add(d)
	expires = end.Unix()
	if end.Nanosecond() != 0 {
		expires++
	}
	if longest := int64(tag.MaxApprovalLifetime / time.Second); expires-issued > longest {
		expires = issued + longest
	}
	return issued, expires
}

func (a *App) approveSign(s *store.Store, dir string, req approval.Request, priv ed25519.PrivateKey, d time.Duration, once, yes bool, out string, asJSON bool) int {
	pub := priv.Public().(ed25519.PublicKey)
	if !yes {
		if !isTerminal(a.Stdin) {
			a.failf("show what you approve and add --yes, e.g. 'agent-tag approve "+req.ID+" --yes'", "approve asks you to confirm and there is no terminal to ask on")
			return exitUsage
		}
		a.describeRequest(a.Stderr, req)
		fmt.Fprintf(a.Stderr, "Approve for %s%s? [y/N] ", d, map[bool]string{true: ", one use", false: ""}[once])
		line, _ := bufio.NewReader(a.Stdin).ReadString('\n')
		if ans := strings.ToLower(strings.TrimSpace(line)); ans != "y" && ans != "yes" {
			a.errorf("not approved")
			return exitInvalid
		}
	}
	id, err := tag.NewApprovalID()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	issued, expires := approvalWindow(a.clock(), d)
	token, err := tag.SignApproval(priv, tag.Approval{
		ID: id, Request: req.ID, Digest: req.Digest, Subject: req.Tag, What: cutText(req.What(), 240),
		Once: once, IssuedAt: issued, ExpiresAt: expires,
	})
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	ap, err := tag.ParseApproval(token, tag.TrustSet{tag.KeyID(pub): pub})
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if err := approval.WriteGrant(dir, ap); err != nil {
		a.errorf("cannot store the approval: %v", err)
		return exitInvalid
	}
	if out != "" {
		if err := os.WriteFile(out, []byte(token+"\n"), 0o600); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	trusted := true
	if trust, err := approverTrust(s); err == nil {
		_, trusted = trust.Lookup(ap.KID)
	}
	if asJSON {
		res := map[string]any{"request": req.ID, "approval_id": ap.ID, "key_id": tag.KeyID(pub), "once": once,
			"issued": stampOf(ap.IssuedAt), "expires": stampOf(ap.ExpiresAt), "surface": req.Surface, "token": token, "trusted_here": trusted}
		return a.printJSON(res)
	}
	st := a.outStyle()
	uses := "any number of uses"
	if once {
		uses = "one use"
	}
	fmt.Fprintf(a.Stdout, "%s %s until %s (%s, %s)\n", st.green("approved"), st.bold(req.ID), stampOf(ap.ExpiresAt), d, uses)
	writeFields(a.Stdout, st, "  ", []field{
		{"call", req.What()},
		{"approval", ap.ID},
		{"approver key", tag.KeyID(pub)},
	})
	if req.Surface == approval.SurfaceGateway {
		fmt.Fprintf(a.Stdout, "\nA gateway that reads this directory lets the request through. To send the approval with the request, add the field:\n%s: %s\n", approvalHeader, token)
	} else {
		fmt.Fprintln(a.Stdout, "\nThe agent's retry of the call passes.")
	}
	if !trusted {
		a.errorf("note: this machine does not trust the approver key %s, so the approval is refused here; run 'agent-tag trust --approver <its .pub file>'", tag.KeyID(pub))
	}
	return exitOK
}

// approvalHeader is the field a client sends an approval in to a gateway.
const approvalHeader = "Agent-Tag-Approval"

func (a *App) describeRequest(w io.Writer, r approval.Request) {
	st := style{on: colorOn(w)}
	fmt.Fprintf(w, "%s %s (%s, rule %s)\n", st.bold("request"), r.ID, r.Surface, r.Rule)
	fields := []field{{"call", r.What()}}
	if r.Tag != "" {
		fields = append(fields, field{"tag", r.Tag})
	}
	if r.Host != "" || r.Kind != "" {
		fields = append(fields, field{"agent", strings.TrimSpace(r.Kind + " on " + r.Host)})
	}
	if r.Message != "" {
		fields = append(fields, field{"rule says", r.Message})
	}
	fields = append(fields, field{"asked", fmt.Sprintf("%d time(s), last %s", r.Count, r.Last)})
	writeFields(w, st, "  ", fields)
}

func (a *App) approveInstall(s *store.Store, dir, src string, asJSON bool) int {
	var data []byte
	var err error
	if src == "-" {
		data, err = io.ReadAll(io.LimitReader(a.Stdin, 64<<10))
	} else {
		data, err = os.ReadFile(src)
	}
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	trust, err := approverTrust(s)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	ap, err := approval.Install(dir, string(data), trust, time.Now())
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if asJSON {
		return a.printJSON(map[string]any{"request": ap.Request, "approval_id": ap.ID, "key_id": tag.ShortKeyID(ap.KID), "once": ap.Once, "expires": stampOf(ap.ExpiresAt)})
	}
	fmt.Fprintf(a.Stdout, "%s the approval %s of request %s, valid until %s\n", a.outStyle().green("installed"), ap.ID, ap.Request, stampOf(ap.ExpiresAt))
	return exitOK
}

type approvalRow struct {
	Request  string `json:"request"`
	Surface  string `json:"surface"`
	State    string `json:"state"`
	Tool     string `json:"tool"`
	Detail   string `json:"detail,omitempty"`
	Rule     string `json:"rule"`
	TagID    string `json:"tag_id,omitempty"`
	Count    int    `json:"count"`
	Created  string `json:"created"`
	Last     string `json:"last"`
	Expires  string `json:"expires,omitempty"`
	Once     bool   `json:"once,omitempty"`
	Previous string `json:"previous,omitempty"`
	Command  string `json:"command"`
	// Ran says whether the call of an approved request ran, from the post
	// records of the action log: absent without an approval on file.
	Ran *ranRow `json:"ran,omitempty"`
}

// ranRow is the outcome of an approval: "ran", "failed", "not-run" or
// "unknown", the words of it, and for a call that ran, how often, when last
// and how it ended.
type ranRow struct {
	Outcome  string `json:"outcome"`
	Text     string `json:"text"`
	Runs     int    `json:"runs,omitempty"`
	Last     string `json:"last,omitempty"`
	Status   string `json:"status,omitempty"`
	ExitCode *int   `json:"exit_code,omitempty"`
}

// actionLogFiles returns the action log files that tell whether an approved call ran: the rotated
// file first, then the current one.
func actionLogFiles(flagValue string) ([]string, error) {
	path := flagValue
	if path == "" {
		dir, err := marker.Dir()
		if err != nil {
			return nil, fmt.Errorf("cannot locate the action log: %w", err)
		}
		path = audit.Path(dir)
	}
	return []string{path + ".1", path}, nil
}

func (a *App) approveList(s *store.Store, dir, actionLog string, asJSON bool) int {
	trust, err := approverTrust(s)
	if err != nil {
		a.errorf("note: %v (no approval counts as in force)", err)
		trust = tag.TrustSet{}
	}
	entries, err := approval.Scan(dir, time.Now(), trust)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	want := map[string]bool{}
	for _, e := range entries {
		if e.Grant != nil {
			want[e.Request.Digest] = true
		}
	}
	var runs approval.Runs
	if len(want) > 0 {
		files, err := actionLogFiles(actionLog)
		if err == nil {
			runs, err = approval.ReadRuns(files, want)
		}
		if err != nil {
			a.errorf("note: %v (whether the approved calls ran is not known)", err)
			runs = approval.Runs{}
		}
	}
	rows := make([]approvalRow, 0, len(entries))
	for _, e := range entries {
		r := e.Request
		row := approvalRow{Request: r.ID, Surface: r.Surface, State: e.State, Tool: r.Tool, Detail: r.Detail, Rule: r.Rule, TagID: r.Tag,
			Count: r.Count, Created: r.Created, Last: r.Last, Previous: e.Previous, Command: r.Command()}
		if e.Approval != nil {
			row.Expires, row.Once = stampOf(e.Approval.ExpiresAt), e.Approval.Once
		}
		if ran, ok := e.RunOf(runs); ok {
			row.Ran = &ranRow{Outcome: ran.Outcome, Text: ran.Text(), Runs: ran.Count, Status: ran.Status, ExitCode: ran.ExitCode}
			if ran.Count > 0 {
				row.Ran.Last = stampOf(ran.Last.Unix())
			}
		}
		rows = append(rows, row)
	}
	if asJSON {
		return a.printJSON(map[string]any{"dir": dir, "requests": rows})
	}
	st := a.outStyle()
	if len(rows) == 0 {
		fmt.Fprintf(a.Stdout, "no requests waiting for an approval (%s)\n", dir)
		return exitOK
	}
	for _, r := range rows {
		state := st.yellow(r.State)
		if r.State == approval.Approved {
			state = st.green(r.State)
		}
		fmt.Fprintf(a.Stdout, "%s  %s  %s  %s\n", st.bold(r.Request), state, r.Surface, cutText(strings.TrimSpace(r.Tool+": "+r.Detail), 90))
		line := fmt.Sprintf("rule %s, asked %d time(s), last %s", r.Rule, r.Count, r.Last)
		if r.Expires != "" {
			line = "until " + r.Expires + ", " + line
		}
		fmt.Fprintf(a.Stdout, "  %s\n", st.dim(line))
		if r.Ran != nil {
			text := r.Ran.Text
			if r.State == approval.Pending {
				text = "earlier approval: " + text // it expired or was used up
			}
			if r.Ran.Last != "" {
				text += ", last run " + r.Ran.Last
			}
			colour := st.green
			if r.Ran.Outcome == approval.OutcomeFailed {
				colour = st.red
			} else if r.Ran.Outcome != approval.OutcomeRan {
				colour = st.yellow
			}
			fmt.Fprintf(a.Stdout, "  %s\n", colour(text))
		}
		if r.State == approval.Pending {
			fmt.Fprintf(a.Stdout, "  %s\n", r.Command)
		}
	}
	return exitOK
}

// cutText cuts s to at most n bytes on a character boundary.
func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
