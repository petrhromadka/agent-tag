package cli

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/binding"
	"github.com/petrhromadka/agent-tag/internal/integrate"
	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// initSteps is the number of steps init walks through.
const initSteps = 5

// agentProduct is an agent product init can find on this machine.
type agentProduct struct {
	Name string   // the integrate package's name
	Bins []string // executables on PATH
	Dirs []string // configuration directories under the home directory
}

var agentProducts = []agentProduct{
	{integrate.ClaudeCode, []string{"claude"}, []string{".claude"}},
	{integrate.Codex, []string{"codex"}, []string{".codex"}},
	{integrate.GeminiCLI, []string{"gemini"}, []string{".gemini"}},
	{integrate.CopilotCLI, []string{"copilot"}, []string{".copilot"}},
	{integrate.Cursor, []string{"cursor-agent"}, []string{".cursor"}},
	{integrate.OpenCode, []string{"opencode"}, []string{filepath.Join(".config", "opencode")}},
}

// detectedAgent is an agent product found on this machine and why.
type detectedAgent struct {
	Name string `json:"agent"`
	Why  string `json:"found"`
}

// detectAgents looks for the agent products integrate knows: an executable
// on PATH or a configuration directory in the home directory.
func detectAgents() []detectedAgent {
	home, _ := os.UserHomeDir()
	var out []detectedAgent
	for _, p := range agentProducts {
		why := ""
		for _, b := range p.Bins {
			if _, err := exec.LookPath(b); err == nil {
				why = b + " on PATH"
				break
			}
		}
		if why == "" && home != "" {
			for _, d := range p.Dirs {
				if st, err := os.Stat(filepath.Join(home, d)); err == nil && st.IsDir() {
					why = "~/" + filepath.ToSlash(d)
					break
				}
			}
		}
		if why != "" {
			out = append(out, detectedAgent{p.Name, why})
		}
	}
	return out
}

// prompter asks the questions of the interactive mode on a.Stdin. At the end
// of the input every question takes its default, so a script that pipes
// fewer answers than questions still finishes.
type prompter struct {
	in  *bufio.Reader
	out io.Writer
	tty bool // a terminal echoes the typed newline; a pipe does not
}

func (p *prompter) ask(question, def string) string {
	if def != "" {
		fmt.Fprintf(p.out, "      %s [%s]: ", question, def)
	} else {
		fmt.Fprintf(p.out, "      %s: ", question)
	}
	line, _ := p.in.ReadString('\n')
	if !p.tty || !strings.HasSuffix(line, "\n") {
		fmt.Fprintln(p.out)
	}
	if line = strings.TrimSpace(line); line != "" {
		return line
	}
	return def
}

func (p *prompter) yesNo(question string, def bool) bool {
	hint := "Y/n"
	if !def {
		hint = "y/N"
	}
	switch strings.ToLower(p.ask(question+" ("+hint+")", "")) {
	case "y", "yes":
		return true
	case "n", "no":
		return false
	}
	return def
}

// initResult is what init did, as --json prints it.
type initResult struct {
	Home        string          `json:"home"`
	Host        string          `json:"host"`
	Account     string          `json:"account"`
	Owner       string          `json:"owner"`
	KeyID       string          `json:"key_id"`
	Fingerprint string          `json:"fingerprint"`
	KeyCreated  bool            `json:"key_created"`
	TagID       string          `json:"tag_id"`
	TagCreated  bool            `json:"tag_created"`
	Expires     string          `json:"expires"`
	Trusted     []string        `json:"trusted_keys"`
	Detected    []detectedAgent `json:"detected_agents"`
	Hooks       []initHook      `json:"hooks"`
	Changed     bool            `json:"changed"`
	Next        []string        `json:"next"`
	// Wazuh is set on a machine with a Wazuh agent that does not collect the launch log yet.
	Wazuh string `json:"wazuh,omitempty"`
}

// initHook is the hook configuration written for one agent.
type initHook struct {
	Agent string     `json:"agent"`
	Files []initFile `json:"files"`
}

type initFile struct {
	Path    string `json:"path"`
	Install string `json:"install_as"`
	Status  string `json:"status"` // written, updated or unchanged
	Note    string `json:"note"`
}

func (a *App) init(args []string) int {
	fs, home := a.flags("init")
	owner := fs.String("owner", "", "who owns your agents: a person, team or company (default: your account name)")
	agent := fs.String("agent", "", "name of your first agent (default: the agent product found on this machine, else my-agent)")
	kind := fs.String("kind", "", "kind of that agent, e.g. claude-code (default: the agent product found)")
	purpose := fs.String("purpose", "", "what the agent is for")
	ttl := fs.String("ttl", "90d", "validity of the first tag, e.g. 90d, 24h")
	keyRef := fs.String("key", "", "owner key id to use (default: the only key in the store, or a new one)")
	anyUser := fs.Bool("any-user", false, "do not bind the first tag to this account")
	anyHost := fs.Bool("any-host", false, "do not bind the first tag to this host")
	var trusts, orgs multi
	fs.Var(&trusts, "trust", "also trust this owner's public key file (repeatable)")
	fs.Var(&orgs, "org-trust", "also trust this org key to sign trust bundles (repeatable)")
	attach := fs.String("attach", "", "write attach hooks for these agent products: auto (the ones found), none or a comma separated list (default: none, or ask)")
	yes := fs.Bool("yes", false, "do not ask: take the flags and the defaults")
	interactive := fs.Bool("interactive", false, "ask the questions on standard input even when it is not a terminal")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("init takes no arguments")
		return exitUsage
	}
	if *asJSON {
		*yes = true
	}
	ask := !*yes && (*interactive || isTerminal(a.Stdin))
	if !*yes && !ask {
		a.failf("pass --yes to take the flags and defaults (for scripts and CI), or --interactive to read the answers from standard input",
			"standard input is not a terminal, so init cannot ask")
		return exitUsage
	}
	d, err := parseTTL(*ttl)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	var attachList []string
	auto := false
	switch strings.ToLower(strings.TrimSpace(*attach)) {
	case "", "none":
	case "auto":
		auto = true
	default:
		for _, n := range strings.Split(*attach, ",") {
			if n = strings.TrimSpace(n); !slices.Contains(integrate.Agents(), n) {
				a.errorf("--attach: unknown agent %q (agents: %s, or auto, none)", n, strings.Join(integrate.Agents(), ", "))
				return exitUsage
			}
			attachList = append(attachList, n)
		}
	}

	out := a.Stdout
	if *asJSON {
		out = io.Discard
	}
	st := a.outStyle()
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	host, _ := os.Hostname()
	me := proc.CurrentUser()
	account := me.Name
	if account == "" {
		account = me.ID
	}
	res := &initResult{Home: s.Root, Host: host, Account: account, Trusted: []string{}, Detected: []detectedAgent{}, Hooks: []initHook{}}
	found := detectAgents()
	if found != nil {
		res.Detected = found
	}
	var pr *prompter
	if ask {
		pr = &prompter{in: bufio.NewReader(a.Stdin), out: out, tty: isTerminal(a.Stdin)}
	}

	fmt.Fprintf(out, "agent-tag init - set up %s on %s\n", account, host)
	fmt.Fprintf(out, "state directory: %s\n\n", s.Root)

	// 1/5 owner
	step(out, st, 1, "Owner")
	explain(out, st, "The name your agents claim in their tags; EDR tools record it. A person, team or company.")
	ownerName := *owner
	if ownerName == "" {
		ownerName = account
		if pr != nil {
			ownerName = pr.ask("owner", account)
		}
	}
	ownerName = strings.TrimSpace(ownerName)
	if ownerName == "" {
		a.errorf("the owner is empty")
		return exitUsage
	}
	res.Owner = ownerName
	if pr == nil || *owner != "" {
		outcome(out, "owner", ownerName)
	}

	// 2/5 owner key
	step(out, st, 2, "Owner key")
	explain(out, st, "Signs your tags. The private key stays in this state directory and is never shared.")
	priv, created, err := a.initKey(s, *keyRef)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	pub := priv.Public().(ed25519.PublicKey)
	res.KeyID, res.Fingerprint, res.KeyCreated = tag.KeyID(pub), tag.Fingerprint(pub), created
	keyFile := filepath.Join(s.Root, "keys", res.KeyID+".key")
	switch {
	case created:
		outcome(out, "created", res.KeyID+"  (fingerprint "+res.Fingerprint+")")
	default:
		outcome(out, "found", res.KeyID+"  (fingerprint "+res.Fingerprint+")")
	}
	outcome(out, "private key", keyFile+"  "+permNote(keyFile))
	if created {
		res.Changed = true
	}

	// 3/5 trust
	step(out, st, 3, "Trust")
	explain(out, st, "Tags verify only against trusted keys. Yours is; trust another owner's key on purpose.")
	changed, err := a.initTrust(s, pub, trusts, orgs, res)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	res.Changed = res.Changed || changed
	for _, k := range res.Trusted {
		outcome(out, "trusting", k)
	}
	if pol, err := policy.Load(); err != nil {
		a.errorf("note: %v", err)
	} else if pol != nil {
		outcome(out, "machine policy", pol.Dir+" is in force: on this machine only its keys count, not the ones above")
	}

	// 4/5 first tag
	step(out, st, 4, "First tag")
	explain(out, st, "Agents run under a tag. This one works for this account on this host only.")
	spec := tagSpec{Owner: ownerName, Agent: *agent, Kind: *kind, Purpose: *purpose, TTL: d, KeyID: res.KeyID}
	if !*anyHost && host != "" {
		spec.Hosts = []string{host}
	}
	if !*anyUser {
		spec.Users = []string{binding.CurrentUserEntry(me)}
	}
	if spec.Agent == "" {
		spec.Agent, spec.Kind = defaultAgent(found, spec.Kind)
		if pr != nil {
			spec.Agent = pr.ask("agent name", spec.Agent)
		}
	} else if spec.Kind == "" {
		_, spec.Kind = defaultAgent(found, "")
	}
	t, tagCreated, err := a.initTag(s, priv, spec)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	res.TagID, res.TagCreated, res.Expires = t.ID, tagCreated, t.Expires().Format(time.RFC3339)
	res.Changed = res.Changed || tagCreated
	verb := "issued"
	if !tagCreated {
		verb = "reusing"
	}
	outcome(out, verb, t.ID)
	outcome(out, "agent", spec.Agent+kindNote(spec.Kind)+", expires "+t.Expires().Format("2006-01-02")+" ("+humanTTL(time.Until(t.Expires()))+")")
	outcome(out, "bound to", bindNote(t))
	if v, err := a.loadVerifier(s, nil, nil); err != nil {
		a.errorf("note: cannot check the new tag: %v", err)
	} else if _, err := v.verify(t.Token, host, time.Now()); err != nil {
		if v.policy == nil {
			a.errorf("the first tag does not verify here: %v", err)
			return exitInvalid
		}
		a.errorf("note: the machine policy does not accept this tag yet: %v", err)
	} else {
		outcome(out, "verified", "signature, expiry, host and revocation check out")
	}

	// 5/5 agent hooks
	step(out, st, 5, "Agent hooks")
	explain(out, st, "For agents that an IDE or an app starts, a hook in their own settings tags every session.")
	chosen := attachList
	switch {
	case auto:
		for _, f := range found {
			chosen = append(chosen, f.Name)
		}
	case pr != nil && len(chosen) == 0:
		for _, f := range found {
			if pr.yesNo("found "+f.Name+" ("+f.Why+"): write its hook configuration?", true) {
				chosen = append(chosen, f.Name)
			}
		}
	}
	chosen = uniq(chosen)
	var left []string
	for _, f := range found {
		if !slices.Contains(chosen, f.Name) {
			left = append(left, f.Name)
		}
	}
	switch {
	case len(found) == 0 && len(chosen) == 0:
		outcome(out, "found", "no agent product on this machine")
	case len(left) > 0 && len(chosen) == 0:
		outcome(out, "found", strings.Join(left, ", "))
		outcome(out, "hooks", "none written; 'agent-tag init --attach auto' writes them")
	case len(left) > 0:
		outcome(out, "not set up", strings.Join(left, ", ")+" ('agent-tag init --attach auto' writes them)")
	}
	bin, err := os.Executable()
	if err == nil {
		bin, err = filepath.Abs(bin)
	}
	if err != nil && len(chosen) > 0 {
		a.errorf("cannot find this executable (%v): the hooks need it", err)
		return exitInvalid
	}
	for _, name := range chosen {
		h, err := writeHooks(s, integrate.Options{Agent: name, TagID: t.ID, KID: t.KID, AgentName: t.Agent, Bin: bin, OS: runtime.GOOS})
		if err != nil {
			a.errorf("%s: %v", name, err)
			return exitInvalid
		}
		res.Hooks = append(res.Hooks, *h)
		verb := "unchanged"
		for _, f := range h.Files {
			if f.Status != "unchanged" {
				res.Changed = true
				verb = "wrote"
			}
		}
		outcome(out, name, fmt.Sprintf("%s %d %s in %s", verb, len(h.Files), pluralOf(len(h.Files), "file", "files"), filepath.Dir(h.Files[0].Path)))
		for _, f := range h.Files {
			fmt.Fprintf(out, "%s%-28s for %s\n", spaces(21), filepath.Base(f.Path), f.Install)
		}
	}
	if len(res.Hooks) > 0 {
		explain(out, st, "agent-tag never edits an agent's own settings: merge or install the files yourself.")
		explain(out, st, "'agent-tag integrate <agent> --tag <id>' says how, and what the agent can enforce.")
	}

	res.Next = nextCommands(t.ID, res.Hooks, found)
	if note := wazuhNote(); note != "" {
		res.Wazuh = note
		fmt.Fprintln(out)
		fmt.Fprintln(out, note)
	}
	fmt.Fprintln(out)
	if res.Changed {
		fmt.Fprintln(out, st.green("Done.")+" Next:")
	} else {
		fmt.Fprintln(out, st.green("Already set up, nothing changed.")+" Next:")
	}
	printNext(out, st, res.Next)
	if *asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	}
	return exitOK
}

// step prints a step heading.
func step(w io.Writer, st style, n int, title string) {
	if n > 1 {
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "%s\n", st.bold(fmt.Sprintf("[%d/%d] %s", n, initSteps, title)))
}

// explain prints the one-line explanation under a step heading.
func explain(w io.Writer, st style, text string) { fmt.Fprintf(w, "      %s\n", st.dim(text)) }

// outcome prints one outcome line of a step, the label in a fixed column.
func outcome(w io.Writer, label, text string) {
	fmt.Fprintf(w, "      %-14s %s\n", label, text)
}

func spaces(n int) string { return strings.Repeat(" ", n) }

// printNext prints the next commands, each under a comment that says what
// it does, so that the lines can be copied as they are.
func printNext(w io.Writer, st style, cmds []string) {
	for i, c := range cmds {
		cmd, note, _ := strings.Cut(c, "\t")
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "  %s\n  %s\n", st.dim("# "+note), cmd)
	}
}

// nextCommands are the exact commands that follow a first-run setup, each
// with its comment after a tab.
func nextCommands(tagID string, hooks []initHook, found []detectedAgent) []string {
	run := "claude"
	if len(found) > 0 {
		for _, p := range agentProducts {
			if p.Name == found[0].Name {
				run = p.Bins[0]
			}
		}
	}
	next := []string{
		"agent-tag run --tag " + tagID + " -- " + run + "\tlaunch an agent under your tag",
		"agent-tag list\tsee the tagged agents that run now",
		"agent-tag scan\tcheck every agent on this machine, tagged or not",
	}
	hooked := map[string]bool{}
	for _, h := range hooks {
		hooked[h.Agent] = true
	}
	for _, f := range found {
		if !hooked[f.Name] {
			next = append(next, "agent-tag init --attach "+f.Name+"\twrite the hook configuration for "+f.Name)
			break
		}
	}
	return append(next,
		"agent-tag completion bash\tshell completion (also zsh, fish, powershell)",
		"agent-tag help\tevery command, with an example each",
	)
}

func pluralOf(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func uniq(in []string) []string {
	var out []string
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// permNote says how a secret file is protected.
func permNote(path string) string {
	if runtime.GOOS == "windows" {
		return "(readable by your account, through the permissions of your profile folder)"
	}
	st, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("(mode %04o, only you can read it)", st.Mode().Perm())
}

// initKey returns the owner key to use: the one named, the only one in the
// store, or a new one. The state directory is created readable by its owner
// only, before any key is written.
func (a *App) initKey(s *store.Store, ref string) (priv ed25519.PrivateKey, created bool, err error) {
	if err := os.MkdirAll(s.Root, 0o700); err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Join(s.Root, "keys"), 0o700); err != nil {
		return nil, false, err
	}
	own, err := s.OwnKeys()
	if err != nil {
		return nil, false, err
	}
	if ref != "" || len(own) > 0 {
		priv, err = s.LoadPrivate(ref)
		return priv, false, err
	}
	pub, priv, err := tag.GenerateKey()
	if err != nil {
		return nil, false, err
	}
	if _, err := s.SaveKeyPair(pub, priv); err != nil {
		return nil, false, err
	}
	return priv, true, nil
}

// initTrust makes sure the owner key and the keys asked for are trusted, and
// lists the owner keys trusted here. It reports whether it changed anything.
func (a *App) initTrust(s *store.Store, pub ed25519.PublicKey, trusts, orgs []string, res *initResult) (bool, error) {
	changed := false
	trusted, err := s.Trust()
	if err != nil {
		return false, err
	}
	if _, ok := trusted[tag.KeyID(pub)]; !ok {
		if _, err := s.AddTrusted(filepath.Join(s.Root, "keys", tag.KeyID(pub)+".pub"), false); err != nil {
			return false, err
		}
		changed = true
	}
	for _, f := range trusts {
		k, err := readPublicKey(f)
		if err != nil {
			return false, fmt.Errorf("--trust %s: %w", f, err)
		}
		if _, ok := trusted[tag.KeyID(k)]; !ok {
			changed = true
		}
		if _, err := s.AddTrusted(f, false); err != nil {
			return false, err
		}
	}
	for _, f := range orgs {
		k, err := readPublicKey(f)
		if err != nil {
			return false, fmt.Errorf("--org-trust %s: %w", f, err)
		}
		org, err := s.OrgTrust()
		if err != nil {
			return false, err
		}
		if _, ok := org[tag.KeyID(k)]; !ok {
			changed = true
		}
		if _, err := s.AddTrusted(f, true); err != nil {
			return false, err
		}
		res.Trusted = append(res.Trusted, "org key "+tag.KeyID(k)+" (signs trust bundles; run 'agent-tag pull <bundle>')")
	}
	if trusted, err = s.Trust(); err != nil {
		return false, err
	}
	var list []string
	for kid, k := range trusted {
		who := "your key"
		if !k.Equal(pub) {
			who = "another owner's key"
		}
		list = append(list, fmt.Sprintf("%s  %s", kid, who))
	}
	slices.Sort(list)
	res.Trusted = append(list, res.Trusted...)
	return changed, nil
}

// tagSpec is what the first tag has to say.
type tagSpec struct {
	Owner, Agent, Kind, Purpose string
	TTL                         time.Duration
	KeyID                       string
	Hosts, Users                []string
}

// initTag returns a tag of the store that says exactly spec and does not
// expire soon, or issues one. A second run with the same answers finds the
// first run's tag, so init can run again.
func (a *App) initTag(s *store.Store, priv ed25519.PrivateKey, spec tagSpec) (*tag.Tag, bool, error) {
	tags, err := s.Tags()
	if err != nil {
		return nil, false, err
	}
	var revoked tag.Revocations
	if v, err := a.loadVerifier(s, nil, nil); err == nil {
		revoked = v.revs
	}
	renew := min(7*24*time.Hour, spec.TTL/4)
	now := time.Now()
	for i := len(tags) - 1; i >= 0; i-- {
		t := tags[i]
		if t.Owner == spec.Owner && t.Agent == spec.Agent && t.Kind == spec.Kind && t.Purpose == spec.Purpose &&
			tag.ShortKeyID(t.KID) == tag.ShortKeyID(spec.KeyID) && slices.Equal(t.Hosts, spec.Hosts) && slices.Equal(t.Users, spec.Users) &&
			len(t.Exe) == 0 && len(t.Launch) == 0 && len(t.Links) == 0 &&
			t.Expires().Sub(now) > renew && !revoked.IsRevoked(t.ID) {
			return t, false, nil
		}
	}
	id, err := tag.NewID(tag.Fingerprint(priv.Public().(ed25519.PublicKey)))
	if err != nil {
		return nil, false, err
	}
	token, err := tag.Sign(priv, tag.Payload{
		V: tag.Version, ID: id, KID: tag.Fingerprint(priv.Public().(ed25519.PublicKey)), Owner: spec.Owner, Agent: spec.Agent,
		Kind: spec.Kind, Purpose: spec.Purpose, IssuedAt: now.Unix(), ExpiresAt: now.Add(spec.TTL).Unix(), Hosts: spec.Hosts, Users: spec.Users,
	})
	if err != nil {
		return nil, false, err
	}
	t, err := tag.Parse(token)
	if err != nil {
		return nil, false, err
	}
	return t, true, s.SaveTag(t)
}

// defaultAgent names the first agent after the agent product found on this
// machine, when there is exactly one.
func defaultAgent(found []detectedAgent, kind string) (name, k string) {
	if len(found) == 1 {
		return found[0].Name, found[0].Name
	}
	if kind == "" {
		kind = "custom"
	}
	return "my-agent", kind
}

func kindNote(kind string) string {
	if kind == "" {
		return ""
	}
	return " (" + kind + ")"
}

// bindNote describes the bindings of a tag in a few words.
func bindNote(t *tag.Tag) string {
	var parts []string
	if len(t.Users) > 0 {
		parts = append(parts, "account "+strings.Join(t.Users, ", "))
	}
	if len(t.Hosts) > 0 {
		parts = append(parts, "host "+strings.Join(t.Hosts, ", "))
	}
	if len(parts) == 0 {
		return "nothing: anyone who holds the tag can use it anywhere"
	}
	return strings.Join(parts, " on ")
}

// humanTTL renders a duration as days, or hours below two days.
func humanTTL(d time.Duration) string {
	if d < 48*time.Hour {
		return fmt.Sprintf("%dh left", int(d.Hours()))
	}
	return fmt.Sprintf("%d days left", int(d.Hours()/24))
}

// writeHooks writes the files that integrate generates for o under the
// state directory's integrations/<agent>/. The agent's own settings are
// never touched: the files say where they belong and how to merge them.
func writeHooks(s *store.Store, o integrate.Options) (*initHook, error) {
	plan, err := integrate.Generate(o)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(s.Root, "integrations", o.Agent)
	h := &initHook{Agent: o.Agent}
	for _, f := range plan.Files {
		path := filepath.Join(dir, f.Name)
		status := "written"
		if old, err := os.ReadFile(path); err == nil {
			status = "updated"
			if bytes.Equal(old, f.Content) {
				status = "unchanged"
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if status != "unchanged" {
			mode := os.FileMode(0o644)
			if f.Exec {
				mode = 0o755
			}
			if err := safefile.Write(path, f.Content, mode); err != nil {
				return nil, err
			}
		}
		h.Files = append(h.Files, initFile{Path: path, Install: f.Dest, Status: status, Note: f.Note})
	}
	return h, nil
}

// readPublicKey reads and parses a public key file.
func readPublicKey(file string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return tag.ParsePublicKey(string(data))
}
