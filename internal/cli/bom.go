package cli

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/petrhromadka/agent-tag/internal/bom"
	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/passport"
	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

const bomUsage = `Usage: agent-tag bom <tag> --model <vendor/model> [flags]
       agent-tag bom verify <file|tag> [flags]

  agent-tag bom <tag> --model <vendor/model> [--launch <launch id>] [flags]
  agent-tag bom verify <file|tag id|-> [flags]

bom writes the agent's bill of materials: a CycloneDX 1.6 document with the agent harness, the model
you name and every MCP server, skill, hook and rules file of the agent's configuration with its hash
(the inventory of 'agent-tag inventory'), wrapped in an in-toto Statement in a DSSE envelope signed
with the owner key. It goes to bom/<tag id>.dsse.json in the state directory unless you name --out;
'agent-tag report --inventory' lists the agents whose configuration has drifted from it.
verify checks the signature against the keys this machine trusts, the statement, the tag, and then
reads the configuration again and names every component that no longer matches.
Run 'agent-tag help bom' or 'agent-tag help bom verify' for the flags.

Example:
  agent-tag bom agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815 --model anthropic/claude-sonnet-5-5
`

// bomPath is where 'bom' writes the BOM of a tag by default, and where scan
// and report look for BOMs.
func bomPath(s *store.Store, tagID string) string {
	return filepath.Join(bomDir(s), tagID+bomSuffix)
}

func bomDir(s *store.Store) string { return filepath.Join(s.Root, "bom") }

const bomSuffix = ".dsse.json"

func (a *App) bomCmd(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "verify":
			return a.bomVerify(args[1:])
		case "help":
			fmt.Fprint(a.Stdout, bomUsage)
			return exitOK
		}
	}
	return a.bomMake(args)
}

// addBOMInventoryFlags registers the flags that say where the configuration is read: the same
// meaning as on 'inventory', for one agent.
func addBOMInventoryFlags(fs *flag.FlagSet, cwdDefault bool) *invFlags {
	f := &invFlags{cwdDefault: cwdDefault}
	usage := "project directory whose own MCP, hook, skill and rules files are read (\"none\" reads no project)"
	if cwdDefault {
		usage += "; default: the current directory, unless it is your home directory"
	} else {
		usage += "; default: the project the BOM was made for"
	}
	f.project = fs.String("project", "", usage)
	f.allUsers = fs.Bool("all-users", false, "read the files of every account on this machine, not only yours")
	f.path = fs.String("path", "", "PATH a server's command is looked up in (default: this process's PATH)")
	f.catalog = fs.String("catalog", "", "agent catalog file (default: the built-in catalog, catalog/agents.json)")
	return f
}

// bomJSON is 'bom --json'.
type bomJSON struct {
	File       string   `json:"file,omitempty"`
	Tag        string   `json:"tag"`
	Kid        string   `json:"kid"`
	Agent      string   `json:"agent"`
	Kind       string   `json:"kind"`
	Model      string   `json:"model"`
	Serial     string   `json:"serial_number"`
	BOMDigest  string   `json:"bom_digest"`
	Harness    string   `json:"harness_sha256,omitempty"`
	HarnessSrc string   `json:"harness_source,omitempty"`
	Components int      `json:"components"`
	Counts     any      `json:"counts"`
	Project    string   `json:"project,omitempty"`
	Problems   []string `json:"problems,omitempty"`
}

func (a *App) bomMake(args []string) int {
	fs, home := a.flags("bom")
	model := fs.String("model", "", "the model the agent runs, as vendor/model-id (required: agent-tag cannot see which model an agent calls)")
	launch := fs.String("launch", "", "take the harness executable's SHA-256 from this launch (a launch id from the launch log) instead of the tag's exe binding")
	logFile := fs.String("launch-log", "", "launch log to read (default: this machine's)")
	out := fs.String("out", "", "write the signed BOM here ('-' for standard output; default: bom/<tag id>.dsse.json in the state directory)")
	keyRef := fs.String("key", "", "owner key id, fingerprint or key file (default: the key that signed the tag)")
	kind := fs.String("agent", "", "the agent's catalog kind, for a tag that names none ('agent-tag catalog' lists the kinds)")
	f := addBOMInventoryFlags(fs, true)
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 || *model == "" {
		a.failf("name the tag and the model: 'agent-tag bom <tag id> --model vendor/model-id'", "bom needs a tag and --model")
		fmt.Fprint(a.Stderr, bomUsage)
		return exitUsage
	}
	if err := bom.CheckModel(*model); err != nil {
		a.errorf("--model: %v", err)
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	h, _ := os.Hostname()
	t, _, _, err := a.verifyRef(s, pos[0], nil, nil, h)
	if err != nil {
		a.failf("check the tag with 'agent-tag verify "+pos[0]+"'; a BOM is made only for a tag that is valid and not revoked here",
			"the tag is not valid, so no BOM is made for it: %v", err)
		return exitInvalid
	}
	agentKind := t.Kind
	switch {
	case agentKind == "" && *kind == "":
		a.failf("pass --agent <kind> ('agent-tag catalog' lists them), or issue the tag with --kind", "tag %s names no agent kind, so the BOM cannot tell which configuration is the agent's", t.ID)
		return exitUsage
	case agentKind == "":
		agentKind = *kind
	case *kind != "" && *kind != agentKind:
		a.failf("drop --agent, or make the BOM for a tag of that kind", "--agent %s: the tag is for %s", *kind, agentKind)
		return exitUsage
	}
	f.agents = repeated{agentKind}
	opt, ok := a.inventoryOptions(f)
	if !ok {
		return exitInvalid
	}
	product := opt.Catalog.Kind(agentKind)
	if product == nil {
		a.failf("'agent-tag catalog' lists the kinds", "agent kind %q is not in the catalog", agentKind)
		return exitUsage
	}
	exe := bom.ExeFromBinding(t)
	if *launch != "" {
		rec, err := a.launchRecord(*logFile, *launch, t)
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		if rec.ExeSHA256 != "" {
			mode := rec.Launch
			if mode == "" {
				mode = launchlog.LaunchRun
			}
			exe = &bom.Exe{SHA256: rec.ExeSHA256, Source: "launch " + rec.LaunchID, LaunchID: rec.LaunchID, Host: rec.Host, Launch: mode}
		} else {
			a.errorf("note: launch %s recorded no executable hash; the harness hash is the tag's binding", *launch)
		}
	}

	ref := *keyRef
	if ref == "" {
		ref = t.KID
	}
	priv, err := s.LoadPrivate(ref)
	if err != nil {
		a.failf("run this on the machine that holds the owner key, or name it with --key <key id>", "the owner key is needed to sign: %v", err)
		return exitInvalid
	}
	if pub := priv.Public().(ed25519.PublicKey); tag.KeyID(pub) != tag.ShortKeyID(t.KID) {
		a.errorf("key %s did not sign tag %s (key %s did): a BOM is signed by the key of its tag", tag.KeyID(pub), t.ID, tag.ShortKeyID(t.KID))
		return exitInvalid
	}

	now := time.Now()
	opt.Now = now
	inv := inventory.Collect(opt)
	doc, err := bom.Build(bom.Options{Tag: t, AgentName: product.Name, Model: *model, Inventory: inv, AllUsers: *f.allUsers,
		Exe: exe, ToolVersion: a.Version, Now: now})
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	st, err := bom.NewStatement(doc, t)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	body, err := st.Marshal()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	env, err := bom.Sign(priv, bom.PayloadType, body)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	signed, err := env.Marshal()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	digest, err := bom.Digest(st.Predicate)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}

	dest := *out
	if dest == "" {
		dest = bomPath(s, t.ID)
	}
	if dest == "-" {
		if _, err := a.Stdout.Write(signed); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	} else if err := safefile.Write(dest, signed, 0o644); err != nil { //nolint:gosec // a BOM is a signed statement, not a secret; the other accounts of the host read it
		a.errorf("%v", err)
		return exitInvalid
	}

	counts := inv.Counts()
	res := bomJSON{File: dest, Tag: t.ID, Kid: t.KID, Agent: t.Agent, Kind: agentKind, Model: *model, Serial: doc.SerialNumber,
		BOMDigest: digestText(digest), Harness: doc.Harness().SHA256(), HarnessSrc: doc.Harness().Property(bom.PropExeFrom),
		Components: counts.Total(), Counts: counts, Project: inv.Project, Problems: inv.Problems}
	if dest == "-" {
		res.File = ""
	}
	if *asJSON {
		if dest == "-" {
			a.errorf("note: --json and --out - both want standard output; the BOM was written there and the summary is skipped")
			return exitOK
		}
		return a.printJSON(res)
	}
	w := a.Stdout
	st2 := a.outStyle()
	if dest == "-" {
		w, st2 = a.Stderr, a.errStyle()
	}
	fmt.Fprintf(w, "%s the agent BOM of %s with the owner key\n", st2.green("signed"), t.ID)
	fields := []field{
		{"agent", fmt.Sprintf("%s (%s), tag %s of %s", product.Name, agentKind, t.Agent, t.Owner)},
		{"model", *model + " (named by you; agent-tag cannot see it)"},
	}
	if res.Harness != "" {
		fields = append(fields, field{"harness", "sha256:" + res.Harness + " (" + res.HarnessSrc + ")"})
	} else {
		fields = append(fields, field{"harness", "no executable hash: the tag pins no sha256 and no --launch was given"})
	}
	fields = append(fields, field{"components", fmt.Sprintf("%d (%d MCP servers, %d skills, %d hooks, %d rules files)", counts.Total(), counts.MCP, counts.Skills, counts.Hooks, counts.Rules)},
		field{"project", orNone(inv.Project, "none")},
		field{"BOM digest", res.BOMDigest},
		field{"serial", doc.SerialNumber})
	if dest != "-" {
		fields = append([]field{{"file", dest}}, fields...)
	}
	writeFields(w, st2, "  ", fields)
	if dest != "-" {
		fmt.Fprintf(w, "\nnext:\n  agent-tag bom verify %s\n  agent-tag export passport %s --bom %s --issuer <url> --controller <origin> --model %s\n", t.ID, t.ID, dest, *model)
	}
	if counts.Total() == 0 {
		a.errorf("note: no MCP server, skill, hook or rules file of %s was found; the BOM lists the harness and the model only", agentKind)
	}
	for _, p := range inv.Problems {
		a.errorf("note: %s", p)
	}
	return exitOK
}

// digestText writes a digest as "sha-256:<base64url>", the form a passport carries.
func digestText(d passport.Digest) string { return d.Alg + ":" + d.Val }

// launchRecord returns the start or attach record of a launch of a tag.
func (a *App) launchRecord(logFile, launchID string, t *tag.Tag) (*launchlog.Record, error) {
	path := logFile
	if path == "" {
		dir, err := marker.Dir()
		if err != nil {
			return nil, err
		}
		path = launchlog.Path(dir)
	}
	rec, err := findLaunch(path, launchID)
	if err != nil {
		return nil, err
	}
	if rec.TagID != t.ID {
		return nil, fmt.Errorf("launch %s ran tag %s, not %s", launchID, rec.TagID, t.ID)
	}
	return rec, nil
}

// trustKeys lists the keys of a trust set in key id order.
func trustKeys(ts tag.TrustSet) []ed25519.PublicKey {
	ids := make([]string, 0, len(ts))
	for id := range ts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]ed25519.PublicKey, 0, len(ids))
	for _, id := range ids {
		out = append(out, ts[id])
	}
	return out
}

// bomVerifyJSON is 'bom verify --json'.
type bomVerifyJSON struct {
	Valid      bool             `json:"valid"`
	Tag        *tagInfo         `json:"tag,omitempty"`
	Model      string           `json:"model,omitempty"`
	BOMDigest  string           `json:"bom_digest,omitempty"`
	Components int              `json:"components"`
	Taken      string           `json:"taken,omitempty"`
	Checks     []passport.Check `json:"checks"`
	Drift      *bom.Drift       `json:"drift,omitempty"`
}

func (a *App) bomVerify(args []string) int {
	fs, home := a.flags("bom verify")
	var pub repeated
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable)")
	tagRef := fs.String("tag", "", "the tag the BOM must describe: id, file or token (default: the tag the BOM names, from this machine's tags)")
	noDrift := fs.Bool("no-drift", false, "check the signature and the statement only; do not read this machine's configuration")
	forceDrift := fs.Bool("drift", false, "compare with this machine's configuration even when the BOM was made on another host")
	f := addBOMInventoryFlags(fs, false)
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.failf("name a BOM file, a tag id, or '-' for standard input", "bom verify needs one BOM")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	data, name, err := a.readBOM(s, pos[0])
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	v, verr := a.loadVerifier(s, pub, nil)
	if verr != nil {
		a.errorf("%v", verr)
		return exitInvalid
	}

	res := bomVerifyJSON{Checks: []passport.Check{}}
	add := func(check, state, format string, args ...any) {
		res.Checks = append(res.Checks, passport.Check{Name: check, State: state, Detail: fmt.Sprintf(format, args...)})
	}
	finish := func() int {
		res.Valid = true
		for _, c := range res.Checks {
			if c.State == passport.Fail {
				res.Valid = false
			}
		}
		if *asJSON {
			a.printJSON(res)
		} else {
			a.printBOMResult(&res, name)
		}
		if !res.Valid {
			return exitInvalid
		}
		return exitOK
	}

	env, err := bom.ParseEnvelope(data)
	if err != nil {
		add("envelope", passport.Fail, "%s: %v", name, err)
		return finish()
	}
	if env.PayloadType != bom.PayloadType {
		add("envelope", passport.Fail, "the payload type is %q, not %s", env.PayloadType, bom.PayloadType)
		return finish()
	}
	body, err := env.Body()
	if err != nil {
		add("envelope", passport.Fail, "%v", err)
		return finish()
	}
	add("envelope", passport.OK, "DSSE, payload type %s", env.PayloadType)

	var signers []ed25519.PublicKey
	for _, r := range env.Verify(trustKeys(v.trust)) {
		if r.Err != nil {
			add("signature", passport.Fail, "signature %d: %v", r.Index+1, r.Err)
			continue
		}
		signers = append(signers, r.Key)
		add("signature", passport.OK, "signature %d: EdDSA, signed by trusted key %s", r.Index+1, tag.KeyID(r.Key))
	}

	st, err := bom.ParseStatement(body)
	if err != nil {
		add("statement", passport.Fail, "%v", err)
		return finish()
	}
	doc, err := st.Document()
	if err != nil {
		add("statement", passport.Fail, "%v", err)
		return finish()
	}
	add("statement", passport.OK, "in-toto Statement v1 of a CycloneDX %s BOM, %d subject%s", doc.SpecVersion, len(st.Subject), pluralS(len(st.Subject)))
	h := doc.Harness()
	for i := range doc.Components {
		if doc.Components[i].Property(bom.PropArtifact) != "" {
			res.Components++
		}
	}
	res.Taken = doc.Metadata.Timestamp
	if m := doc.Model(); m != nil {
		res.Model = m.Name
		if m.Supplier != nil {
			res.Model = m.Supplier.Name + "/" + m.Name
		}
	}
	if d, err := bom.Digest(st.Predicate); err == nil {
		res.BOMDigest = digestText(d)
		add("bom", passport.OK, "%d components, digest %s", res.Components, res.BOMDigest)
	} else {
		add("bom", passport.Fail, "%v", err)
	}
	if want := h.SHA256(); want != "" && !subjectHas(st, want) {
		add("subject", passport.Fail, "the harness hash %s is not a subject of the statement", want)
	}

	if len(signers) > 0 {
		for _, c := range a.bomTagChecks(s, v, doc, st, *tagRef, signers, &res) {
			res.Checks = append(res.Checks, c)
		}
	} else {
		add("tag", passport.Skip, "no signature verified, so no tag is looked for")
	}

	a.bomDriftChecks(s, f, fs, doc, *noDrift, *forceDrift, &res, add)
	return finish()
}

// readBOM reads a BOM from a file, '-' or the default file of a tag id.
func (a *App) readBOM(s *store.Store, ref string) (data []byte, name string, err error) {
	if ref == "-" {
		data, err = io.ReadAll(a.Stdin)
		return data, "standard input", err
	}
	data, err = os.ReadFile(ref)
	if errors.Is(err, os.ErrNotExist) && tag.IsID(ref) {
		p := bomPath(s, ref)
		if data, err = os.ReadFile(p); err == nil {
			return data, p, nil
		}
		return nil, ref, fmt.Errorf("no BOM of tag %s here (agent-tag bom %s --model vendor/model-id makes one)", ref, ref)
	}
	return data, ref, err
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func subjectHas(st *bom.Statement, sha string) bool {
	for _, sub := range st.Subject {
		if sub.Digest["sha256"] == sha {
			return true
		}
	}
	return false
}

// bomTagChecks ties the BOM to the tag it names: the tag verifies on this machine, its key is one
// of those that signed the BOM, and the statement's first subject is that tag.
func (a *App) bomTagChecks(s *store.Store, v *verifier, doc *bom.Document, st *bom.Statement, ref string, signers []ed25519.PublicKey, res *bomVerifyJSON) []passport.Check {
	fail := func(format string, args ...any) []passport.Check {
		return []passport.Check{{Name: "tag", State: passport.Fail, Detail: fmt.Sprintf(format, args...)}}
	}
	skip := func(format string, args ...any) []passport.Check {
		return []passport.Check{{Name: "tag", State: passport.Skip, Detail: fmt.Sprintf(format, args...)}}
	}
	id := doc.Harness().Property(bom.PropTagID)
	if id == "" {
		return fail("the BOM names no tag (agent-tag:tag-id of its component)")
	}
	if ref == "" {
		ref = id
	}
	token, _, err := v.resolve(s, ref, a.Stdin)
	if err != nil {
		return skip("the BOM is for tag %s, which this machine does not have (%v); pass --tag <file> to check it against one", id, err)
	}
	h, _ := os.Hostname()
	t, err := v.verify(token, h, time.Now())
	if err != nil {
		return fail("%s is not valid on this machine: %v", ref, err)
	}
	if t.ID != id {
		return fail("the BOM is for tag %s, not %s", id, t.ID)
	}
	res.Tag = infoOf(t)
	signed := false
	for _, k := range signers {
		if tag.KeyID(k) == tag.ShortKeyID(t.KID) {
			signed = true
		}
	}
	if !signed {
		return fail("tag %s belongs to key %s, which did not sign the BOM", t.ID, tag.ShortKeyID(t.KID))
	}
	out := []passport.Check{{Name: "tag", State: passport.OK, Detail: fmt.Sprintf("%s is valid and not revoked, signed by the key that signed the BOM (owner %q, agent %s)", t.ID, t.Owner, t.Agent)}}
	want, err := bom.TagSubject(t)
	switch {
	case err != nil:
		out = append(out, passport.Check{Name: "subject", State: passport.Fail, Detail: err.Error()})
	case st.Subject[0].Name != want.Name || st.Subject[0].Digest["sha256"] != want.Digest["sha256"]:
		out = append(out, passport.Check{Name: "subject", State: passport.Fail, Detail: "the statement's first subject is not this tag's policy digest: the tag was changed or the statement is for another tag"})
	default:
		out = append(out, passport.Check{Name: "subject", State: passport.OK, Detail: "the first subject is the tag and the digest of its policy"})
	}
	return out
}

// bomDriftChecks reads this machine's configuration again and compares it with the BOM.
func (a *App) bomDriftChecks(s *store.Store, f *invFlags, fs *flag.FlagSet, doc *bom.Document, noDrift, force bool, res *bomVerifyJSON, add func(check, state, format string, args ...any)) {
	if noDrift {
		add("drift", passport.Skip, "not checked (--no-drift)")
		return
	}
	h := doc.Harness()
	kind := h.Property(bom.PropKind)
	given := map[string]bool{}
	fs.Visit(func(fl *flag.Flag) { given[fl.Name] = true })
	if !given["project"] {
		p := ""
		for _, pp := range doc.Metadata.Properties {
			if pp.Name == bom.PropProject {
				p = pp.Value
			}
		}
		if p == "" {
			p = "none"
		}
		f.project = &p
	}
	if !given["all-users"] {
		all := false
		for _, pp := range doc.Metadata.Properties {
			if pp.Name == bom.PropAllUsers && pp.Value == "true" {
				all = true
			}
		}
		f.allUsers = &all
	}
	if p := *f.project; p != "none" && p != "" {
		if fi, err := os.Stat(p); err != nil || !fi.IsDir() {
			if given["project"] {
				add("drift", passport.Fail, "--project %s: not a directory", p)
				return
			}
			none := "none"
			f.project = &none
			add("drift", passport.Skip, "the project %s of the BOM is not on this machine, so its project-scope components are not compared", p)
		}
	}
	f.agents = repeated{kind}
	opt, ok := a.inventoryOptions(f)
	if !ok {
		add("drift", passport.Fail, "the configuration could not be read (see above)")
		return
	}
	opt.Now = time.Now()
	cur := inventory.Collect(opt)
	if dev := docDevice(doc); !force && dev != "" && cur.Device != "" && dev != cur.Device {
		add("drift", passport.Skip, "the BOM was made on %s and this is %s, so this machine's configuration says nothing about it (--drift compares anyway)", dev, cur.Device)
		return
	}
	d := doc.Compare(cur)
	res.Drift = d
	for _, sk := range d.Skipped {
		add("drift", passport.Skip, "not compared: %s", sk)
	}
	if d.Empty() {
		add("drift", passport.OK, "all %d components match this machine's configuration", res.Components)
		return
	}
	for _, c := range d.Changes {
		add("drift", passport.Fail, "%s %s", c.Label(), c.Describe())
	}
}

func docDevice(doc *bom.Document) string {
	for _, p := range doc.Metadata.Properties {
		if p.Name == bom.PropDevice {
			return p.Value
		}
	}
	return ""
}

func (a *App) printBOMResult(res *bomVerifyJSON, name string) {
	st := a.outStyle()
	state := st.green("valid")
	if !res.Valid {
		state = st.red("not valid")
	}
	fmt.Fprintf(a.Stdout, "agent BOM %s (%s)\n", state, name)
	var fields []field
	if res.Tag != nil {
		fields = append(fields, field{"agent", res.Tag.Agent + ", owner " + res.Tag.Owner}, field{"tag", res.Tag.ID})
	}
	if res.Model != "" {
		fields = append(fields, field{"model", res.Model + " (named by the owner)"})
	}
	if res.Taken != "" {
		fields = append(fields, field{"made", res.Taken})
	}
	if res.BOMDigest != "" {
		fields = append(fields, field{"BOM digest", res.BOMDigest})
	}
	writeFields(a.Stdout, st, "  ", fields)
	fmt.Fprintf(a.Stdout, "\n%s\n", st.bold("Checks"))
	width := 0
	for _, ch := range res.Checks {
		width = max(width, len(ch.Name))
	}
	for _, ch := range res.Checks {
		fmt.Fprintf(a.Stdout, "  %s  %s  %s\n", pad(st.state(ch.State), 4, false), pad(ch.Name, width, false), ch.Detail)
	}
}

// bomSummary reads the BOMs of this machine's state directory and checks
// each against the configuration just read. It returns nil when the machine
// has no BOM, so a report says nothing about BOMs on a machine that makes none.
func (a *App) bomSummary(s *store.Store, inv *inventory.Inventory) (*bom.Summary, error) {
	files, err := safefile.List(bomDir(s), "", bomSuffix)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, nil
	}
	v, err := a.loadVerifier(s, nil, nil)
	if err != nil {
		return nil, err
	}
	keys := trustKeys(v.trust)
	var entries []bom.Entry
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			entries = append(entries, bom.Entry{File: filepath.Base(f), Status: bom.StatusInvalid, Detail: err.Error()})
			continue
		}
		entries = append(entries, bom.Evaluate(filepath.Base(f), data, keys, inv))
	}
	return bom.Summarize(entries), nil
}
