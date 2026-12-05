package cli

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Delegation statuses, as 'agent-tag device' prints them.
const (
	statusValid     = "valid"
	statusExpired   = "expired"
	statusNotYet    = "not yet valid"
	statusRevoked   = "revoked"
	statusWrongHost = "not for this host"
	statusUntrusted = "untrusted owner"
	statusOther     = "other device"
	statusInvalid   = "invalid"
)

// delegationEntry is a stored delegation file and what parsing it gave.
type delegationEntry struct {
	File string
	D    *tag.Delegation // nil when the file does not parse with the trust
	Err  error
}

// loadDelegations parses the delegations installed in the store with the
// verifier's trust.
func loadDelegations(s *store.Store, v *verifier) ([]delegationEntry, error) {
	files, err := s.Delegations()
	if err != nil {
		return nil, err
	}
	out := make([]delegationEntry, 0, len(files))
	for _, f := range files {
		d, err := tag.ParseDelegation(f.Token, v.trust)
		out = append(out, delegationEntry{File: f.Path, D: d, Err: err})
	}
	return out, nil
}

// delegationStatus says whether an installed delegation can be used by the
// device key dev on host at now.
func delegationStatus(e delegationEntry, v *verifier, dev ed25519.PublicKey, host string, now time.Time) string {
	switch {
	case e.D == nil && tag.IsUntrusted(e.Err):
		return statusUntrusted
	case e.D == nil:
		return statusInvalid
	case dev == nil || !e.D.DeviceKey().Equal(dev):
		return statusOther
	case v.revs.IsRevoked(e.D.ID):
		return statusRevoked
	case now.Unix() >= e.D.ExpiresAt:
		return statusExpired
	case e.D.CheckTime(now) != nil:
		return statusNotYet
	case !tag.HostAllowed(e.D.Hosts, host):
		return statusWrongHost
	}
	return statusValid
}

// device manages this device's key and its delegations (spec section 14).
func (a *App) device(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "init":
			return a.deviceInit(args[1:])
		case "install":
			return a.deviceInstall(args[1:])
		case "show":
			return a.deviceShow(args[1:])
		}
	}
	return a.deviceShow(args)
}

func (a *App) deviceInit(args []string) int {
	fs, home := a.flags("device init")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("device init takes no arguments")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	pub, err := s.CreateDevice()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	host, _ := os.Hostname()
	if *asJSON {
		return a.printJSON(deviceJSON{Device: &deviceKeyJSON{Fingerprint: tag.Fingerprint(pub), PublicKey: s.DevicePath(true)}, Host: host, Delegations: []delegationJSON{}})
	}
	st := a.outStyle()
	fmt.Fprintf(a.Stdout, "%s device key %s\n\n", st.green("created"), st.bold(tag.Fingerprint(pub)))
	writeFields(a.Stdout, st, "  ", []field{{"device key", tag.Fingerprint(pub)}, {"host", host}, {"public key", s.DevicePath(true)}})
	fmt.Fprintf(a.Stdout, "\nSend the public key file to the owner of the agent keys. The owner runs\n")
	fmt.Fprintf(a.Stdout, "  agent-tag delegate --device %s --host %s --out delegation.jws\n", "device.pub", host)
	fmt.Fprintf(a.Stdout, "and you install the result here with\n  agent-tag device install delegation.jws\n")
	return exitOK
}

// deviceJSON is the JSON form of 'agent-tag device'.
type deviceJSON struct {
	Device      *deviceKeyJSON   `json:"device"`
	Host        string           `json:"host"`
	Delegations []delegationJSON `json:"delegations"`
}

type deviceKeyJSON struct {
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
}

type delegationJSON struct {
	ID      string   `json:"id,omitempty"`
	Owner   string   `json:"owner,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	AllTags bool     `json:"all_tags,omitempty"`
	Device  string   `json:"device,omitempty"`
	Issued  string   `json:"issued,omitempty"`
	Expires string   `json:"expires,omitempty"`
	Status  string   `json:"status"`
	File    string   `json:"file"`
	Error   string   `json:"error,omitempty"`
}

func (a *App) deviceShow(args []string) int {
	fs, home := a.flags("device show")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.failf("use 'agent-tag device init', 'agent-tag device show' or 'agent-tag device install <file>'", "device: unknown argument %q (commands: init, show, install <file|->)", pos[0])
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	host, _ := os.Hostname()
	res := deviceJSON{Host: host, Delegations: []delegationJSON{}}
	var devPub ed25519.PublicKey
	switch dev, err := s.LoadDevice(); {
	case err == nil:
		devPub = dev.Public().(ed25519.PublicKey)
		res.Device = &deviceKeyJSON{Fingerprint: tag.Fingerprint(devPub), PublicKey: s.DevicePath(true)}
	case !errors.Is(err, store.ErrNoDevice):
		a.errorf("%v", err)
		return exitInvalid
	}
	v, err := a.loadVerifier(s, nil, nil)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	entries, err := loadDelegations(s, v)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	now := time.Now()
	for _, e := range entries {
		j := delegationJSON{File: e.File, Status: delegationStatus(e, v, devPub, host, now)}
		if e.D != nil {
			j.ID, j.Owner, j.Hosts, j.Tags, j.AllTags = e.D.ID, e.D.KID, e.D.Hosts, e.D.Tags, len(e.D.Tags) == 0
			j.Device = e.D.Device()
			j.Issued, j.Expires = e.D.Issued().Format(time.RFC3339), e.D.Expires().Format(time.RFC3339)
		} else if e.Err != nil {
			j.Error = e.Err.Error()
		}
		res.Delegations = append(res.Delegations, j)
	}
	if *asJSON {
		return a.printJSON(res)
	}
	st := a.outStyle()
	var fields []field
	if res.Device == nil {
		fields = append(fields, field{"device key", "none (run 'agent-tag device init')"})
	} else {
		fields = append(fields, field{"device key", res.Device.Fingerprint}, field{"public key", res.Device.PublicKey})
	}
	writeFields(a.Stdout, st, "", append(fields, field{"host", host}))
	if len(res.Delegations) == 0 {
		fmt.Fprintln(a.Stdout, "\nNo delegations installed (install one with 'agent-tag device install <file>').")
		return exitOK
	}
	fmt.Fprintln(a.Stdout)
	rows := make([][]string, 0, len(res.Delegations))
	for _, d := range res.Delegations {
		if d.ID == "" {
			rows = append(rows, []string{d.File, "", "", "", st.state("invalid"), d.Error})
			continue
		}
		tags := "all tags"
		if !d.AllTags {
			tags = fmt.Sprintf("%d tag(s): %s", len(d.Tags), joinList(d.Tags))
		}
		rows = append(rows, []string{d.ID, tag.ShortKeyID(d.Owner), joinList(d.Hosts), tags, st.state(d.Status), d.Expires})
	}
	writeTable(a.Stdout, st, []column{{"DELEGATION", false}, {"OWNER KEY", false}, {"HOSTS", false}, {"TAGS", false}, {"STATUS", false}, {"EXPIRES / ERROR", false}}, rows)
	return exitOK
}

func joinList(items []string) string { return strings.Join(items, ", ") }

func (a *App) deviceInstall(args []string) int {
	fs, home := a.flags("device install")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		a.errorf("device install needs one delegation file, or '-' for stdin")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	var data []byte
	var err error
	if pos[0] == "-" {
		data, err = io.ReadAll(a.Stdin)
	} else {
		data, err = os.ReadFile(pos[0])
	}
	if err != nil {
		a.errorf("cannot read the delegation: %v", err)
		return exitInvalid
	}
	v, err := a.loadVerifier(s, nil, nil)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	d, err := tag.ParseDelegation(string(data), v.trust)
	if err != nil {
		a.errorf("refusing to install: %v", err)
		return exitInvalid
	}
	dev, err := s.LoadDevice()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if !d.DeviceKey().Equal(dev.Public()) {
		a.errorf("refusing to install: the delegation is for device key %s, this device's key is %s", d.Device(), tag.Fingerprint(dev.Public().(ed25519.PublicKey)))
		return exitInvalid
	}
	now := time.Now()
	if err := d.CheckTime(now); err != nil {
		a.errorf("refusing to install: %v", err)
		return exitInvalid
	}
	if v.revs.IsRevoked(d.ID) {
		a.errorf("refusing to install: delegation %s is revoked", d.ID)
		return exitInvalid
	}
	path, err := s.SaveDelegation(d)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if *asJSON {
		return a.printJSON(map[string]string{"id": d.ID, "expires": d.Expires().Format(time.RFC3339), "file": path})
	}
	fmt.Fprintf(a.Stdout, "%s %s (expires %s)\n  %s\n", a.outStyle().green("installed"), d.ID, d.Expires().Format(time.RFC3339), path)
	return exitOK
}

// delegate signs a device delegation with an owner key.
func (a *App) delegate(args []string) int {
	fs, home := a.flags("delegate")
	devFile := fs.String("device", "", "the device's public key file, from 'agent-tag device init' on the device (required)")
	keyRef := fs.String("key", "", "owner key id, fingerprint or key file (default: the only key in the store)")
	ttl := fs.String("ttl", "30d", "validity, e.g. 30d, 24h")
	out := fs.String("out", "", "also write the delegation to this file")
	asJSON := a.jsonFlag(fs)
	var hosts, tags repeated
	fs.Var(&hosts, "host", "a host name the device may certify launches on (required, repeatable, \"*.example.com\" allowed)")
	fs.Var(&tags, "tag", "a format 2 tag id the device may certify (repeatable; default: every tag of the key)")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || *devFile == "" || len(hosts) == 0 {
		a.errorf("delegate needs --device and at least one --host")
		return exitUsage
	}
	d, err := parseTTL(*ttl)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	data, err := os.ReadFile(*devFile)
	if err != nil {
		a.errorf("cannot read the device public key: %v", err)
		return exitInvalid
	}
	devPub, err := tag.ParsePublicKey(string(data))
	if err != nil {
		a.errorf("%s: %v", *devFile, err)
		return exitInvalid
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	priv, err := s.LoadPrivate(*keyRef)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	kid := tag.Fingerprint(priv.Public().(ed25519.PublicKey))
	id, err := tag.NewDelegationID(kid)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	now := time.Now()
	token, err := tag.SignDelegation(priv, tag.Delegation{
		ID: id, Hosts: hosts, Tags: tags, IssuedAt: now.Unix(), ExpiresAt: now.Add(d).Unix(),
	}, devPub)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(token+"\n"), 0o600); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
	}
	mine := tag.TrustSet{}
	_ = mine.Add(priv.Public().(ed25519.PublicKey))
	if parsed, err := tag.ParseDelegation(token, mine); err == nil {
		if err := s.SaveIssuedDelegation(parsed); err != nil {
			a.errorf("note: cannot keep a copy of the delegation for the key directory: %v", err)
		}
	}
	scope := "every tag of key " + tag.ShortKeyID(kid)
	if len(tags) > 0 {
		scope = fmt.Sprintf("%d tag(s)", len(tags))
	}
	if len(tags) == 0 {
		a.errorf("note: the device may certify launches of every tag of this key, including tags issued later; use --tag to narrow it")
	}
	if *asJSON {
		return a.printJSON(map[string]any{"id": id, "token": token, "device_key": tag.Fingerprint(devPub), "hosts": []string(hosts), "tags": []string(tags), "expires": now.Add(d).UTC().Format(time.RFC3339)})
	}
	st := a.errStyle()
	fmt.Fprintf(a.Stderr, "%s %s to device key %s\n", st.green("delegated"), id, tag.Fingerprint(devPub))
	writeFields(a.Stderr, st, "  ", []field{{"hosts", joinList(hosts)}, {"tags", scope}, {"expires", now.Add(d).UTC().Format(time.RFC3339)}})
	fmt.Fprintln(a.Stdout, token)
	return exitOK
}
