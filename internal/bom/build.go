package bom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Names of the properties agent-tag adds to a document and its components.
// CycloneDX has no member for most of them; the prefix keeps them apart from
// the properties of other tools.
const (
	Prefix = "agent-tag:"

	// Document properties.
	PropSchema    = Prefix + "bom-schema"
	PropDevice    = Prefix + "device"
	PropOS        = Prefix + "os"
	PropProject   = Prefix + "project"
	PropUser      = Prefix + "user"
	PropAllUsers  = Prefix + "all-users"
	PropInventory = Prefix + "inventory-time"
	PropProblem   = Prefix + "inventory-problem"

	// Harness properties.
	PropTagID   = Prefix + "tag-id"
	PropKind    = Prefix + "agent-kind"
	PropAgent   = Prefix + "agent"
	PropOwner   = Prefix + "owner"
	PropExeFrom = Prefix + "exe-source"
	PropLaunch  = Prefix + "launch-id"
	PropHost    = Prefix + "host"
	PropMode    = Prefix + "launch-mode"

	// Artifact properties.
	PropArtifact   = Prefix + "artifact"
	PropScope      = Prefix + "scope"
	PropArtUser    = Prefix + "artifact-user"
	PropSource     = Prefix + "source"
	PropNote       = Prefix + "note"
	PropDisabled   = Prefix + "disabled"
	PropTransport  = Prefix + "transport"
	PropCommand    = Prefix + "command"
	PropArgs       = Prefix + "args"
	PropURL        = Prefix + "url"
	PropEnv        = Prefix + "env"
	PropExe        = Prefix + "exe"
	PropExeSHA     = Prefix + "exe-sha256"
	PropScript     = Prefix + "script"
	PropScriptSHA  = Prefix + "script-sha256"
	PropFiles      = Prefix + "files"
	PropEvent      = Prefix + "event"
	PropMatcher    = Prefix + "matcher"
	PropAttachHook = Prefix + "attach-hook"
	PropBefore     = Prefix + "runs-before-attach"
	PropSize       = Prefix + "size"
	PropPart       = Prefix + "part"
	PropTarget     = Prefix + "link-target"
	PropNoParts    = Prefix + "parts-omitted"
	PropModelBy    = Prefix + "declared-by"
)

// SchemaVersion is the version of the agent-tag properties.
const SchemaVersion = "1"

// maxParts is the most files of one skill a document lists; a bigger skill
// is covered by its hash and named as a whole.
const maxParts = 500

// Exe is what is known about the harness's executable.
type Exe struct {
	// SHA256 is the hex SHA-256 of the executable, "" when unknown.
	SHA256 string
	// Source says where it comes from: "tag binding" or "launch <id>".
	Source string
	// LaunchID, Host and Launch are the launch the hash was recorded at.
	LaunchID, Host, Launch string
}

// ExeFromBinding returns the executable hash a tag's exe binding pins: its
// sha256: entry when it has exactly one. Other entries (a path, a signer)
// name no hash, and several hashes are alternatives, none of which is "the"
// harness.
func ExeFromBinding(t *tag.Tag) *Exe {
	var found []string
	for _, e := range t.Exe {
		if v, ok := strings.CutPrefix(e, "sha256:"); ok {
			found = append(found, v)
		}
	}
	if len(found) != 1 {
		return &Exe{}
	}
	return &Exe{SHA256: found[0], Source: "tag binding"}
}

// Options are the inputs of Build.
type Options struct {
	// Tag is the tag of the agent the BOM is for.
	Tag *tag.Tag
	// AgentName is the product's name in the catalog ("Claude Code"); it
	// defaults to the tag's kind.
	AgentName string
	// Model is the model, as vendor/model-id, as the operator names it:
	// agent-tag cannot see which model an agent calls.
	Model string
	// Inventory is the configuration of the agent: its artifacts, already
	// limited to the agent's kind.
	Inventory *inventory.Inventory
	// AllUsers records that the inventory read every account.
	AllUsers bool
	// Exe is the harness executable; nil or empty when unknown.
	Exe *Exe
	// ToolVersion is agent-tag's own version.
	ToolVersion string
	// Now is the time of the document.
	Now time.Time
}

var modelRe = regexp.MustCompile(`^[^/\s]+/\S+$`)

// CheckModel checks that a model is named vendor/model-id.
func CheckModel(model string) error {
	if !modelRe.MatchString(model) {
		return fmt.Errorf("model %q: want vendor/model-id, for example anthropic/claude-sonnet-5-5", model)
	}
	return nil
}

// Build makes the document. The same inputs always give the same bytes: the
// components are in the inventory's order and the serial number is derived
// from the content.
func Build(o Options) (*Document, error) {
	if o.Tag == nil {
		return nil, errors.New("no tag")
	}
	if o.Inventory == nil {
		return nil, errors.New("no inventory")
	}
	if err := CheckModel(o.Model); err != nil {
		return nil, err
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	t, inv := o.Tag, o.Inventory
	exe := o.Exe
	if exe == nil {
		exe = &Exe{}
	}

	name := o.AgentName
	if name == "" {
		name = t.Kind
	}
	if name == "" {
		name = t.Agent
	}
	harness := &Component{
		Type:        "application",
		BomRef:      "agent:" + t.ID,
		Name:        name,
		Description: fmt.Sprintf("the agent harness of tag %s (agent %s, owner %s)", t.ID, t.Agent, t.Owner),
		Properties: props(
			PropTagID, t.ID, PropKind, t.Kind, PropAgent, t.Agent, PropOwner, t.Owner,
		),
	}
	if exe.SHA256 != "" {
		harness.Hashes = []Hash{{Alg: "SHA-256", Content: exe.SHA256}}
		harness.Properties = append(harness.Properties, props(PropExeFrom, exe.Source)...)
	}
	harness.Properties = append(harness.Properties, props(PropLaunch, exe.LaunchID, PropHost, exe.Host, PropMode, exe.Launch)...)

	vendor, id, _ := strings.Cut(o.Model, "/")
	model := Component{
		Type:        "machine-learning-model",
		BomRef:      "model:" + o.Model,
		Supplier:    &Organization{Name: vendor},
		Name:        id,
		Description: "the model the operator says the agent runs; agent-tag cannot see which model the agent calls, and the model has no hash",
		Properties:  props(PropModelBy, "operator"),
	}

	d := &Document{
		BomFormat: BomFormat, SpecVersion: SpecVersion, Version: 1,
		Metadata: Metadata{
			Timestamp:  o.Now.UTC().Format(time.RFC3339),
			Lifecycles: []Lifecycle{{Phase: "operations"}},
			Component:  harness,
		},
		Components: []Component{model},
	}
	if o.ToolVersion != "" {
		d.Metadata.Tools = &Tools{Components: []Component{{Type: "application", Name: "agent-tag", Version: o.ToolVersion}}}
	}
	meta := props(
		PropSchema, SchemaVersion, PropDevice, inv.Device, PropOS, inv.OS, PropProject, inv.Project,
		PropInventory, inv.Time.UTC().Format(time.RFC3339),
	)
	for _, u := range inv.Users {
		meta = append(meta, Property{PropUser, u})
	}
	if o.AllUsers {
		meta = append(meta, Property{PropAllUsers, "true"})
	}
	for _, p := range inv.Problems {
		meta = append(meta, Property{PropProblem, p})
	}
	d.Metadata.Properties = meta

	deps := []string{model.BomRef}
	for i := range inv.Artifacts {
		a := &inv.Artifacts[i]
		if t.Kind != "" && a.Agent != t.Kind {
			continue
		}
		c := artifactComponent(a)
		d.Components = append(d.Components, c)
		deps = append(deps, c.BomRef)
	}
	d.Dependencies = []Dependency{{Ref: harness.BomRef, DependsOn: deps}}
	d.SerialNumber = serial(d)
	return d, nil
}

// props makes properties of name and value pairs, leaving out the empty ones.
func props(pairs ...string) []Property {
	var out []Property
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			out = append(out, Property{pairs[i], pairs[i+1]})
		}
	}
	return out
}

// serial derives the document's serial number from its content: a UUID whose
// bits are the SHA-256 of the document without it (version 5 and RFC 4122
// variant bits set, as a name-based UUID has), so a rebuilt document of the
// same inputs has the same number.
func serial(d *Document) string {
	c := *d
	c.SerialNumber = ""
	data, _ := json.Marshal(&c)
	sum := sha256.Sum256(data)
	b := sum[:16]
	b[6] = b[6]&0x0f | 0x50
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return "urn:uuid:" + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// ref is the component reference of an artifact: stable while the artifact
// is the same one (its kind, agent, scope, account, source and name) so that
// a changed hash is a change of the component and not a new component.
func ref(a *inventory.Artifact) string {
	sum := sha256.Sum256([]byte(a.Key()))
	return a.Kind + ":" + hex.EncodeToString(sum[:])[:16]
}

var kindWords = map[string]string{
	inventory.KindMCP: "MCP server", inventory.KindSkill: "skill", inventory.KindHook: "hook", inventory.KindRules: "rules file",
}

// artifactComponent is the component of one inventory artifact. Its hash is
// the artifact hash of the inventory (docs/spec.md, "Artifact hashes"), which
// for an MCP server covers the configuration and the executable together; the
// executable's own hash is a property.
func artifactComponent(a *inventory.Artifact) Component {
	c := Component{
		Type:        "file",
		BomRef:      ref(a),
		Name:        a.Name,
		Description: fmt.Sprintf("%s of %s, %s scope, from %s", kindWords[a.Kind], a.Agent, a.Scope, a.Source),
		Hashes:      []Hash{{Alg: "SHA-256", Content: strings.TrimPrefix(a.Hash, "sha256:")}},
	}
	if a.Kind == inventory.KindMCP {
		c.Type = "application"
	}
	p := props(PropArtifact, a.Kind, PropScope, a.Scope, PropArtUser, a.User, PropSource, a.Source, PropNote, a.Note)
	if a.Disabled {
		p = append(p, Property{PropDisabled, "true"})
	}
	switch a.Kind {
	case inventory.KindMCP:
		p = append(p, props(PropTransport, a.Transport, PropCommand, a.Command, PropURL, a.URL,
			PropExe, a.Exe, PropExeSHA, a.ExeSHA256, PropScript, a.Script, PropScriptSHA, a.ScriptSHA256)...)
		if len(a.Args) > 0 {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(a.Args)
			p = append(p, Property{PropArgs, strings.TrimSpace(buf.String())})
		}
		for _, e := range a.Env {
			p = append(p, Property{PropEnv, e})
		}
	case inventory.KindSkill:
		p = append(p, Property{PropFiles, strconv.Itoa(a.Files)})
		switch {
		case len(a.Parts) > maxParts:
			p = append(p, Property{PropNoParts, "true"})
		default:
			for _, part := range a.Parts {
				c.Components = append(c.Components, partComponent(part))
			}
		}
	case inventory.KindHook:
		p = append(p, props(PropEvent, a.Event, PropMatcher, a.Matcher, PropBefore, a.BeforeAttach)...)
		if a.AttachHook {
			p = append(p, Property{PropAttachHook, "true"})
		}
	case inventory.KindRules:
		p = append(p, Property{PropSize, strconv.FormatInt(a.Size, 10)})
	}
	c.Properties = p
	return c
}

// partComponent is the component of one file of a skill.
func partComponent(part inventory.Part) Component {
	c := Component{Type: "file", Name: part.Path, Properties: props(PropPart, part.Kind)}
	switch part.Kind {
	case inventory.PartFile:
		c.Hashes = []Hash{{Alg: "SHA-256", Content: part.SHA256}}
	case inventory.PartLink:
		c.Properties = append(c.Properties, Property{PropTarget, part.Target})
	}
	return c
}

// Inventory returns what the document says the configuration was: the
// artifacts of its components, with the hashes and facts they were made with,
// as a baseline that the inventory's own comparison can read.
func (d *Document) Inventory() *inventory.Inventory {
	inv := &inventory.Inventory{V: inventory.SchemaVersion, Users: d.metaPropAll(PropUser), Project: d.metaProp(PropProject),
		Device: d.metaProp(PropDevice), OS: d.metaProp(PropOS), Artifacts: []inventory.Artifact{}, Agents: []string{}}
	if t, err := time.Parse(time.RFC3339, d.metaProp(PropInventory)); err == nil {
		inv.Time = t
	}
	if kind := d.Harness().Property(PropKind); kind != "" {
		inv.Agents = append(inv.Agents, kind)
	}
	for i := range d.Components {
		if a, ok := artifactOf(&d.Components[i], d.Harness().Property(PropKind)); ok {
			inv.Artifacts = append(inv.Artifacts, a)
		}
	}
	return inv
}

// artifactOf reads an artifact back from its component.
func artifactOf(c *Component, agent string) (inventory.Artifact, bool) {
	kind := c.Property(PropArtifact)
	if kind == "" {
		return inventory.Artifact{}, false
	}
	a := inventory.Artifact{
		Kind: kind, Agent: agent, Scope: c.Property(PropScope), User: c.Property(PropArtUser), Name: c.Name,
		Source: c.Property(PropSource), Note: c.Property(PropNote), Disabled: c.Property(PropDisabled) == "true",
	}
	if h := c.SHA256(); h != "" {
		a.Hash = "sha256:" + h
	}
	switch kind {
	case inventory.KindMCP:
		a.Transport, a.Command, a.URL = c.Property(PropTransport), c.Property(PropCommand), c.Property(PropURL)
		a.Exe, a.ExeSHA256, a.Script, a.ScriptSHA256 = c.Property(PropExe), c.Property(PropExeSHA), c.Property(PropScript), c.Property(PropScriptSHA)
		if raw := c.Property(PropArgs); raw != "" {
			_ = json.Unmarshal([]byte(raw), &a.Args)
		}
		a.Env = c.PropertyAll(PropEnv)
	case inventory.KindSkill:
		a.Files, _ = strconv.Atoi(c.Property(PropFiles))
		for i := range c.Components {
			p := &c.Components[i]
			a.Parts = append(a.Parts, inventory.Part{Path: p.Name, Kind: p.Property(PropPart), SHA256: p.SHA256(), Target: p.Property(PropTarget)})
		}
	case inventory.KindHook:
		a.Event, a.Matcher, a.BeforeAttach = c.Property(PropEvent), c.Property(PropMatcher), c.Property(PropBefore)
		a.AttachHook = c.Property(PropAttachHook) == "true"
	case inventory.KindRules:
		a.Size, _ = strconv.ParseInt(c.Property(PropSize), 10, 64)
	}
	return a, true
}
