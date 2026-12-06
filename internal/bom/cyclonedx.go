// Package bom writes and checks the agent bill of materials: a CycloneDX 1.6
// document that lists what one tagged agent is made of (the harness with its
// executable's hash, the model the operator names, and the MCP servers,
// skills, hooks and rules files of the configuration inventory, each with
// the hash the inventory computed), wrapped in an in-toto Statement and a
// DSSE envelope that the owner's key signs.
//
// The package reads no file and starts nothing: the caller collects the
// inventory and the facts of the launch, and gives them to Build. A bill of
// materials is checked in two steps: Envelope.Verify says who signed it, and
// Drift says what the machine's configuration has become since.
package bom

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Fixed values of the CycloneDX document.
const (
	BomFormat   = "CycloneDX"
	SpecVersion = "1.6"
)

// Property is a name and a value; CycloneDX components and documents carry
// them for what the standard has no member for. Every one of agent-tag's has
// the prefix "agent-tag:".
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Hash is a CycloneDX hash: the algorithm's name and the hex content.
type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// Organization is a CycloneDX organizational entity (the members agent-tag
// uses).
type Organization struct {
	Name string `json:"name"`
}

// Component is a CycloneDX component. Nested components are the files of a
// skill.
type Component struct {
	Type        string        `json:"type"`
	BomRef      string        `json:"bom-ref,omitempty"`
	Supplier    *Organization `json:"supplier,omitempty"`
	Name        string        `json:"name"`
	Version     string        `json:"version,omitempty"`
	Description string        `json:"description,omitempty"`
	Hashes      []Hash        `json:"hashes,omitempty"`
	Properties  []Property    `json:"properties,omitempty"`
	Components  []Component   `json:"components,omitempty"`
}

// Property returns the value of the first property of that name.
func (c *Component) Property(name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// PropertyAll returns the values of every property of that name, in order.
func (c *Component) PropertyAll(name string) []string {
	var out []string
	for _, p := range c.Properties {
		if p.Name == name {
			out = append(out, p.Value)
		}
	}
	return out
}

// SHA256 returns the component's SHA-256 hash as hex, or "".
func (c *Component) SHA256() string {
	for _, h := range c.Hashes {
		if h.Alg == "SHA-256" {
			return h.Content
		}
	}
	return ""
}

// Lifecycle is a phase of the BOM's lifecycle.
type Lifecycle struct {
	Phase string `json:"phase"`
}

// Tools are the tools that made the document.
type Tools struct {
	Components []Component `json:"components"`
}

// Metadata is the document's metadata.
type Metadata struct {
	Timestamp  string      `json:"timestamp"`
	Lifecycles []Lifecycle `json:"lifecycles,omitempty"`
	Tools      *Tools      `json:"tools,omitempty"`
	// Component is the thing the BOM describes: the agent harness.
	Component  *Component `json:"component,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

// Dependency says what a component depends on.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Document is a CycloneDX 1.6 BOM, as far as agent-tag writes and reads one.
type Document struct {
	BomFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber,omitempty"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

// Marshal writes the document as indented JSON without a final newline.
func (d *Document) Marshal() ([]byte, error) { return marshalIndent(d) }

// marshalIndent writes indented JSON that leaves <, > and & as they are: the
// inventory shows "<redacted>" for a secret, and the BOM says the same.
func marshalIndent(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// ParseDocument reads a CycloneDX document and checks that it is a 1.x
// document of the version this package reads. It tolerates members it does
// not know (other tools add them); the schema check of the tests is what
// pins the members agent-tag writes.
func ParseDocument(data []byte) (*Document, error) {
	var d Document
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("not a CycloneDX document: %w", err)
	}
	switch {
	case d.BomFormat != BomFormat:
		return nil, fmt.Errorf("not a CycloneDX document (bomFormat is %q)", d.BomFormat)
	case d.SpecVersion != SpecVersion:
		return nil, fmt.Errorf("a CycloneDX %s document, not %s (this version reads %s only)", d.SpecVersion, SpecVersion, SpecVersion)
	case d.Metadata.Component == nil:
		return nil, errors.New("the document does not say which agent it describes (metadata.component)")
	}
	return &d, nil
}

// Harness returns the agent harness component.
func (d *Document) Harness() *Component { return d.Metadata.Component }

// Model returns the machine-learning-model component, or nil.
func (d *Document) Model() *Component {
	for i := range d.Components {
		if d.Components[i].Type == "machine-learning-model" {
			return &d.Components[i]
		}
	}
	return nil
}

// metaProp returns a property of the document's metadata.
func (d *Document) metaProp(name string) string {
	for _, p := range d.Metadata.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// metaPropAll returns every property of that name.
func (d *Document) metaPropAll(name string) []string {
	var out []string
	for _, p := range d.Metadata.Properties {
		if p.Name == name {
			out = append(out, p.Value)
		}
	}
	return out
}

// strictJSON decodes one JSON value that has no member the target does not
// know and nothing after it.
func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("more than one JSON value")
	}
	return nil
}
