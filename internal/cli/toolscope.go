package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// maxScopeFile bounds a scope file: a scope is a few dozen entries.
const maxScopeFile = 256 << 10

// readToolScope reads the JSON file of --scope ("-" is stdin): the members of
// tag.ToolScope, no others. "" is no scope, and a file that restricts nothing
// is an error, so that an empty scope is never signed by accident.
func (a *App) readToolScope(file string) (*tag.ToolScope, error) {
	if file == "" {
		return nil, nil
	}
	var r io.Reader
	if file == "-" {
		r = a.Stdin
	} else {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, maxScopeFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxScopeFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", file, maxScopeFile)
	}
	var s tag.ToolScope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s: %w (members: tools, classes, commands, paths, mcp_servers, mcp_tools, hosts, args, outside_workspace, strict)", file, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: more than one JSON value", file)
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if s.Empty() {
		return nil, fmt.Errorf("%s restricts nothing: set at least one allow or deny list, outside_workspace false or strict", file)
	}
	return &s, nil
}

// nonEmptyScope returns s, or nil when it restricts nothing, for JSON output.
func nonEmptyScope(s *tag.ToolScope) *tag.ToolScope {
	if s.Empty() {
		return nil
	}
	return s
}
