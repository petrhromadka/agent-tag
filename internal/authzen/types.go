// Package authzen speaks the OpenID AuthZEN Authorization API 1.0 (Final,
// 2026-01-11, https://github.com/openid/authzen, api/authorization-api-1_0.md):
// the client side, a policy enforcement point that asks a policy decision
// point (PDP) whether an agent may do something, and the server side, the
// HTTPS JSON binding a PDP serves. It knows nothing about agent-tag's own
// policies: Server asks a Decider, Client asks a remote PDP.
//
// Only the evaluation endpoints (/access/v1/evaluation and
// /access/v1/evaluations) and the PDP metadata document
// (/.well-known/authzen-configuration) are implemented; the search endpoints
// are not (docs/authzen.md).
package authzen

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/audit"
)

// Paths of the HTTPS JSON binding (spec section "HTTPS JSON Binding").
const (
	PathEvaluation  = "/access/v1/evaluation"
	PathEvaluations = "/access/v1/evaluations"
	PathMetadata    = "/.well-known/authzen-configuration"
)

// Evaluation semantics of an Access Evaluations request
// (options.evaluations_semantic).
const (
	SemanticExecuteAll          = "execute_all"
	SemanticDenyOnFirstDeny     = "deny_on_first_deny"
	SemanticPermitOnFirstPermit = "permit_on_first_permit"
)

// Entity is a Subject or a Resource: a typed, identified thing with optional
// properties.
type Entity struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Action is what the subject intends to do.
type Action struct {
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Request is one Access Evaluation request. The members are pointers so that
// the defaults of an Access Evaluations request can tell "absent" from "set".
type Request struct {
	Subject  *Entity        `json:"subject,omitempty"`
	Action   *Action        `json:"action,omitempty"`
	Resource *Entity        `json:"resource,omitempty"`
	Context  map[string]any `json:"context,omitempty"`
}

// ErrBadRequest is wrapped by the errors of a request that lacks a required
// member; a server answers them with 400.
var ErrBadRequest = errors.New("bad request")

// Validate checks that the required members are there: subject, resource
// (each with a type and an id) and action (with a name).
func (r Request) Validate() error {
	switch {
	case r.Subject == nil || r.Subject.Type == "" || r.Subject.ID == "":
		return fmt.Errorf("%w: subject needs a type and an id", ErrBadRequest)
	case r.Resource == nil || r.Resource.Type == "" || r.Resource.ID == "":
		return fmt.Errorf("%w: resource needs a type and an id", ErrBadRequest)
	case r.Action == nil || r.Action.Name == "":
		return fmt.Errorf("%w: action needs a name", ErrBadRequest)
	}
	return nil
}

// Decision is the PDP's answer to one evaluation.
type Decision struct {
	Decision bool           `json:"decision"`
	Context  map[string]any `json:"context,omitempty"`
}

// Reason returns the PDP's explanation of the decision, cleaned and bounded
// for a log line and a refusal: context.reason, then the reason_admin and
// reason_user maps of the spec's examples, then context.error.message. A
// reason can be a string or an object of strings (a language or a status code
// as the key); the one with the smallest key is read. "" when there is none.
func (d Decision) Reason() string {
	for _, k := range []string{"reason", "reason_admin", "reason_user"} {
		if s := textOf(d.Context[k]); s != "" {
			out, _ := audit.Clean(s, audit.MaxSummary)
			return out
		}
	}
	if m, ok := d.Context["error"].(map[string]any); ok {
		if s := textOf(m["message"]); s != "" {
			out, _ := audit.Clean(s, audit.MaxSummary)
			return out
		}
	}
	return ""
}

// textOf reads a string, or the first string of an object in key order.
func textOf(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if s, ok := x[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// Evaluations is an Access Evaluations request: defaults at the top and the
// individual evaluations, which override them member by member.
type Evaluations struct {
	Request
	Evaluations []Request      `json:"evaluations,omitempty"`
	Options     map[string]any `json:"options,omitempty"`
}

// Semantic returns the evaluation semantic the request asks for.
func (e Evaluations) Semantic() (string, error) {
	v, ok := e.Options["evaluations_semantic"]
	if !ok {
		return SemanticExecuteAll, nil
	}
	s, _ := v.(string)
	switch s {
	case SemanticExecuteAll, SemanticDenyOnFirstDeny, SemanticPermitOnFirstPermit:
		return s, nil
	}
	return "", fmt.Errorf("%w: options.evaluations_semantic %v is not execute_all, deny_on_first_deny or permit_on_first_permit", ErrBadRequest, v)
}

// Resolve returns the individual requests with the defaults applied, each
// validated. A request without an evaluations array is the only one.
func (e Evaluations) Resolve() ([]Request, error) {
	if len(e.Evaluations) == 0 {
		if err := e.Request.Validate(); err != nil {
			return nil, err
		}
		return []Request{e.Request}, nil
	}
	out := make([]Request, len(e.Evaluations))
	for i, ev := range e.Evaluations {
		r := e.Request
		if ev.Subject != nil {
			r.Subject = ev.Subject
		}
		if ev.Action != nil {
			r.Action = ev.Action
		}
		if ev.Resource != nil {
			r.Resource = ev.Resource
		}
		if ev.Context != nil {
			r.Context = ev.Context
		}
		if err := r.Validate(); err != nil {
			return nil, fmt.Errorf("evaluation %d: %w", i+1, err)
		}
		out[i] = r
	}
	return out, nil
}

// EvaluationsResponse is the answer to an Access Evaluations request: the
// decisions in the order of the requests. The spec recommends leaving the
// top-level decision out.
type EvaluationsResponse struct {
	Evaluations []Decision `json:"evaluations"`
}

// Metadata is the PDP metadata document of /.well-known/authzen-configuration.
type Metadata struct {
	PolicyDecisionPoint       string   `json:"policy_decision_point"`
	AccessEvaluationEndpoint  string   `json:"access_evaluation_endpoint"`
	AccessEvaluationsEndpoint string   `json:"access_evaluations_endpoint,omitempty"`
	Capabilities              []string `json:"capabilities,omitempty"`
}
