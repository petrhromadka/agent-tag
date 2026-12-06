package authzen

// The mapping of agent-tag onto the information model of the spec
// (docs/authzen.md). The subject is always the agent (type "agent", id the
// tag id); the action and the resource say what it wants to do.

// Types and names of the entities agent-tag sends and answers.
const (
	SubjectAgent = "agent"

	// ActionToolCall is a tool call the hook is about to run; the resource is
	// a "tool" or an "mcp_tool".
	ActionToolCall = "tool.call"
	// ActionHTTPRequest is a request the gateway is about to forward; the
	// resource is a "route".
	ActionHTTPRequest = "http.request"
	// ActionLaunch is the start of an agent by 'agent-tag run' or 'wrap'; the
	// resource is a "program".
	ActionLaunch = "agent.launch"

	ResourceTool    = "tool"
	ResourceMCPTool = "mcp_tool"
	ResourceRoute   = "route"
	ResourceProgram = "program"
)

// Values of context.source: which PEP asks.
const (
	SourceHook    = "hook"
	SourceGateway = "gateway"
	SourceRun     = "run"
)

// Agent is who asks: the claims of a tag the PEP has verified.
type Agent struct {
	TagID    string
	Owner    string
	OwnerKey string // short key id of the owner key
	Name     string // the agent name of the tag
	Kind     string
	Purpose  string
	// Receipt is the id of the last delegation receipt, ReceiptDepth the
	// number of receipts the launch runs under (0 without).
	Receipt      string
	ReceiptDepth int
	SubAgent     string
}

// Subject returns the subject of a request.
func (a Agent) Subject() *Entity {
	p := map[string]any{}
	set := func(k, v string) {
		if v != "" {
			p[k] = v
		}
	}
	set("owner", a.Owner)
	set("owner_key", a.OwnerKey)
	set("agent", a.Name)
	set("kind", a.Kind)
	set("purpose", a.Purpose)
	set("receipt", a.Receipt)
	set("sub_agent", a.SubAgent)
	p["receipt_depth"] = a.ReceiptDepth
	return &Entity{Type: SubjectAgent, ID: a.TagID, Properties: p}
}

// Facts are what the PEP knows about the situation, which goes into the
// request's context.
type Facts struct {
	// Source is SourceHook, SourceGateway or SourceRun.
	Source string
	// Verdict is the verification verdict of the tag ("verified", ...).
	Verdict string
	// Scope is the result of the tool scope check (docs/approvals.md): "allow",
	// "deny", "would-deny" or "cannot-tell"; "" when no scope applies.
	Scope        string
	ScopeMatcher string
	// LaunchID is the launch the call or request belongs to, "" when unknown.
	LaunchID string
	// Frameworks are the framework ids (MITRE ATLAS, OWASP) the verdict maps to.
	Frameworks []string
	// Host is the machine the PEP runs on.
	Host string
}

// Context returns the context of a request.
func (f Facts) Context() map[string]any {
	c := map[string]any{}
	set := func(k, v string) {
		if v != "" {
			c[k] = v
		}
	}
	set("source", f.Source)
	set("verdict", f.Verdict)
	set("scope", f.Scope)
	set("scope_matcher", f.ScopeMatcher)
	set("launch_id", f.LaunchID)
	set("host", f.Host)
	if len(f.Frameworks) > 0 {
		ids := make([]any, len(f.Frameworks))
		for i, id := range f.Frameworks {
			ids[i] = id
		}
		c["frameworks"] = ids
	}
	return c
}

// ToolCall is a tool call, as far as the hook reads it. Arguments are not part
// of it: a PDP decides on the tool, its class and, for a call whose summary is
// the command's first word, a path or a host, the summary (never on the
// arguments in clear).
type ToolCall struct {
	Tool      string
	Class     string
	MCPServer string
	MCPTool   string
	// Summary is the command's first word, the file path, the web host or
	// "<server>/<tool>" (audit.Record.Summary).
	Summary string
}

// ToolRequest is the request of a PEP that holds a tool call.
func (a Agent) ToolRequest(c ToolCall, f Facts) Request {
	res := &Entity{Type: ResourceTool, ID: c.Tool, Properties: map[string]any{}}
	if c.MCPServer != "" && c.MCPTool != "" {
		res.Type, res.ID = ResourceMCPTool, c.MCPServer+"/"+c.MCPTool
		res.Properties["mcp_server"], res.Properties["mcp_tool"] = c.MCPServer, c.MCPTool
		res.Properties["tool"] = c.Tool
	}
	if c.Class != "" {
		res.Properties["class"] = c.Class
	}
	if c.Summary != "" {
		res.Properties["summary"] = c.Summary
	}
	return Request{Subject: a.Subject(), Action: &Action{Name: ActionToolCall}, Resource: res, Context: f.Context()}
}

// Route is a request the gateway is about to forward.
type Route struct {
	Method string
	// Path is the request path as the client sent it, decoded.
	Path string
	// Host is the upstream host of the route; "" when the PEP does not know
	// it (the ext_authz endpoint).
	Host string
	// MCPServer is the server a "/mcp/<server>/" route names.
	MCPServer string
}

// RouteRequest is the request of a PEP that holds a request to a model API or
// an MCP server.
func (a Agent) RouteRequest(r Route, f Facts) Request {
	res := &Entity{Type: ResourceRoute, ID: r.Path, Properties: map[string]any{}}
	if r.Host != "" {
		res.Properties["host"] = r.Host
	}
	if r.MCPServer != "" {
		res.Properties["mcp_server"] = r.MCPServer
	}
	act := &Action{Name: ActionHTTPRequest}
	if r.Method != "" {
		act.Properties = map[string]any{"method": r.Method}
	}
	return Request{Subject: a.Subject(), Action: act, Resource: res, Context: f.Context()}
}

// Program is what 'agent-tag run' is about to start.
type Program struct {
	// Name is the base name of the executable.
	Name string
	// Mode is "run" or "wrap".
	Mode string
}

// LaunchRequest is the request of a PEP that holds the start of an agent.
func (a Agent) LaunchRequest(p Program, f Facts) Request {
	res := &Entity{Type: ResourceProgram, ID: p.Name}
	if p.Mode != "" {
		res.Properties = map[string]any{"mode": p.Mode}
	}
	return Request{Subject: a.Subject(), Action: &Action{Name: ActionLaunch}, Resource: res, Context: f.Context()}
}
