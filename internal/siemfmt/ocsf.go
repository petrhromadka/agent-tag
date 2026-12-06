package siemfmt

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/framework"
)

// OCSFVersion is the OCSF schema release the events are written for and
// checked against (internal/siemfmt/testdata/ocsf-1.10).
const OCSFVersion = "1.10.0"

// Options are what the encoders cannot learn from an event.
type Options struct {
	// Version is the agent-tag version, the version of the producing product.
	Version string
}

// kv is a JSON object; the encoders leave out what is empty.
type kv map[string]any

func (m kv) set(k string, v any) {
	switch x := v.(type) {
	case nil:
		return
	case string:
		if x == "" {
			return
		}
	case int:
		if x == 0 {
			return
		}
	case int64:
		if x == 0 {
			return
		}
	case uint64:
		if x == 0 {
			return
		}
	case []string:
		if len(x) == 0 {
			return
		}
	case []any:
		if len(x) == 0 {
			return
		}
	case []int:
		if len(x) == 0 {
			return
		}
	case kv:
		if len(x) == 0 {
			return
		}
	}
	m[k] = v
}

func ms(t time.Time) int64 { return t.UnixMilli() }

// OCSF classes the events use (category and class uid).
const (
	classFile    = 1001 // File System Activity
	classProcess = 1007 // Process Activity
	classFinding = 2004 // Detection Finding
	classAPI     = 6003 // API Activity
)

// WriteOCSF writes the events as OCSF 1.10, one JSON object per line.
func WriteOCSF(w io.Writer, events []Event, opt Options) error {
	var buf bytes.Buffer
	for i := range events {
		buf.Reset()
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(OCSF(&events[i], opt)); err != nil {
			return err
		}
		if _, err := w.Write(buf.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

// OCSF returns one event as an OCSF object (see docs/siem-formats.md for the
// mapping): a verdict, a finding and an enforcement record are Detection
// Findings (2004), a shell call is Process Activity (1007), a file tool call is
// File System Activity (1001), and an MCP, web or other tool call, an approval
// and a gateway decision are API Activity (6003).
func OCSF(e *Event, opt Options) map[string]any {
	switch e.Kind {
	case KindAction:
		switch e.ToolClass {
		case "shell":
			return e.ocsfProcess(opt)
		case "file":
			return e.ocsfFile(opt)
		}
		return e.ocsfAPI(opt)
	case KindApproval, KindGateway:
		return e.ocsfAPI(opt)
	}
	return e.ocsfFinding(opt)
}

// metadata is the metadata object: the schema version, the producer, the
// profiles the event uses and where it was read from.
func (e *Event) metadata(opt Options, profiles ...string) kv {
	prod := kv{"name": ProductName, "vendor_name": VendorName}
	prod.set("version", Clean(opt.Version, MaxID))
	m := kv{"version": OCSFVersion, "product": prod, "uid": e.ID()}
	m.set("log_name", Clean(e.Source, MaxID))
	m.set("sequence", e.Seq)
	if len(profiles) > 0 {
		m["profiles"] = profiles
	}
	return m
}

// base writes the attributes every class has.
func (e *Event) base(class, category, activity int, className, categoryName, activityName string) kv {
	sev := e.Severity()
	m := kv{
		"class_uid":     class,
		"class_name":    className,
		"category_uid":  category,
		"category_name": categoryName,
		"activity_id":   activity,
		"type_uid":      class*100 + activity,
		"type_name":     className + ": " + activityName,
		"severity_id":   sev,
		"severity":      SeverityName(sev),
		"time":          ms(e.Time),
		"message":       Clean(e.Message(), MaxText),
	}
	if activity != 99 || activityName != "" {
		m["activity_name"] = activityName
	}
	return m
}

// uuidOf writes a launch id (32 lowercase hex digits) as a UUID.
func uuidOf(id string) string {
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		return ""
	}
	return id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
}

// aiAgent is the ai_agent object: uid is the tag id, uuid the launch id and
// name the tag's agent name. The owner has no attribute in ai_agent (1.10 has
// no vendor_name there) and goes to unmapped.agent_tag.owner.
func (e *Event) aiAgent() kv {
	a := kv{}
	a.set("uid", Clean(e.TagID, MaxID))
	a.set("uuid", uuidOf(e.LaunchID))
	name := Clean(e.Agent, MaxName)
	if name == "" {
		name = Clean(e.AgentKind, MaxName)
	}
	if name == "" {
		name = Clean(e.ProcessName, MaxName)
	}
	if name == "" {
		name = "unknown"
	}
	a["name"] = name
	a.set("instance_uid", Clean(e.SessionID, MaxID))
	if k := Clean(e.AgentKind, MaxName); k != "" {
		a["type_id"], a["type"] = 99, k
	} else {
		a["type_id"], a["type"] = 0, "Unknown"
	}
	return a
}

// device is the device object of the machine the event is about.
func (e *Event) device() kv {
	d := kv{"type_id": 0, "type": "Unknown"}
	d.set("hostname", Clean(e.Device, MaxName))
	d.set("name", Clean(e.Device, MaxName))
	if len(d) == 2 {
		d["name"] = "unknown"
	}
	return d
}

// process is the process object of the agent's process, as an EDR records it.
func (e *Event) process() kv {
	p := kv{}
	if e.PID > 0 {
		p["pid"] = e.PID
	}
	p.set("name", Clean(e.ProcessName, MaxName))
	if t, err := time.Parse(time.RFC3339Nano, e.Start); err == nil {
		p["created_time"] = ms(t)
	}
	if e.Image != "" {
		f := kv{"type_id": 1, "type": "Regular File", "path": Clean(e.Image, MaxName)}
		f["name"] = Clean(baseName(e.Image), MaxName)
		if e.SHA256 != "" {
			f["hashes"] = []any{kv{"algorithm_id": 3, "algorithm": "SHA-256", "value": Clean(e.SHA256, MaxID)}}
		}
		p["file"] = f
	}
	if e.Account != "" {
		p["user"] = kv{"name": Clean(e.Account, MaxName)}
	}
	return p
}

func baseName(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	return path.Base(p)
}

// attacks maps the ATLAS ids of the event to attack objects, one per tactic
// of each technique, with the ATLAS uid as the uid of the tactic and the
// technique (attack.version names the ATLAS release).
func attacks(r *framework.Refs) []any {
	if r == nil || len(r.ATLAS) == 0 {
		return nil
	}
	d := framework.Default()
	rel := d.Sources["atlas"].Release
	var out []any
	for _, id := range r.ATLAS {
		tech := d.Items.ATLAS.Techniques[id]
		tactics := tech.Tactics
		if len(tactics) == 0 {
			tactics = []string{""}
		}
		for _, ta := range tactics {
			a := kv{}
			a.set("version", rel)
			if ta != "" {
				tac := kv{"uid": ta}
				tac.set("name", d.Items.ATLAS.Tactics[ta])
				tac.set("src_url", framework.URL(ta))
				a["tactic"] = tac
			}
			ent := kv{"uid": id}
			ent.set("name", tech.Name)
			ent.set("src_url", framework.URL(id))
			if parts := strings.Split(id, "."); len(parts) == 3 {
				// AML.T0034.002 is a sub-technique of AML.T0034
				a["technique"] = kv{"uid": strings.Join(parts[:2], ".")}
				a["sub_technique"] = ent
			} else {
				a["technique"] = ent
			}
			out = append(out, a)
		}
	}
	return out
}

// owasp is the OWASP ids of the event, by list, for unmapped.owasp.
func owasp(r *framework.Refs) kv {
	if r == nil {
		return nil
	}
	o := kv{}
	o.set("agentic", r.Agentic)
	o.set("llm", r.LLM)
	o.set("nhi", r.NHI)
	return o
}

// mitigations are the ATLAS mitigations of the event with their names.
func mitigations(r *framework.Refs) []any {
	if r == nil || len(r.Mitigations) == 0 {
		return nil
	}
	d := framework.Default()
	var out []any
	for _, id := range r.Mitigations {
		m := kv{"uid": id}
		m.set("name", d.Items.ATLAS.Mitigations[id])
		m.set("src_url", framework.URL(id))
		out = append(out, m)
	}
	return out
}

// unmappedTag is unmapped.agent_tag: what no OCSF attribute holds.
func (e *Event) unmappedTag() kv {
	t := kv{"kind": string(e.Kind)}
	t.set("source", Clean(e.Source, MaxID))
	t.set("tag_id", Clean(e.TagID, MaxID))
	t.set("launch_id", Clean(e.LaunchID, MaxID))
	t.set("owner", Clean(e.Owner, MaxName))
	t.set("purpose", Clean(e.Purpose, MaxText))
	t.set("agent_kind", Clean(e.AgentKind, MaxName))
	t.set("launch", Clean(e.Launch, MaxID))
	switch e.Kind {
	case KindVerdict:
		t.set("verdict", Clean(e.Verdict, MaxID))
		t.set("reason", Clean(e.Reason, MaxID))
		if e.TagID != "" {
			t["mine"] = e.Mine
		}
	case KindFinding:
		t.set("finding", Clean(e.Finding, MaxID))
		t.set("verdict", Clean(e.Verdict, MaxID))
		t.set("reason", Clean(e.Reason, MaxID))
		t.set("mode", Clean(e.Mode, MaxID))
		t.set("flags", cleanAll(e.Flags, MaxName))
		if e.Finding == "unsafe-mode" {
			t["allowed"] = e.Allowed
		}
	case KindEnforcement:
		t.set("reason", Clean(e.Reason, MaxID))
		t.set("verdict", Clean(e.Verdict, MaxID))
		t["enforcement"] = kv{"action": Clean(e.EnforceAction, MaxID), "outcome": Clean(e.Outcome, MaxID), "pids": e.PIDs}
	case KindAction:
		t.set("phase", Clean(e.Phase, MaxID))
		t.set("tool", Clean(e.Tool, MaxName))
		t.set("tool_class", Clean(e.ToolClass, MaxID))
		t.set("decision", Clean(e.Decision, MaxID))
		t.set("status", Clean(e.Status, MaxID))
		t.set("summary", Clean(e.Summary, MaxText))
		t.set("args_sha256", Clean(e.ArgsSHA256, MaxID))
		t.set("call_id", Clean(e.CallID, MaxID))
		if e.ExitCode != nil {
			t["exit_code"] = *e.ExitCode
		}
		if e.Approval != "" {
			t["approval"] = e.approvalKV()
		}
		if e.Scope != "" {
			sc := kv{"state": Clean(e.Scope, MaxID)}
			sc.set("by", Clean(e.ScopeBy, MaxName))
			sc.set("matcher", Clean(e.ScopeMatcher, MaxName))
			sc.set("detail", Clean(e.ScopeDetail, MaxText))
			t["scope"] = sc
		}
	case KindApproval:
		t["approval"] = e.approvalKV()
		t.set("tool", Clean(e.Tool, MaxName))
		t.set("tool_class", Clean(e.ToolClass, MaxID))
		t.set("detail", Clean(e.Detail, MaxText))
	case KindGateway:
		g := kv{}
		g.set("gateway", Clean(e.Gateway, MaxName))
		g.set("mode", Clean(e.GWMode, MaxID))
		g.set("decision", Clean(e.GWDecision, MaxID))
		g.set("route", Clean(e.Route, MaxName))
		g.set("upstream", Clean(e.Upstream, MaxName))
		g.set("remote", Clean(e.Remote, MaxName))
		g.set("verdict", Clean(e.Verdict, MaxID))
		g.set("reason", Clean(e.Reason, MaxID))
		g.set("policy", Clean(e.Policy, MaxID))
		g.set("policy_rule", Clean(e.PolicyRule, MaxName))
		g.set("deny_reason", Clean(e.DenyReason, MaxText))
		g.set("deny_rule", Clean(e.DenyRule, MaxName))
		g.set("quota", Clean(e.Quota, MaxID))
		g.set("tokens_in", e.TokensIn)
		g.set("tokens_out", e.TokensOut)
		g.set("request_bytes", e.ReqBytes)
		g.set("response_bytes", e.RespBytes)
		g.set("duration_ms", e.DurationMS)
		if e.Approval != "" {
			g["approval"] = e.approvalKV()
		}
		t["gateway"] = g
	}
	if e.Receipt != "" || e.Chain != "" || e.SubAgent != "" {
		d := kv{}
		d.set("receipt", Clean(e.Receipt, MaxID))
		d.set("chain", Clean(e.Chain, MaxID))
		d.set("depth", e.ChainDepth)
		d.set("sub_agent", Clean(e.SubAgent, MaxName))
		d.set("receipts", cleanAll(e.Receipts, MaxID))
		t["delegation"] = d
	}
	if e.Frameworks != nil && !e.Frameworks.IsZero() {
		t.set("atlas_mitigations", mitigations(e.Frameworks))
	}
	return t
}

func (e *Event) approvalKV() kv {
	a := kv{}
	a.set("state", Clean(e.Approval, MaxID))
	a.set("rule", Clean(e.ApprovalRule, MaxName))
	a.set("request", Clean(e.ApprovalRequest, MaxID))
	a.set("id", Clean(e.ApprovalID, MaxID))
	a.set("approved_by", Clean(e.ApprovedBy, MaxID))
	a.set("surface", Clean(e.Surface, MaxID))
	a.set("count", e.Count)
	return a
}

func cleanAll(in []string, limit int) []string {
	var out []string
	for _, s := range in {
		if c := Clean(s, limit); c != "" {
			out = append(out, c)
		}
	}
	return out
}

// unmapped is the unmapped object of an event: agent_tag and, when the event
// has OWASP ids, owasp.
func (e *Event) unmapped() kv {
	u := kv{"agent_tag": e.unmappedTag()}
	if e.Frameworks != nil {
		u.set("owasp", owasp(e.Frameworks))
	}
	return u
}

// ocsfFinding is the Detection Finding of a verdict, a finding or an
// enforcement record. OCSF 1.10 does not put the ai_operation profile on
// findings, but the evidences object takes an ai_agent, so the agent is there.
func (e *Event) ocsfFinding(opt Options) map[string]any {
	m := e.base(classFinding, 2, 1, "Detection Finding", "Findings", "Create")
	var profiles []string
	if e.Kind == KindEnforcement {
		profiles = []string{"security_control"}
	}
	m["metadata"] = e.metadata(opt, profiles...)
	m["status_id"], m["status"] = 1, "New"
	m["is_alert"] = e.Severity() >= SevMedium
	fi := kv{"uid": e.ID(), "title": Clean(e.Title(), MaxText), "created_time": ms(e.Time)}
	fi.set("desc", Clean(e.Detail, MaxText))
	fi["types"] = []string{e.SignatureID()}
	fi.set("attacks", attacks(e.Frameworks))
	m["finding_info"] = fi
	ev := kv{"ai_agent": e.aiAgent()}
	if e.PID > 0 {
		ev["process"] = e.process()
	}
	m["evidences"] = []any{ev}
	if e.Device != "" {
		m["device"] = e.device()
	}
	if e.Kind == KindEnforcement {
		action, disp, dispName := enforcementOutcome(e)
		m["action_id"], m["action"] = action, map[int]string{1: "Allowed", 2: "Denied"}[action]
		m["disposition_id"], m["disposition"] = disp, dispName
	}
	m["unmapped"] = e.unmapped()
	return m
}

// enforcementOutcome says what an enforced record did, as the action and the
// disposition of the security_control profile.
func enforcementOutcome(e *Event) (action, disposition int, name string) {
	switch e.Outcome {
	case "terminated", "killed":
		return 2, 2, "Blocked"
	case "reported":
		return 1, 15, "Detected"
	case "failed", "denied":
		return 1, 27, "Error"
	}
	return 1, 16, "No Action"
}

// permission is the ai_status of an event: the permission result the agent's
// runtime (here: agent-tag's hook or gateway) reported.
func (e *Event) permission(decision string) kv {
	switch {
	case decision == "allow", decision == "allowed", decision == "forwarded", decision == "granted", decision == "approved":
		return kv{"permission_result_id": 1, "permission_result": "Allowed"}
	case decision == "deny", strings.HasPrefix(decision, "denied"), decision == "rejected":
		return kv{"permission_result_id": 2, "permission_result": "Denied"}
	}
	return kv{"permission_result_id": 0, "permission_result": "Unknown"}
}

// capability is the ai_capability object of the tool a call invoked: an MCP
// tool of an MCP server, or the agent's own function tool.
func (e *Event) capability() kv {
	c := kv{"type_id": 1, "type": "Tool"}
	if e.MCPTool != "" || e.MCPServer != "" {
		c["name"] = firstNonEmpty(Clean(e.MCPTool, MaxName), Clean(e.Tool, MaxName))
		c["source_id"], c["source"] = 1, "MCP"
		if e.MCPServer != "" {
			c["service"] = kv{"name": Clean(e.MCPServer, MaxName)}
			c["uid"] = Clean(e.MCPServer, MaxName) + "/" + firstNonEmpty(Clean(e.MCPTool, MaxName), Clean(e.Tool, MaxName))
		}
		return c
	}
	c["name"] = firstNonEmpty(Clean(e.Tool, MaxName), "unknown")
	c["source_id"], c["source"] = 2, "Function"
	return c
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// actor is the actor object of a tool call: the agent as an application, in
// its session. The call has no process id of its own.
func (e *Event) actor() kv {
	app := kv{}
	app.set("name", firstNonEmpty(Clean(e.AgentKind, MaxName), Clean(e.Agent, MaxName)))
	app.set("uid", Clean(e.TagID, MaxID))
	if len(app) == 0 {
		app["name"] = "unknown"
	}
	a := kv{"application": app}
	if e.SessionID != "" {
		a["session"] = kv{"uid": Clean(e.SessionID, MaxID)}
	}
	return a
}

// ocsfProcess is the Process Activity (launch) of a shell tool call.
func (e *Event) ocsfProcess(opt Options) map[string]any {
	m := e.base(classProcess, 1, 1, "Process Activity", "System Activity", "Launch")
	m["metadata"] = e.metadata(opt, "ai_operation")
	m["actor"] = e.actor()
	m["device"] = e.device()
	proc := kv{"uid": firstNonEmpty(Clean(e.CallID, MaxID), e.ID())}
	proc.set("name", firstNonEmpty(Clean(e.Summary, MaxName), Clean(e.Tool, MaxName)))
	m["process"] = proc
	e.callAttributes(m)
	return m
}

// ocsfFile is the File System Activity of a file tool call.
func (e *Event) ocsfFile(opt Options) map[string]any {
	id, name := fileActivity(e.Tool)
	m := e.base(classFile, 1, id, "File System Activity", "System Activity", name)
	if id == 99 {
		m["activity_name"] = firstNonEmpty(Clean(e.Tool, MaxName), "Other")
	}
	m["metadata"] = e.metadata(opt, "ai_operation")
	m["actor"] = e.actor()
	m["device"] = e.device()
	f := kv{"type_id": 1, "type": "Regular File"}
	p := Clean(e.Summary, MaxName)
	f["name"] = firstNonEmpty(Clean(baseName(p), MaxName), "unknown")
	f.set("path", p)
	m["file"] = f
	e.callAttributes(m)
	return m
}

// fileActivity maps a file tool's name to the activity of File System
// Activity. A tool whose name says nothing is Other, and keeps its name.
func fileActivity(tool string) (int, string) {
	t := strings.ToLower(tool)
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(t, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("delete", "remove"):
		return 4, "Delete"
	case has("read", "view", "cat", "grep", "glob", "search", "list", "ls"):
		return 2, "Read"
	case has("edit", "patch", "replace", "update", "notebook"):
		return 3, "Update"
	case has("write", "create"):
		return 1, "Create"
	}
	return 99, "Other"
}

// callAttributes adds what every tool call event has: the agent, its
// capability, the permission result, the status and unmapped.
func (e *Event) callAttributes(m kv) {
	m["ai_agent"] = e.aiAgent()
	m["ai_capability"] = e.capability()
	dec := e.Decision
	if e.Kind == KindApproval {
		dec = e.Approval
	}
	m["ai_status"] = e.permission(dec)
	switch e.Status {
	case "ok":
		m["status_id"], m["status"] = 1, "Success"
	case "error":
		m["status_id"], m["status"] = 2, "Failure"
		if e.ExitCode != nil {
			m["status_code"] = itoa(*e.ExitCode)
		}
	}
	if e.Status == "ok" && e.ExitCode != nil {
		m["status_code"] = itoa(*e.ExitCode)
	}
	m["unmapped"] = e.unmapped()
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// ocsfAPI is the API Activity of an MCP, web or other tool call, of an
// approval and of a gateway decision.
func (e *Event) ocsfAPI(opt Options) map[string]any {
	var id int
	var name string
	op := firstNonEmpty(Clean(e.Tool, MaxName), "unknown")
	switch e.Kind {
	case KindApproval:
		id, name, op = 99, "Approval", "approval"
	case KindGateway:
		id, name = methodActivity(e.Method)
		op = strings.TrimSpace(Clean(e.Method, MaxID) + " " + firstNonEmpty(Clean(e.Route, MaxName), Clean(e.Path, MaxName)))
		if op == "" {
			op = "request"
		}
	default:
		if e.ToolClass == "web" {
			id, name = 2, "Read"
		} else {
			id, name = 99, op
		}
	}
	m := e.base(classAPI, 6, id, "API Activity", "Application Activity", name)
	m["metadata"] = e.metadata(opt, "ai_operation")
	m["actor"] = e.actor()
	api := kv{"operation": op}
	if e.MCPServer != "" {
		api["service"] = kv{"name": Clean(e.MCPServer, MaxName)}
	}
	m["api"] = api
	src := kv{}
	src.set("hostname", firstNonEmpty(Clean(e.Device, MaxName), Clean(hostOf(e.Remote), MaxName)))
	if len(src) == 0 {
		src["name"] = "unknown"
	}
	m["src_endpoint"] = src
	switch e.Kind {
	case KindGateway:
		e.gatewayAttributes(m)
	case KindApproval:
		m["ai_capability"] = e.capability()
		m["ai_agent"] = e.aiAgent()
		m["ai_status"] = e.permission(e.Approval)
		m["unmapped"] = e.unmapped()
	default:
		if e.ToolClass == "web" && e.Summary != "" {
			m["dst_endpoint"] = kv{"hostname": Clean(e.Summary, MaxName)}
		}
		e.callAttributes(m)
	}
	return m
}

// hostOf returns the host of "host:port" or an address.
func hostOf(addr string) string {
	if addr == "" {
		return ""
	}
	if i := strings.LastIndex(addr, ":"); i > 0 && !strings.Contains(addr[i:], "]") {
		return strings.Trim(addr[:i], "[]")
	}
	return addr
}

// methodActivity maps an HTTP method to the activity of API Activity.
func methodActivity(method string) (int, string) {
	switch strings.ToUpper(method) {
	case "POST":
		return 1, "Create"
	case "GET", "HEAD":
		return 2, "Read"
	case "PUT", "PATCH":
		return 3, "Update"
	case "DELETE":
		return 4, "Delete"
	}
	return 99, "Other"
}

// httpMethods are the methods http_request.http_method accepts.
var httpMethods = map[string]bool{"DELETE": true, "GET": true, "HEAD": true, "OPTIONS": true, "PATCH": true, "POST": true, "PUT": true, "TRACE": true, "CONNECT": true}

// gatewayAttributes adds the http and the delegation of a gateway decision.
func (e *Event) gatewayAttributes(m kv) {
	m["ai_agent"] = e.aiAgent()
	m["ai_status"] = e.permission(e.GWDecision)
	req := kv{}
	if httpMethods[strings.ToUpper(e.Method)] {
		req["http_method"] = strings.ToUpper(e.Method)
	}
	if e.Path != "" {
		req["url"] = kv{"path": Clean(e.Path, MaxName)}
	}
	if len(req) > 0 {
		m["http_request"] = req
	}
	if e.HTTPStatus > 0 {
		m["http_response"] = kv{"code": e.HTTPStatus}
	}
	if u, err := url.Parse(e.Upstream); err == nil && u.Hostname() != "" {
		m["dst_endpoint"] = kv{"hostname": Clean(u.Hostname(), MaxName)}
	}
	switch e.GWDecision {
	case "forwarded", "allowed":
		m["status_id"], m["status"] = 1, "Success"
	case "rejected", "denied", "error":
		m["status_id"], m["status"] = 2, "Failure"
	}
	if e.Receipt != "" {
		d := kv{"uid": Clean(e.Receipt, MaxID)}
		if n := len(e.Receipts); n > 1 {
			d["parent_uid"] = Clean(e.Receipts[n-2], MaxID)
		}
		m["delegation"] = d
	}
	m["unmapped"] = e.unmapped()
}
