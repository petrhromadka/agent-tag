package siemfmt_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/petrhromadka/agent-tag/internal/siemfmt"
	"github.com/petrhromadka/agent-tag/internal/siemfmt/ocsfschema"
)

var update = flag.Bool("update", false, "rewrite the golden files of the SIEM formats")

var opt = siemfmt.Options{Version: "1.2.3"}

const schemaDir = "testdata/ocsf-1.10"

// golden compares got with testdata/golden/<name><ext>, or rewrites the file
// with -update.
func golden(t *testing.T, name, ext string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name+ext)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the test with -update to create it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from the output (run with -update to accept the new output after checking it):\nwant: %s\ngot:  %s", path, want, got)
	}
}

func render(t *testing.T, f siemfmt.Format, e siemfmt.Event) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := siemfmt.Write(&b, f, []siemfmt.Event{e}, opt); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Every kind of event has a golden file in every format, and every golden file
// is one line.
func TestOCSFGolden(t *testing.T) { goldens(t, siemfmt.FormatOCSF, ".ocsf.ndjson") }
func TestCEFGolden(t *testing.T)  { goldens(t, siemfmt.FormatCEF, ".cef") }
func TestLEEFGolden(t *testing.T) { goldens(t, siemfmt.FormatLEEF, ".leef") }

func goldens(t *testing.T, f siemfmt.Format, ext string) {
	kinds := map[siemfmt.Kind]bool{}
	for _, s := range samples() {
		kinds[s.ev.Kind] = true
		got := render(t, f, s.ev)
		if n := bytes.Count(got, []byte("\n")); n != 1 || !bytes.HasSuffix(got, []byte("\n")) {
			t.Errorf("%s: want exactly one line, got %q", s.name, got)
		}
		golden(t, s.name, ext, got)
	}
	for _, k := range []siemfmt.Kind{siemfmt.KindVerdict, siemfmt.KindFinding, siemfmt.KindEnforcement, siemfmt.KindAction, siemfmt.KindApproval, siemfmt.KindGateway} {
		if !kinds[k] {
			t.Errorf("no sample of kind %s", k)
		}
	}
}

// Every OCSF event validates against the vendored schema, and the vendored copy
// holds nothing that no event uses.
func TestOCSFSchema(t *testing.T) {
	s, err := ocsfschema.Load(schemaDir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Version() != siemfmt.OCSFVersion {
		t.Fatalf("the vendored schema is %s, the encoder writes %s", s.Version(), siemfmt.OCSFVersion)
	}
	for _, sm := range samples() {
		line := render(t, siemfmt.FormatOCSF, sm.ev)
		for _, problem := range s.Validate(line) {
			t.Errorf("%s: %s", sm.name, problem)
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("%s: %v", sm.name, err)
		}
	}
	// the hostile events too
	for _, h := range hostile() {
		line := render(t, siemfmt.FormatOCSF, h.ev)
		for _, problem := range s.Validate(line) {
			t.Errorf("%s: %s", h.name, problem)
		}
	}
	var unused []string
	err = filepath.WalkDir(schemaDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		rel, _ := filepath.Rel(schemaDir, p)
		rel = filepath.ToSlash(rel)
		if !s.Loaded[rel] {
			unused = append(unused, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(unused)
	if len(unused) > 0 {
		t.Errorf("the vendored schema holds files that no event uses (delete them): %v", unused)
	}
}

// The schema check catches what it is for.
func TestOCSFSchemaRejects(t *testing.T) {
	s, err := ocsfschema.Load(schemaDir)
	if err != nil {
		t.Fatal(err)
	}
	var base map[string]any
	line := render(t, siemfmt.FormatOCSF, samples()[0].ev)
	for name, mutate := range map[string]func(m map[string]any){
		"unknown top-level attribute":   func(m map[string]any) { m["agent_tag"] = "x" },
		"missing required attribute":    func(m map[string]any) { delete(m, "finding_info") },
		"enum value not defined":        func(m map[string]any) { m["severity_id"] = 42 },
		"caption of the wrong value":    func(m map[string]any) { m["severity"] = "Fatal" },
		"wrong type":                    func(m map[string]any) { m["time"] = "yesterday" },
		"type_uid inconsistent":         func(m map[string]any) { m["type_uid"] = 200402 },
		"profile attribute w/o profile": func(m map[string]any) { m["ai_agent"] = map[string]any{"name": "x"} },
		"unknown attribute in object":   func(m map[string]any) { m["finding_info"].(map[string]any)["owner"] = "x" },
		"profile the class refuses":     func(m map[string]any) { m["metadata"].(map[string]any)["profiles"] = []any{"ai_operation"} },
		"wrong version":                 func(m map[string]any) { m["metadata"].(map[string]any)["version"] = "1.9.0" },
	} {
		if err := json.Unmarshal(line, &base); err != nil {
			t.Fatal(err)
		}
		mutate(base)
		bad, _ := json.Marshal(base)
		if len(s.Validate(bad)) == 0 {
			t.Errorf("%s: the schema check accepted %s", name, bad)
		}
	}
}

// What an event says: the agent, the owner, the frameworks and the classes.
func TestOCSFMapping(t *testing.T) {
	byName := map[string]map[string]any{}
	for _, sm := range samples() {
		var m map[string]any
		if err := json.Unmarshal(render(t, siemfmt.FormatOCSF, sm.ev), &m); err != nil {
			t.Fatal(err)
		}
		byName[sm.name] = m
	}
	class := map[string]float64{
		"verdict-claim-invalid": 2004, "finding-unsafe-mode": 2004, "enforcement-stop": 2004,
		"action-shell": 1007, "action-file-read": 1001, "action-file-edit": 1001,
		"action-mcp": 6003, "action-web": 6003, "approval-pending": 6003, "gateway-forwarded": 6003,
	}
	for name, want := range class {
		if got := byName[name]["class_uid"]; got != want {
			t.Errorf("%s: class_uid %v, want %v", name, got, want)
		}
	}
	v := byName["verdict-claim-invalid"]
	ev := v["evidences"].([]any)[0].(map[string]any)["ai_agent"].(map[string]any)
	if ev["uid"] != sampleTag || ev["uuid"] != "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9" || ev["name"] != "build-bot" {
		t.Errorf("ai_agent = %v", ev)
	}
	tag := v["unmapped"].(map[string]any)["agent_tag"].(map[string]any)
	if tag["owner"] != "Petr" {
		t.Errorf("the owner is not in unmapped.agent_tag: %v", tag)
	}
	attacks := v["finding_info"].(map[string]any)["attacks"].([]any)
	if len(attacks) == 0 {
		t.Fatalf("no attacks[] on a verdict with ATLAS ids: %v", v["finding_info"])
	}
	a := attacks[0].(map[string]any)
	if !strings.HasPrefix(a["technique"].(map[string]any)["uid"].(string), "AML.T") || !strings.HasPrefix(a["tactic"].(map[string]any)["uid"].(string), "AML.TA") || a["version"] != "v2026.11" {
		t.Errorf("attack = %v", a)
	}
	if o, _ := v["unmapped"].(map[string]any)["owasp"].(map[string]any); len(o) == 0 {
		t.Errorf("no unmapped.owasp: %v", v["unmapped"])
	}
	gw := byName["gateway-forwarded"]
	if d := gw["delegation"].(map[string]any); d["uid"] != "rcp_5e6f7a8b" || d["parent_uid"] != "rcp_1c2d3e4f" {
		t.Errorf("delegation = %v", d)
	}
	den := byName["action-denied"]
	if st := den["ai_status"].(map[string]any); st["permission_result_id"] != float64(2) || st["permission_result"] != "Denied" {
		t.Errorf("ai_status of a denied call = %v", st)
	}
	if c := byName["action-mcp"]["ai_capability"].(map[string]any); c["name"] != "create_issue" || c["source"] != "MCP" {
		t.Errorf("ai_capability = %v", c)
	}
}

func TestCEFEscaping(t *testing.T) {
	// the escaping rules of the CEF implementation standard
	for _, c := range []struct{ name, in, header, value string }{
		{"plain", "abc", "abc", "abc"},
		{"pipe", "a|b", `a\|b`, "a|b"},
		{"equals", "a=b", "a=b", `a\=b`},
		{"backslash", `a\b`, `a\\b`, `a\\b`},
		{"newline", "a\nb", "a b", `a\nb`},
		{"carriage return", "a\rb", "a b", `a\rb`},
		{"all of them", "x|y=z\\\n", `x\|y=z\\ `, `x|y\=z\\\n`},
		{"control character", "a\x00b\x1bc\x7fd", "abcd", "abcd"},
	} {
		if got := siemfmt.CEFHeaderForTest(c.in); got != c.header {
			t.Errorf("%s: header %q, want %q", c.name, got, c.header)
		}
		if got := siemfmt.CEFValueForTest(c.in); got != c.value {
			t.Errorf("%s: value %q, want %q", c.name, got, c.value)
		}
	}
}

// parseCEF splits a CEF line the way a receiver does: header fields at the
// unescaped pipes, extension values at the next key=.
func parseCEF(t *testing.T, line string) (header []string, ext map[string]string) {
	t.Helper()
	if !strings.HasPrefix(line, "CEF:0|") {
		t.Fatalf("not CEF: %q", line)
	}
	rest := line
	for len(header) < 7 {
		var field strings.Builder
		for i := 0; ; i++ {
			if i >= len(rest) {
				t.Fatalf("header ends early in %q", line)
			}
			c := rest[i]
			if c == '\\' && i+1 < len(rest) {
				field.WriteByte(rest[i+1])
				i++
				continue
			}
			if c == '|' {
				rest = rest[i+1:]
				break
			}
			field.WriteByte(c)
		}
		header = append(header, field.String())
	}
	ext = map[string]string{}
	// split the extension at " key=" where key is alphanumeric
	var keys []int
	for i := 0; i < len(rest); i++ {
		if rest[i] == '\\' {
			i++
			continue
		}
		if rest[i] == '=' {
			keys = append(keys, i)
		}
	}
	start := 0
	for n, eq := range keys {
		key := rest[start:eq]
		end := len(rest)
		valEnd := end
		if n+1 < len(keys) {
			// the next key starts after the last space before the next =
			next := keys[n+1]
			sp := strings.LastIndex(rest[:next], " ")
			valEnd, end = sp, sp+1
		}
		ext[key] = rest[eq+1 : valEnd]
		start = end
	}
	return header, ext
}

// Hostile text does not break out of its field, in any format.
func TestHostileTextOCSFCEFLEEF(t *testing.T) {
	for _, h := range hostile() {
		t.Run(h.name, func(t *testing.T) {
			for _, f := range []siemfmt.Format{siemfmt.FormatOCSF, siemfmt.FormatCEF, siemfmt.FormatLEEF} {
				got := render(t, f, h.ev)
				if n := bytes.Count(got, []byte("\n")); n != 1 {
					t.Fatalf("%s: %d lines: %.300q", f, n, got)
				}
				if !utf8.Valid(got) {
					t.Errorf("%s: not valid UTF-8", f)
				}
				if len(got) > 32<<10 {
					t.Errorf("%s: %d bytes for one event: the fields are not bounded", f, len(got))
				}
				for _, bad := range []string{"\x00", "\x1b", "\u202e", "\u200b", "\r"} {
					if bytes.Contains(got, []byte(bad)) {
						t.Errorf("%s: output holds %q", f, bad)
					}
				}
			}
			line := strings.TrimSuffix(string(render(t, siemfmt.FormatCEF, h.ev)), "\n")
			header, ext := parseCEF(t, line)
			if len(header) != 7 || header[3] != "1.2.3" {
				t.Errorf("header = %q", header)
			}
			if ext["cs1"] != sampleTag {
				t.Errorf("cs1 = %q, want the tag id (the extension was forged or cut)", ext["cs1"])
			}
			leef := strings.TrimSuffix(string(render(t, siemfmt.FormatLEEF, h.ev)), "\n")
			parts := strings.SplitN(leef, "|", 7)
			if len(parts) != 7 || parts[0] != "LEEF:2.0" || parts[3] != "1.2.3" || parts[5] != "x09" {
				t.Fatalf("LEEF header: %.160q", leef)
			}
			attrs := strings.Split(parts[6], "\t")
			for _, a := range attrs {
				if k, _, ok := strings.Cut(a, "="); !ok || k == "" || strings.ContainsAny(k, " |") {
					t.Errorf("LEEF attribute %.80q is not key=value", a)
				}
			}
			if !strings.Contains(parts[6], "\tcs1="+sampleTag+"\t") {
				t.Errorf("LEEF: cs1 is not the tag id: %.300q", parts[6])
			}
		})
	}
}

type hostileSample struct {
	name string
	ev   siemfmt.Event
}

// hostile builds events whose text comes from an attacker: control characters,
// a forged second line, delimiters of the formats, a megabyte of summary.
func hostile() []hostileSample {
	forged := "ok\nCEF:0|evil|evil|1|x|forged|10|cs1=forged\r\nLEEF:2.0|evil|evil|1|x|x09|a=b\x00\x1b[31m\u202e\u200b"
	var out []hostileSample
	e := callRecord()
	e.Kind, e.Tool, e.ToolClass = siemfmt.KindAction, "Bash", "shell"
	e.Summary = strings.Repeat("A", 1<<20)
	out = append(out, hostileSample{"megabyte summary", e})

	e = callRecord()
	e.Kind, e.Tool, e.ToolClass, e.Summary = siemfmt.KindAction, "Bash|x=y\\z", "shell", forged
	out = append(out, hostileSample{"forged lines in a summary", e})

	e = callRecord()
	e.Kind, e.Tool, e.ToolClass, e.Summary = siemfmt.KindAction, "mcp__"+forged, "mcp", forged
	e.MCPServer, e.MCPTool = forged, forged
	out = append(out, hostileSample{"forged mcp names", e})

	e = agentRow()
	e.Kind, e.Verdict, e.Reason = siemfmt.KindVerdict, "claim-invalid", "binding-mismatch:host"
	e.Detail = forged + strings.Repeat("B", 1<<20)
	e.ProcessName, e.Image, e.Device, e.Owner, e.Purpose, e.Agent = forged, "/tmp/"+forged, forged, forged, forged, forged
	out = append(out, hostileSample{"forged verdict", e})

	e = agentRow()
	e.Kind, e.Finding, e.Flags = siemfmt.KindFinding, "unsafe-mode", []string{forged, "--yolo"}
	e.Mode = "bypass"
	out = append(out, hostileSample{"forged finding flags", e})

	e = callRecord()
	e.Kind, e.GWDecision, e.Method, e.Path, e.Route, e.Upstream = siemfmt.KindGateway, "rejected", "PO\nST", "/v1/"+forged, forged, "https://"+forged
	out = append(out, hostileSample{"forged gateway request", e})
	return out
}

// LEEF 2.0 attributes are separated by the delimiter the header names, the tab
// (x09), and no value can hold one.
func TestLEEFDelimiter(t *testing.T) {
	e := callRecord()
	e.Kind, e.Tool, e.ToolClass, e.Summary = siemfmt.KindAction, "Bash", "shell", "a\tb=c\td\ne"
	line := strings.TrimSuffix(siemfmt.LEEF(&e, opt), "\n")
	parts := strings.SplitN(line, "|", 7)
	if len(parts) != 7 || parts[0] != "LEEF:2.0" || parts[5] != "x09" {
		t.Fatalf("header: %q", line)
	}
	attrs := map[string]string{}
	for _, a := range strings.Split(parts[6], "\t") {
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			t.Fatalf("attribute %q is not key=value in %q", a, parts[6])
		}
		attrs[k] = v
	}
	if attrs["fname"] != "a b=c d e" {
		t.Errorf("fname = %q: a tab or a line break in a value must become a space", attrs["fname"])
	}
	if attrs["cs1"] != sampleTag || attrs["devTime"] != "2026-12-06T12:00:00.123Z" || attrs["sev"] != "1" {
		t.Errorf("attributes %v", attrs)
	}
	if strings.Contains(line, "\n") || strings.Count(parts[6], "\t") != len(attrs)-1 {
		t.Errorf("the attributes are not one tab-separated line: %q", line)
	}
}
