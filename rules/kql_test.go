package rules_test

// KQL rule tests.
//
// Two groups:
//
//   - TestKustoEmulator runs every .kql file under rules/kql in the Azure Data Explorer (Kusto)
//     emulator against the synthetic Defender tables of rules/kql/testdata and compares the full
//     result with rules/kql/testdata/expected. It needs the emulator (scripts/validate-kql.sh
//     starts it and sets AGENT_TAG_KUSTO_URL). Without AGENT_TAG_KUSTO_URL it skips, unless
//     AGENT_TAG_REQUIRE_KUSTO is set, then it fails (CI sets it).
//   - the other tests always run: the rules list every catalog agent, launcher, model API host,
//     browser and editor, the two variants of a verdict rule differ only in the verdict source
//     block, the NRT rules follow Microsoft's NRT restrictions, and the fixtures fit the schemas.
//
// Run with -update-kql to rewrite the expected files from what the emulator returns, then review
// the diff. (The flag is not called -update so that it cannot clash with a flag of another test.)

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
)

var updateKQL = flag.Bool("update-kql", false, "rewrite rules/kql/testdata/expected from the Kusto emulator's results")

// kqlUsesExternalData finds the externaldata operator in a query line that is not a comment (the
// word also appears in rule headers).
var kqlUsesExternalData = regexp.MustCompile(`(?m)^[^/\n]*\bexternaldata\s*\(`)

const (
	// kqlNow is the fixed value of now() in every rule run, so that ago() and the lookback windows
	// are the same on every run. The fixtures are of 2026-12-01.
	kqlNow = "2026-12-01T12:00:00Z"

	kqlLookupURL  = "https://REPLACE-ME.example.com/agent-tag/lookup.csv"
	kqlRevokedURL = "https://REPLACE-ME.example.com/agent-tag/revoked.csv"

	kqlLookupFile = "../internal/telemetry/defender/testdata/defender-csv.golden.csv"
	kqlRevoked    = "kql/testdata/fixtures/revoked.csv"

	kqlNRTMarker = "// QUERY STARTS HERE"
)

// The documented schemas of the Defender advanced hunting tables (Microsoft Learn, read
// 2026-12-04), as "name[:type]" with string as the default type. A fixture may fill any subset
// of the columns; the others stay empty.
var kqlSchemas = map[string]string{
	"DeviceProcessEvents": `Timestamp:datetime DeviceId DeviceName ActionType FileName FolderPath SHA1 SHA256 MD5 FileSize:long
		ProcessVersionInfoCompanyName ProcessVersionInfoProductName ProcessVersionInfoProductVersion
		ProcessVersionInfoInternalFileName ProcessVersionInfoOriginalFileName ProcessVersionInfoFileDescription
		ProcessId:long ProcessCommandLine ProcessIntegrityLevel ProcessTokenElevation ProcessCreationTime:datetime
		AccountDomain AccountName AccountSid AccountUpn AccountObjectId LogonId:long
		InitiatingProcessAccountDomain InitiatingProcessAccountName InitiatingProcessAccountSid
		InitiatingProcessAccountUpn InitiatingProcessAccountObjectId InitiatingProcessLogonId:long
		InitiatingProcessIntegrityLevel InitiatingProcessTokenElevation
		InitiatingProcessSHA1 InitiatingProcessSHA256 InitiatingProcessMD5 InitiatingProcessFileName
		InitiatingProcessFileSize:long InitiatingProcessVersionInfoCompanyName InitiatingProcessVersionInfoProductName
		InitiatingProcessVersionInfoProductVersion InitiatingProcessVersionInfoInternalFileName
		InitiatingProcessVersionInfoOriginalFileName InitiatingProcessVersionInfoFileDescription
		InitiatingProcessId:long InitiatingProcessCommandLine InitiatingProcessCreationTime:datetime
		InitiatingProcessFolderPath InitiatingProcessParentId:long InitiatingProcessParentFileName
		InitiatingProcessParentCreationTime:datetime InitiatingProcessSignerType InitiatingProcessSignatureStatus
		ReportId:long AppGuardContainerId AdditionalFields InitiatingProcessSessionId:long
		IsInitiatingProcessRemoteSession:bool InitiatingProcessRemoteSessionDeviceName InitiatingProcessRemoteSessionIP
		CreatedProcessSessionId:long IsProcessRemoteSession:bool ProcessRemoteSessionDeviceName ProcessRemoteSessionIP
		ProcessUniqueId InitiatingProcessUniqueId`,
	"DeviceNetworkEvents": `Timestamp:datetime DeviceId DeviceName ActionType RemoteIP RemotePort:int RemoteUrl LocalIP
		LocalPort:int Protocol LocalIPType RemoteIPType InitiatingProcessSHA1 InitiatingProcessSHA256
		InitiatingProcessMD5 InitiatingProcessFileName InitiatingProcessFileSize:long
		InitiatingProcessVersionInfoCompanyName InitiatingProcessVersionInfoProductName
		InitiatingProcessVersionInfoProductVersion InitiatingProcessVersionInfoInternalFileName
		InitiatingProcessVersionInfoOriginalFileName InitiatingProcessVersionInfoFileDescription
		InitiatingProcessId:long InitiatingProcessCommandLine InitiatingProcessCreationTime:datetime
		InitiatingProcessFolderPath InitiatingProcessParentFileName InitiatingProcessParentId:long
		InitiatingProcessParentCreationTime:datetime InitiatingProcessAccountDomain InitiatingProcessAccountName
		InitiatingProcessAccountSid InitiatingProcessAccountUpn InitiatingProcessAccountObjectId
		InitiatingProcessIntegrityLevel InitiatingProcessTokenElevation ReportId:long AppGuardContainerId
		AdditionalFields InitiatingProcessSessionId:long IsInitiatingProcessRemoteSession:bool
		InitiatingProcessRemoteSessionDeviceName InitiatingProcessRemoteSessionIP InitiatingProcessUniqueId`,
	"DeviceFileEvents": `Timestamp:datetime DeviceId DeviceName ActionType FileName FolderPath SHA1 SHA256 MD5
		FileOriginUrl FileOriginReferrerUrl FileOriginIP PreviousFolderPath PreviousFileName FileSize:long
		InitiatingProcessAccountDomain InitiatingProcessAccountName InitiatingProcessAccountSid
		InitiatingProcessAccountUpn InitiatingProcessAccountObjectId InitiatingProcessMD5 InitiatingProcessSHA1
		InitiatingProcessSHA256 InitiatingProcessFolderPath InitiatingProcessFileName InitiatingProcessFileSize:long
		InitiatingProcessVersionInfoCompanyName InitiatingProcessVersionInfoProductName
		InitiatingProcessVersionInfoProductVersion InitiatingProcessVersionInfoInternalFileName
		InitiatingProcessVersionInfoOriginalFileName InitiatingProcessVersionInfoFileDescription
		InitiatingProcessId:long InitiatingProcessCommandLine InitiatingProcessCreationTime:datetime
		InitiatingProcessIntegrityLevel InitiatingProcessTokenElevation InitiatingProcessParentId:long
		InitiatingProcessParentFileName InitiatingProcessParentCreationTime:datetime RequestProtocol RequestSourceIP
		RequestSourcePort:int RequestAccountName RequestAccountDomain RequestAccountSid ShareName SensitivityLabel
		SensitivitySubLabel IsAzureInfoProtectionApplied:bool ReportId:long AppGuardContainerId AdditionalFields
		InitiatingProcessSessionId:long IsInitiatingProcessRemoteSession:bool InitiatingProcessRemoteSessionDeviceName
		InitiatingProcessRemoteSessionIP InitiatingProcessUniqueId`,
	"DeviceFileCertificateInfo": `Timestamp:datetime DeviceId DeviceName SHA1 IsSigned:bool SignatureType Signer SignerHash
		Issuer IssuerHash CertificateSerialNumber CrlDistributionPointUrls CertificateCreationTime:datetime
		CertificateExpirationTime:datetime CertificateCountersignatureTime:datetime IsTrusted:bool
		IsRootSignerMicrosoft:bool ReportId:long`,
	"AgentsInfo": `Timestamp:datetime AgentId AgentName Platform AgentDescription Version SourceAgentId EntraAgentId
		EntraBlueprintId ToolsAuthenticationType:dynamic Permissions:dynamic PublishedStatus LifecycleStatus
		Availability CreatedDateTime:datetime LastPublishedDateTime:datetime LastUpdatedDateTime:datetime
		Owners:dynamic SharedWith:dynamic InstanceCount:int Instructions Model Channels:dynamic
		Capabilities:dynamic DeclaredDataSources:dynamic DeclaredTools:dynamic McpServers:dynamic Skills:dynamic
		ConnectedAgents:dynamic Memory:dynamic Triggers:dynamic Guardrails:dynamic Endpoints:dynamic
		ObservabilityId:dynamic RawAgentInfo:dynamic`,
	// The Microsoft Sentinel Watchlist table (Azure Monitor Logs reference, without the
	// billing columns). _GetWatchlist reads it.
	"Watchlist": `TenantId TimeGenerated:datetime SourceSystem Type WatchlistId WatchlistName WatchlistAlias
		_DTItemId _DTItemType _DTItemStatus _DTTimestamp:datetime CreatedTimeUTC:datetime LastUpdatedTimeUTC:datetime
		SearchKey WatchlistItem:dynamic WatchlistItemId`,
}

// kqlFixtures lists the files each table is loaded from. The process events start from the
// reconcile scenario's Defender export, so the verdict lookup (defender-csv.golden.csv) is exactly
// what reconcile writes for them; the extra rows add the cases only the rules need.
var kqlFixtures = []struct {
	table string
	files []string
}{
	{"DeviceProcessEvents", []string{"../internal/telemetry/defender/testdata/export.csv", "kql/testdata/fixtures/DeviceProcessEvents.extra.csv"}},
	{"DeviceNetworkEvents", []string{"kql/testdata/fixtures/DeviceNetworkEvents.csv"}},
	{"DeviceFileEvents", []string{"kql/testdata/fixtures/DeviceFileEvents.csv"}},
	{"DeviceFileCertificateInfo", []string{"kql/testdata/fixtures/DeviceFileCertificateInfo.csv"}},
	{"AgentsInfo", []string{"kql/testdata/fixtures/AgentsInfo.csv"}},
	// The permission bypass rules read their own process table, so that their fixtures change no
	// other rule's result: kqlTestValues points them at it. Its rows reuse the process ids and start
	// times of the scenario (1002 verified, 2002 fake launcher, 8002 untagged) and add processes
	// that the lookup does not know.
	{"UnsafeProcessEvents", []string{"kql/testdata/fixtures/UnsafeProcessEvents.csv"}},
	// The runner rule reads its own table of listening sockets, so that its rows change no other
	// rule's result.
	{"ListenEvents", []string{"kql/testdata/fixtures/ListenEvents.csv"}},
	// The configuration write rule reads its own table of file events, for the same reason.
	{"ConfigFileEvents", []string{"kql/testdata/fixtures/ConfigFileEvents.csv"}},
}

func init() {
	kqlSchemas["UnsafeProcessEvents"] = kqlSchemas["DeviceProcessEvents"]
	kqlSchemas["ListenEvents"] = kqlSchemas["DeviceNetworkEvents"]
	kqlSchemas["ConfigFileEvents"] = kqlSchemas["DeviceFileEvents"]
}

// kqlTestValues replace a placeholder of a rule (a REPLACE value that matches nothing) with the
// value of the shared scenario, so that the rule can be judged on the fixtures. The rule files are
// run exactly as shipped otherwise. Every replacement must find its text.
var kqlTestValues = map[string][][2]string{
	"ai-runner-listening.kql":               {{"DeviceNetworkEvents", "ListenEvents"}},
	"agent-config-written.kql":              {{"DeviceFileEvents", "ConfigFileEvents"}},
	"unsafe-permission-bypass.kql":          {{"DeviceProcessEvents", "UnsafeProcessEvents"}},
	"verdicts/unsafe-mode.externaldata.kql": {{"DeviceProcessEvents", "UnsafeProcessEvents"}},
	"verdicts/unsafe-mode.watchlist.kql":    {{"DeviceProcessEvents", "UnsafeProcessEvents"}},
	"foreign-tag.kql": {
		{`dynamic(["000000000000"])`, `dynamic(["56475aa75463"])`},
	},
	"inventory.kql": {
		{`"000000000000", "example owner (replace me)"`, "\"56475aa75463\", \"Platform team\",\n    \"03396219237f\", \"Data team\""},
	},
	"launcher-hash-not-published.kql": {
		{`"REPLACE-ME-launcher-sha1"`, `"` + strings.Repeat("1", 40) + `", "` + strings.Repeat("2", 40) + `"`},
		{`"REPLACE-ME-launcher-sha256"`, `"` + strings.Repeat("1", 64) + `", "` + strings.Repeat("2", 64) + `"`},
	},
}

// kqlNRT are the rules without an "order by" (a Continuous (NRT) rule keeps its query plain): the
// harness appends the order so that the comparison is exact.
var kqlNRT = map[string]bool{"launcher-hash-not-published.kql": true, "launcher-unsigned.kql": true}

const kqlNRTOrder = "\n| order by Timestamp asc, ReportId asc\n"

// kqlCompareColumns narrows the comparison of a wide result to the columns that carry the rule's
// logic (the others are copied from the fixtures unchanged). reconcile-export.kql returns about 50
// columns.
var kqlCompareColumns = map[string][]string{
	"reconcile-export.kql": {"Timestamp", "DeviceName", "ReportId", "FileName", "ProcessId", "ProcessCreationTime",
		"SHA1", "ProcessSigned", "ProcessSignatureTrusted", "ProcessSigner", "InitiatingProcessFileName",
		"InitiatingProcessId", "InitiatingProcessSHA1", "InitiatingProcessSigned",
		"InitiatingProcessSignatureTrusted", "InitiatingProcessSigner", "InitiatingProcessParentId"},
}

type kqlColumn struct{ Name, Type string }

func kqlColumns(table string) []kqlColumn {
	var out []kqlColumn
	for _, f := range strings.Fields(kqlSchemas[table]) {
		name, typ, ok := strings.Cut(f, ":")
		if !ok {
			typ = "string"
		}
		out = append(out, kqlColumn{name, typ})
	}
	return out
}

// kqlReadCSV reads a fixture: the header and the records, without a byte order mark.
func kqlReadCSV(t testing.TB, path string) ([]string, [][]string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if len(recs) == 0 {
		t.Fatalf("%s is empty", path)
	}
	return recs[0], recs[1:]
}

// kqlTableRows reads the fixture files of a table as one map per row.
func kqlTableRows(t testing.TB, table string, files []string) []map[string]string {
	t.Helper()
	known := map[string]kqlColumn{}
	for _, c := range kqlColumns(table) {
		known[c.Name] = c
	}
	var rows []map[string]string
	for _, f := range files {
		header, recs := kqlReadCSV(t, f)
		for _, h := range header {
			if _, ok := known[h]; !ok {
				t.Fatalf("%s: column %q is not in the schema of %s", f, h, table)
			}
		}
		for i, rec := range recs {
			if len(rec) != len(header) {
				t.Fatalf("%s row %d has %d fields, the header %d", f, i+2, len(rec), len(header))
			}
			row := map[string]string{}
			for j, h := range header {
				v := rec[j]
				if err := kqlCheckValue(known[h].Type, v); err != nil {
					t.Fatalf("%s row %d column %s: %v", f, i+2, h, err)
				}
				row[h] = v
			}
			rows = append(rows, row)
		}
	}
	return rows
}

func kqlCheckValue(typ, v string) error {
	if v == "" {
		return nil
	}
	var err error
	switch typ {
	case "long", "int":
		_, err = strconv.ParseInt(v, 10, 64)
	case "bool":
		if v != "true" && v != "false" {
			err = errors.New("not a bool")
		}
	case "datetime":
		_, err = time.Parse(time.RFC3339Nano, v)
	case "dynamic":
		if !json.Valid([]byte(v)) {
			err = errors.New("not JSON")
		}
	}
	if err != nil {
		return fmt.Errorf("%q is not a %s: %w", v, typ, err)
	}
	return nil
}

// kqlCSVText writes rows in the column order of the schema, for ".ingest inline ... format=csv".
func kqlCSVText(table string, rows []map[string]string) string {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	cols := kqlColumns(table)
	for _, row := range rows {
		rec := make([]string, len(cols))
		for i, c := range cols {
			rec[i] = row[c.Name]
		}
		_ = w.Write(rec)
	}
	w.Flush()
	return b.String()
}

// ---- the emulator's REST API (v1): POST <url>/v1/rest/query and /v1/rest/mgmt with
// {"db": ..., "csl": ..., "properties": {"Options": {...}}}; the answer is {"Tables": [{"TableName",
// "Columns": [{"ColumnName", "DataType", "ColumnType"}], "Rows": [[...]]}]}; a failed request is an
// HTTP 400 with {"error": {"code", "message", "@message", ...}}.

type kustoClient struct {
	url, db string
	http    *http.Client
	// nowMode says how the fixed now() is passed: "option" (the query_now request property) or
	// "set" (a "set query_now = datetime(...);" statement in front of the query).
	nowMode string
}

type kustoResult struct {
	Columns []kqlColumn
	Rows    [][]any
}

func (c *kustoClient) call(path, csl string, options map[string]any) (*kustoResult, error) {
	body := map[string]any{"db": c.db, "csl": csl}
	if len(options) > 0 {
		body["properties"] = map[string]any{"Options": options}
	}
	data, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, c.url+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, kustoErrorText(raw))
	}
	return kustoParse(raw)
}

func kustoErrorText(raw []byte) string {
	var e struct {
		Error struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			AtMsg     string `json:"@message"`
			AtType    string `json:"@type"`
			AtCtx     any    `json:"@context"`
			Permanent any    `json:"@permanent"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil && (e.Error.Message != "" || e.Error.AtMsg != "") {
		msg := e.Error.AtMsg
		if msg == "" {
			msg = e.Error.Message
		}
		return fmt.Sprintf("%s: %s", e.Error.Code, msg)
	}
	s := string(raw)
	if len(s) > 2000 {
		s = s[:2000] + "..."
	}
	return s
}

// kustoParse reads a v1 response and returns its first table, the primary result.
func kustoParse(raw []byte) (*kustoResult, error) {
	var resp struct {
		Tables []struct {
			TableName string `json:"TableName"`
			Columns   []struct {
				ColumnName string `json:"ColumnName"`
				DataType   string `json:"DataType"`
				ColumnType string `json:"ColumnType"`
			} `json:"Columns"`
			// Rows is an array of rows; when part of a query failed at run time (an externaldata
			// that could not be read, for example) it is an object {"Exceptions": [...]}.
			Rows json.RawMessage `json:"Rows"`
		} `json:"Tables"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&resp); err != nil {
		return nil, fmt.Errorf("not a v1 response: %w: %.300s", err, raw)
	}
	if len(resp.Tables) == 0 {
		return nil, fmt.Errorf("the response has no table: %.300s", raw)
	}
	tbl := resp.Tables[0]
	res := &kustoResult{}
	if rows := bytes.TrimSpace(tbl.Rows); len(rows) > 0 && rows[0] == '{' {
		return nil, fmt.Errorf("the query failed while it ran (the response holds Exceptions instead of rows): %s", rows)
	} else if len(rows) > 0 && string(rows) != "null" {
		rd := json.NewDecoder(bytes.NewReader(rows))
		rd.UseNumber()
		if err := rd.Decode(&res.Rows); err != nil {
			return nil, fmt.Errorf("the rows of the response do not parse: %w: %.300s", err, rows)
		}
	}
	for _, c := range tbl.Columns {
		typ := c.ColumnType
		if typ == "" {
			typ = strings.ToLower(c.DataType)
		}
		res.Columns = append(res.Columns, kqlColumn{c.ColumnName, typ})
	}
	return res, nil
}

func (c *kustoClient) mgmt(csl string) (*kustoResult, error) {
	return c.call("/v1/rest/mgmt", csl, nil)
}

func (c *kustoClient) query(csl string) (*kustoResult, error) {
	var opts map[string]any
	switch c.nowMode {
	case "option":
		opts = map[string]any{"query_now": kqlNow}
	case "set":
		csl = "set query_now = datetime(" + kqlNow + ");\n" + csl
	}
	return c.call("/v1/rest/query", csl, opts)
}

// kqlCell renders one value of a result; datetimes and dynamic values in one fixed form.
func kqlCell(typ string, v any) string {
	if v == nil {
		return ""
	}
	switch typ {
	case "datetime":
		if s, ok := v.(string); ok {
			if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
				return t.UTC().Format(time.RFC3339Nano)
			}
			return s
		}
	case "dynamic":
		if s, ok := v.(string); ok {
			var parsed any
			if json.Unmarshal([]byte(s), &parsed) != nil {
				return s
			}
			v = parsed
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		return strings.TrimSuffix(b.String(), "\n")
	}
	switch x := v.(type) {
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case json.Number:
		return x.String()
	}
	return fmt.Sprint(v)
}

// kqlRender writes a result as CSV: a header of name:type, then the rows in the order the query
// returned them. Only the datetime form (RFC 3339, UTC, the shortest fraction) and the dynamic
// form (compact JSON) are normalized; nothing else is.
func kqlRender(res *kustoResult, only []string) string {
	keep := make([]int, 0, len(res.Columns))
	if only == nil {
		for i := range res.Columns {
			keep = append(keep, i)
		}
	} else {
		for _, name := range only {
			found := false
			for i, c := range res.Columns {
				if c.Name == name {
					keep = append(keep, i)
					found = true
				}
			}
			if !found {
				keep = append(keep, -1)
			}
		}
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	head := make([]string, len(keep))
	for i, k := range keep {
		if k < 0 {
			head[i] = only[i] + ":MISSING"
		} else {
			head[i] = res.Columns[k].Name + ":" + res.Columns[k].Type
		}
	}
	_ = w.Write(head)
	for _, row := range res.Rows {
		rec := make([]string, len(keep))
		for i, k := range keep {
			if k >= 0 && k < len(row) {
				rec[i] = kqlCell(res.Columns[k].Type, row[k])
			}
		}
		_ = w.Write(rec)
	}
	w.Flush()
	return b.String()
}

// kqlRuleFiles lists every .kql file under rules/kql (not testdata), as slash paths relative to it.
func kqlRuleFiles(t testing.TB) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir("kql", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".kql") {
			rel, _ := filepath.Rel("kql", path)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	if len(files) == 0 {
		t.Fatal("no .kql files found under rules/kql")
	}
	return files
}

// kqlExpectedPath is the expected result of a rule. The two variants of a verdict rule
// (<rule>.externaldata.kql and <rule>.watchlist.kql) must return the same rows, so they share
// <rule>.csv.
func kqlExpectedPath(rule string) string {
	base := strings.TrimSuffix(rule, ".kql")
	base = strings.TrimSuffix(base, ".externaldata")
	base = strings.TrimSuffix(base, ".watchlist")
	return filepath.Join("kql", "testdata", "expected", filepath.FromSlash(base)+".csv")
}

var kqlExternalData = regexp.MustCompile(`(?s)externaldata\s*\(([^)]*)\)\s*\[\s*@?"([^"]+)"\s*\]\s*with\s*\([^)]*\)`)

// kqlDatatableFor turns "externaldata(<schema>) [<url>] with (...)" into a datatable with the
// rows of the fixture file behind the URL. This is the fallback when the emulator cannot read an
// http URL; it is the one place where the harness changes what a rule reads.
func kqlDatatableFor(t testing.TB, query string, files map[string]string) string {
	return kqlExternalData.ReplaceAllStringFunc(query, func(m string) string {
		sub := kqlExternalData.FindStringSubmatch(m)
		path, ok := files[sub[2]]
		if !ok {
			t.Fatalf("no fixture file for the externaldata URL %s", sub[2])
		}
		var types []string
		for _, col := range strings.Split(sub[1], ",") {
			_, typ, _ := strings.Cut(strings.TrimSpace(col), ":")
			types = append(types, strings.TrimSpace(typ))
		}
		_, recs := kqlReadCSV(t, path)
		var lits []string
		for _, rec := range recs {
			for i, typ := range types {
				v := ""
				if i < len(rec) {
					v = rec[i]
				}
				lits = append(lits, kqlLiteral(typ, v))
			}
		}
		return "datatable(" + sub[1] + ") [\n" + strings.Join(lits, ", ") + "\n]"
	})
}

func kqlLiteral(typ, v string) string {
	switch typ {
	case "long":
		if v == "" {
			return "long(null)"
		}
		return v
	case "bool":
		if v == "" {
			return "bool(null)"
		}
		return v
	case "datetime":
		if v == "" {
			return "datetime(null)"
		}
		return "datetime(" + v + ")"
	}
	return strconv.Quote(v)
}

func kqlWaitReady(t *testing.T, c *kustoClient) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	var last error
	for time.Now().Before(deadline) {
		res, err := c.mgmt(".show version")
		if err == nil {
			if len(res.Rows) > 0 {
				t.Logf("kusto emulator: .show version columns %v row %v", res.Columns, res.Rows[0])
			}
			return
		}
		last = err
		time.Sleep(3 * time.Second)
	}
	t.Fatalf("the Kusto emulator at %s did not answer .show version: %v", c.url, last)
}

func kqlMust(t *testing.T, c *kustoClient, csl string) {
	t.Helper()
	if _, err := c.mgmt(csl); err != nil {
		short := csl
		if len(short) > 400 {
			short = short[:400] + "..."
		}
		t.Fatalf("management command failed: %v\n%s", err, short)
	}
}

func kqlLoadTable(t *testing.T, c *kustoClient, table string, rows []map[string]string) {
	t.Helper()
	var defs []string
	for _, col := range kqlColumns(table) {
		defs = append(defs, col.Name+":"+col.Type)
	}
	kqlMust(t, c, ".drop table "+table+" ifexists")
	kqlMust(t, c, ".create table "+table+" ("+strings.Join(defs, ", ")+")")
	kqlMust(t, c, ".ingest inline into table "+table+" with (format=\"csv\") <|\n"+kqlCSVText(table, rows))
	res, err := c.query(table + " | count")
	if err != nil {
		t.Fatalf("%s | count: %v", table, err)
	}
	got := kqlCell("long", res.Rows[0][0])
	if got != strconv.Itoa(len(rows)) {
		t.Fatalf("table %s: loaded %d rows, the emulator holds %s (a row was rejected on ingestion?)", table, len(rows), got)
	}
}

// kqlWatchlistRows builds the Sentinel Watchlist table from lookup.csv. Besides one item per row it
// holds two the _GetWatchlist function must not return: an older version of an item that a newer
// row replaced, and an item whose newest row is a Delete.
func kqlWatchlistRows(t *testing.T) []map[string]string {
	header, recs := kqlReadCSV(t, kqlLookupFile)
	const alias = "agent-tag-verdicts"
	row := func(id, status, stamp string, item map[string]string) map[string]string {
		raw, _ := json.Marshal(item)
		return map[string]string{
			"TenantId": "00000000-0000-0000-0000-000000000000", "TimeGenerated": "2026-12-01T09:00:00Z",
			"SourceSystem": "Azure", "Type": "Watchlist", "WatchlistId": alias, "WatchlistName": "agent-tag verdicts",
			"WatchlistAlias": alias, "_DTItemId": id, "_DTItemType": "watchlist-item", "_DTItemStatus": status,
			"_DTTimestamp": stamp, "CreatedTimeUTC": "2026-12-01T08:00:00Z", "LastUpdatedTimeUTC": stamp,
			"SearchKey": item["device"], "WatchlistItem": string(raw), "WatchlistItemId": id,
		}
	}
	var out []map[string]string
	for i, rec := range recs {
		item := map[string]string{}
		for j, h := range header {
			item[h] = rec[j]
		}
		id := fmt.Sprintf("item-%03d", i)
		out = append(out, row(id, "Create", "2026-12-01T09:00:00Z", item))
		if item["pid"] == "2001" {
			old := map[string]string{}
			for k, v := range item {
				old[k] = v
			}
			old["verdict"], old["reason"] = "verified", ""
			out = append(out, row(id, "Create", "2026-12-01T08:00:00Z", old))
		}
	}
	gone := map[string]string{"device": "build-1.example.com", "pid": "9999", "start": "2026-12-01T09:59:00Z",
		"verdict": "claim-invalid", "reason": "revoked", "tag_id": "agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000fff",
		"owner": "", "agent": "", "purpose": "", "mine": "false"}
	out = append(out, row("item-gone", "Create", "2026-12-01T08:00:00Z", gone), row("item-gone", "Delete", "2026-12-01T09:00:00Z", gone))
	return out
}

// kqlGetWatchlist is _GetWatchlist as Sentinel defines it (the body is the one that
// garybushey.com reconstructed on 2024-02-12 from the function), over the Watchlist table above.
const kqlGetWatchlist = `.create-or-alter function with (folder="agent-tag", docstring="Sentinel _GetWatchlist") _GetWatchlist(watchlistAlias:string) {
    Watchlist
    | where TimeGenerated < now()
    | where _DTItemType == 'watchlist-item'
    | where WatchlistAlias == watchlistAlias
    | summarize hint.shufflekey=_DTItemId arg_max(_DTTimestamp, _DTItemStatus, LastUpdatedTimeUTC, SearchKey, WatchlistItem) by _DTItemId
    | where _DTItemStatus != 'Delete'
    | project-away _DTTimestamp, _DTItemStatus
    | evaluate bag_unpack(WatchlistItem)
}`

// kqlStartFixtureServer serves lookup.csv and revoked.csv over http on all interfaces, so that a
// container can reach them through the docker host. It returns the base URL as the emulator sees it
// and a counter of the requests served.
func kqlStartFixtureServer(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	files := map[string]string{"/lookup.csv": kqlLookupFile, "/revoked.csv": kqlRevoked}
	var hits atomic.Int64
	mux := http.NewServeMux()
	for route, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			t.Logf("fixture server: %s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)
			w.Header().Set("Content-Type", "text/csv")
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			if r.Method != http.MethodHead {
				_, _ = w.Write(data)
			}
		})
	}
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	scheme := "http"
	// The emulator's HTTP client spoke TLS to an http URL and failed ("TLS error") in the first CI
	// run, so scripts/validate-kql.sh can give a certificate of a throwaway CA that the container trusts.
	cert, key := os.Getenv("AGENT_TAG_KUSTO_TLS_CERT"), os.Getenv("AGENT_TAG_KUSTO_TLS_KEY")
	if cert != "" && key != "" {
		scheme = "https"
		go func() {
			if err := srv.ServeTLS(l, cert, key); err != nil && err != http.ErrServerClosed {
				t.Logf("fixture server (TLS): %v", err)
			}
		}()
	} else {
		go func() { _ = srv.Serve(l) }()
	}
	t.Cleanup(func() { _ = srv.Close() })
	host := os.Getenv("AGENT_TAG_KUSTO_FIXTURE_HOST")
	if host == "" {
		host = "host.docker.internal"
	}
	return fmt.Sprintf("%s://%s:%d", scheme, host, l.Addr().(*net.TCPAddr).Port), &hits
}

func TestKustoEmulator(t *testing.T) {
	url := strings.TrimRight(os.Getenv("AGENT_TAG_KUSTO_URL"), "/")
	if url == "" {
		if os.Getenv("AGENT_TAG_REQUIRE_KUSTO") != "" {
			t.Fatal("AGENT_TAG_KUSTO_URL is not set, and AGENT_TAG_REQUIRE_KUSTO is set (run scripts/validate-kql.sh)")
		}
		t.Skip("no Kusto emulator (AGENT_TAG_KUSTO_URL is not set); scripts/validate-kql.sh starts one")
	}
	db := os.Getenv("AGENT_TAG_KUSTO_DB")
	if db == "" {
		db = "NetDefaultDB"
	}
	c := &kustoClient{url: url, db: db, http: &http.Client{Timeout: 10 * time.Minute}}
	kqlWaitReady(t, c)

	// 1. The tables.
	for _, f := range kqlFixtures {
		kqlLoadTable(t, c, f.table, kqlTableRows(t, f.table, f.files))
	}
	kqlLoadTable(t, c, "Watchlist", kqlWatchlistRows(t))
	kqlMust(t, c, kqlGetWatchlist)

	// 2. A fixed now().
	for _, nm := range []string{"option", "set"} {
		c.nowMode = nm
		res, err := c.query("print n = now()")
		if err == nil && len(res.Rows) == 1 && kqlCell("datetime", res.Rows[0][0]) == kqlNow {
			break
		}
		t.Logf("fixing now() with %q did not work: err=%v result=%v", nm, err, res)
		c.nowMode = ""
	}
	if c.nowMode == "" {
		t.Fatalf("neither the query_now request property nor a set query_now statement fixes now() in this emulator")
	}
	t.Logf("now() is fixed to %s with the %s form", kqlNow, c.nowMode)

	// 2b. Settle the v1 rules' `has " run "` (report V2) in the engine itself: the padded needle,
	// the bare term and the claim-shape regex the rules use now, on the command lines that tell
	// them apart.
	t.Run("has-run-semantics", func(t *testing.T) { kqlSettleHasRun(t, c) })

	// 3. externaldata over http: a fixture server on the runner. The container needs a route to
	// the runner (scripts/validate-kql.sh adds host.docker.internal) and the cluster's callout policy
	// must allow external_data calls.
	base, hits := kqlStartFixtureServer(t)
	if _, err := c.mgmt(`.alter cluster policy callout @'[{"CalloutType":"external_data","CalloutUriRegex":".*","CanCall":true}]'`); err != nil {
		t.Logf("could not open the callout policy for external_data (maybe not needed): %v", err)
	}
	// mode: "http" or "https" (real externaldata, over the scheme the fixture server speaks) or
	// "datatable" (fallback). AGENT_TAG_KUSTO_EXTERNALDATA=http|https turns the fallback into an
	// error; =datatable forces it.
	want := os.Getenv("AGENT_TAG_KUSTO_EXTERNALDATA")
	mode := want
	if mode != "datatable" {
		probe := `externaldata(tag_id: string, kid: string, revoked_at: datetime, reason: string) [@"` + base + `/revoked.csv"] with (format="csv", ignoreFirstRecord=true) | count`
		res, err := c.query(probe)
		scheme := strings.SplitN(base, ":", 2)[0]
		switch {
		case err == nil && len(res.Rows) == 1 && kqlCell("long", res.Rows[0][0]) == "3":
			mode = scheme
		case want == "http" || want == "https":
			t.Fatalf("AGENT_TAG_KUSTO_EXTERNALDATA=%s, but externaldata over %s failed (requests served: %d): %v", want, base, hits.Load(), err)
		default:
			t.Logf("externaldata over %s is NOT available in this emulator (requests served: %d). Full error:\n%v", base, hits.Load(), err)
			mode = "datatable"
		}
	}
	if mode == "datatable" {
		t.Logf("EXTERNALDATA FALLBACK: every externaldata(...) [url] is replaced by a datatable of the fixture file behind the URL; each rule is also run once with its real externaldata text to prove that it parses and binds")
	} else {
		t.Logf("externaldata reads the fixture CSVs over %s from %s", mode, base)
	}

	// 4. Every rule.
	expectedSeen := map[string]bool{}
	for _, rule := range kqlRuleFiles(t) {

		t.Run(rule, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("kql", filepath.FromSlash(rule)))
			if err != nil {
				t.Fatal(err)
			}
			q := string(raw)
			for _, sub := range kqlTestValues[rule] {
				if !strings.Contains(q, sub[0]) {
					t.Fatalf("the placeholder %s is not in %s: update kqlTestValues in rules/kql_test.go", sub[0], rule)
				}
				q = strings.ReplaceAll(q, sub[0], sub[1])
			}
			realQ := strings.ReplaceAll(q, kqlLookupURL, base+"/lookup.csv")
			realQ = strings.ReplaceAll(realQ, kqlRevokedURL, base+"/revoked.csv")
			if mode == "datatable" {
				q = kqlDatatableFor(t, q, map[string]string{kqlLookupURL: kqlLookupFile, kqlRevokedURL: kqlRevoked})
				if kqlUsesExternalData.MatchString(realQ) {
					// The rows come from a datatable, so prove that the shipped text parses and binds:
					// the only error allowed from the real externaldata is a run-time one.
					_, perr := c.query(realQ)
					switch {
					case perr == nil:
						t.Logf("%s: the real externaldata text ran without error (proof: it parses and binds)", rule)
					case kqlIsExternalDataRuntimeError(perr.Error()):
						t.Logf("%s: parse-and-bind proven: the real externaldata text parsed and bound, and failed only reading the URL: %.400s", rule, perr)
					default:
						t.Errorf("%s: the real externaldata text does not parse or bind: %v", rule, perr)
					}
				}
			} else {
				q = realQ
				if kqlUsesExternalData.MatchString(q) {
					t.Logf("%s: runs its real externaldata over %s", rule, mode)
				}
			}
			if kqlNRT[rule] {
				q = strings.TrimRight(q, "\n") + kqlNRTOrder
			}
			res, err := c.query(q)
			if err != nil {
				t.Fatalf("%s failed in the emulator: %v\n--- query as sent ---\n%s", rule, err, q)
			}
			got := kqlRender(res, kqlCompareColumns[rule])
			path := kqlExpectedPath(rule)
			expectedSeen[path] = true
			if *updateKQL {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				t.Logf("wrote %s (%d rows)", path, len(res.Rows))
				return
			}
			wantRaw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("no expected result %s (run with -update-kql to write it): %v\n--- actual result ---\n%s", path, err, got)
			}
			if want := string(wantRaw); want != got {
				t.Errorf("%s: the result differs from %s\n%s\n--- actual result (copy it to %s if it is right) ---\n%s", rule, path, kqlFirstDifference(want, got), path, got)
			}
		})
	}
	if n := hits.Load(); mode != "datatable" {
		t.Logf("the fixture server answered %d requests", n)
		if n == 0 {
			t.Error("externaldata was in use, but the fixture server saw no request")
		}
	}
}

// kqlIsExternalDataRuntimeError tells an error of reading the externaldata URL (HTTP, TLS,
// partial query failure) from a syntax or semantic error of the query.
func kqlIsExternalDataRuntimeError(msg string) bool {
	for _, bad := range []string{"Syntax error", "Semantic error", "SEM0", "SYN0", "Failed to resolve", "BadRequest_Syntax", "BadRequest_Semantic"} {
		if strings.Contains(msg, bad) {
			return false
		}
	}
	for _, ok := range []string{"E_HTTP", "Bad HTTP request", "HTTP client error", "TLS error", "Partial query failure", "Exceptions", "external data", "externaldata", "E_FAILED_TO_RETRIEVE"} {
		if strings.Contains(msg, ok) {
			return true
		}
	}
	return false
}

// kqlFirstDifference says where two renderings of a result differ.
func kqlFirstDifference(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			return fmt.Sprintf("first difference at line %d (line 1 is the header); want %d lines, got %d\n  want: %s\n  got:  %s", i+1, len(w)-1, len(g)-1, a, b)
		}
	}
	return "no difference"
}

// ---- tests that always run

func TestKQLRuleFilesHaveExpectations(t *testing.T) {
	want := map[string]bool{}
	for _, rule := range kqlRuleFiles(t) {
		p := kqlExpectedPath(rule)
		want[p] = true
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s has no expected result %s (a new rule needs one: run scripts/validate-kql.sh with -update-kql and review it)", rule, p)
		}
	}
	err := filepath.WalkDir(filepath.Join("kql", "testdata", "expected"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !want[path] {
			t.Errorf("%s belongs to no rule", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range kqlRuleFiles(t) {
		for _, sub := range kqlTestValues[rule] {
			if !strings.Contains(read(t, filepath.Join("kql", filepath.FromSlash(rule))), sub[0]) {
				t.Errorf("kqlTestValues: %s does not contain %s", rule, sub[0])
			}
		}
	}
}

func TestKQLFixturesFitTheSchemas(t *testing.T) {
	for _, f := range kqlFixtures {
		rows := kqlTableRows(t, f.table, f.files)
		if len(rows) == 0 {
			t.Errorf("table %s has no fixture rows", f.table)
		}
	}
	if rows := kqlWatchlistRows(t); len(rows) < 10 {
		t.Errorf("the watchlist has %d rows", len(rows))
	}
	// every column a rule names exists in the schema of the table it reads: a typo would otherwise
	// show only in CI.
	known := map[string]bool{}
	for table := range kqlSchemas {
		for _, c := range kqlColumns(table) {
			known[c.Name] = true
		}
	}
	for _, name := range []string{"Timestamp", "DeviceId", "ReportId", "InitiatingProcessSignatureStatus", "InitiatingProcessSignerType", "RawAgentInfo", "LifecycleStatus"} {
		if !known[name] {
			t.Errorf("column %s is not in any schema", name)
		}
	}
}

// kqlSplitVerdictSource returns the text before and after the verdict source block, and the block.
func kqlSplitVerdictSource(t *testing.T, name string) (before, block, after string) {
	t.Helper()
	text := read(t, filepath.Join("kql", filepath.FromSlash(name)))
	i := strings.Index(text, "// VERDICT SOURCE BEGIN\n")
	j := strings.Index(text, "// VERDICT SOURCE END\n")
	if i < 0 || j < i || strings.Count(text, "\n// VERDICT SOURCE BEGIN\n") != 1 || strings.Count(text, "\n// VERDICT SOURCE END\n") != 1 {
		t.Fatalf("%s needs exactly one block between // VERDICT SOURCE BEGIN and // VERDICT SOURCE END", name)
	}
	j += len("// VERDICT SOURCE END\n")
	return text[:i], text[i:j], text[j:]
}

func TestKQLVariantsDifferOnlyInVerdictSource(t *testing.T) {
	rules := map[string]bool{}
	for _, f := range kqlRuleFiles(t) {
		if strings.HasPrefix(f, "verdicts/") {
			base := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(f, ".kql"), ".externaldata"), ".watchlist")
			rules[base] = true
		}
	}
	if len(rules) < 5 {
		t.Fatalf("found %d verdict rules, want at least 5", len(rules))
	}
	for base := range rules {
		ext, wl := base+".externaldata.kql", base+".watchlist.kql"
		eb, eblock, ea := kqlSplitVerdictSource(t, ext)
		wb, wblock, wa := kqlSplitVerdictSource(t, wl)
		if eb != wb || ea != wa {
			t.Errorf("%s and %s differ outside the verdict source block", ext, wl)
		}
		if !strings.Contains(eblock, "let Verdicts = externaldata(") || !strings.Contains(wblock, "let Verdicts = _GetWatchlist(") {
			t.Errorf("%s and %s: the verdict source block must define let Verdicts from externaldata and from _GetWatchlist", ext, wl)
		}
		// both variants define the same table
		for _, col := range []string{"device", "pid", "start", "verdict", "reason", "tag_id", "owner", "agent", "purpose", "mine"} {
			if !strings.Contains(eblock, col+": ") || !strings.Contains(wblock, col+" = ") {
				t.Errorf("%s and %s: the verdict source blocks must both name the lookup.csv column %s", ext, wl, col)
			}
		}
	}
}

func kqlCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Load("../catalog/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestKQLListEveryAgent(t *testing.T) {
	cat := kqlCatalog(t)
	has := func(file, text, want, what string) {
		t.Helper()
		if !strings.Contains(text, want) {
			t.Errorf("%s: missing %s for %s (add it to the EXTEND HERE block, or remove it from catalog/agents.json)", file, want, what)
		}
	}
	agentFiles := []string{"verdicts/agent-not-verified.externaldata.kql", "verdicts/agent-not-verified.watchlist.kql",
		"verdicts/agentsinfo-owners.externaldata.kql", "verdicts/agentsinfo-owners.watchlist.kql"}
	for _, f := range agentFiles {
		text := read(t, filepath.Join("kql", filepath.FromSlash(f)))
		for _, a := range cat.Agents {
			if a.IsRunner() {
				continue // a local model runner has its own rules (runner.go in rulegen) and no permission prompts
			}
			for _, n := range a.ProcessNames {
				has(f, text, `"`+n+`"`, a.Name)
			}
			for _, m := range a.CmdlineMarkers {
				has(f, text, `"`+m+`"`, a.Name)
			}
			if strings.Contains(f, "agent-not-verified") {
				for _, s := range a.Shims {
					if strings.HasSuffix(s, ".cmd") {
						has(f, text, `"`+s+`"`, a.Name)
					}
				}
			}
			// An agent that Defender names in AgentsInfo (catalog defender_name)
			// is joined to its profile; one that Defender does not list is not.
			if strings.Contains(f, "agentsinfo") && a.DefenderName != "" && (len(a.ProcessNames) > 0 || len(a.CmdlineMarkers) > 0) {
				has(f, text, `"`+a.DefenderName+`"`, a.Name)
			}
		}
		for _, i := range cat.Interpreters {
			has(f, text, `"`+i+`"`, "interpreter")
		}
	}
	for _, f := range []string{"untagged-agent.kql", "reconcile-export.kql"} {
		text := read(t, filepath.Join("kql", f))
		for _, i := range cat.Interpreters {
			has(f, text, `"`+i+`"`, "interpreter")
		}
	}
	for _, f := range []string{"foreign-tag.kql", "inventory.kql", "untagged-agent.kql", "launcher-hash-not-published.kql",
		"launcher-unsigned.kql", "revoked-id.kql", "verdicts/inventory-owners.externaldata.kql", "verdicts/inventory-owners.watchlist.kql"} {
		text := read(t, filepath.Join("kql", filepath.FromSlash(f)))
		for _, l := range cat.Launchers {
			has(f, text, `"`+l+`"`, "launcher")
		}
	}
}

func TestKQLEgressRulesListEveryHostBrowserAndEditor(t *testing.T) {
	cat := kqlCatalog(t)
	for _, f := range []string{"verdicts/llm-egress.externaldata.kql", "verdicts/llm-egress.watchlist.kql"} {
		text := read(t, filepath.Join("kql", filepath.FromSlash(f)))
		for _, h := range cat.LLMDomains() {
			prefix, suffix, wild := strings.Cut(h, "*")
			if !wild {
				if !strings.Contains(text, `"`+h+`"`) {
					t.Errorf("%s: model API host %q is missing", f, h)
				}
				continue
			}
			// a * is one or more characters: a prefix, a suffix and a length check
			if suffix == "" || (prefix != "" && !strings.Contains(text, `Host startswith "`+prefix+`"`)) ||
				!strings.Contains(text, `Host endswith "`+suffix+`"`) ||
				!strings.Contains(text, fmt.Sprintf("strlen(Host) > %d)", len(prefix)+len(suffix))) {
				t.Errorf("%s: wildcard host %q needs Host startswith %q (if any), Host endswith %q and strlen(Host) > %d", f, h, prefix, suffix, len(prefix)+len(suffix))
			}
		}
		for _, n := range append(append([]string{}, cat.Browsers...), cat.Editors...) {
			if !strings.Contains(text, `"`+n+`"`) {
				t.Errorf("%s: browser or editor %q is missing", f, n)
			}
		}
	}
}

func TestKQLNRTRulesFollowTheNRTRestrictions(t *testing.T) {
	for rule := range kqlNRT {
		text := read(t, filepath.Join("kql", rule))
		i := strings.Index(text, kqlNRTMarker+"\n")
		if i < 0 {
			t.Errorf("%s has no %q line", rule, kqlNRTMarker)
			continue
		}
		header, query := text[:i], text[i+len(kqlNRTMarker)+1:]
		// Microsoft: one table, supported operators, no join, union or externaldata, no comments.
		// Third parties report that a let with a dynamic literal also fails, so there is no let.
		for _, bad := range []string{"//", "/*", "let ", "join ", "union", "externaldata", "order by", "sort by", "ago(", "now()"} {
			if strings.Contains(query, bad) {
				t.Errorf("%s: the NRT query contains %q", rule, bad)
			}
		}
		tables := 0
		for _, tb := range []string{"DeviceProcessEvents", "DeviceNetworkEvents", "DeviceFileEvents", "DeviceEvents", "AgentsInfo"} {
			tables += strings.Count(query, tb)
		}
		if tables != 1 {
			t.Errorf("%s: the NRT query must read exactly one table, it names %d", rule, tables)
		}
		for _, col := range []string{"Timestamp", "DeviceId", "ReportId"} {
			if !strings.Contains(query, "project "+col) && !strings.Contains(query, ", "+col+",") {
				t.Errorf("%s: the NRT query must return %s", rule, col)
			}
		}
		for _, want := range []string{"NRT", "REPLACE", "HOW TO PASTE", "not tested", "emulator"} {
			if !strings.Contains(strings.ToLower(header), strings.ToLower(want)) {
				t.Errorf("%s: the header does not mention %q", rule, want)
			}
		}
	}
	unsigned := read(t, "kql/launcher-unsigned.kql")
	for _, want := range []string{"NOT code-signed", "DeviceFileCertificateInfo", "ONLY FOR ORGANIZATIONS THAT SIGN"} {
		if !strings.Contains(unsigned, want) {
			t.Errorf("kql/launcher-unsigned.kql: the header must say %q (the project's own releases are not signed, and the publisher cannot be checked here)", want)
		}
	}
	hash := read(t, "kql/launcher-hash-not-published.kql")
	for _, want := range []string{"both hashes", "empty", "wrap", "attach"} {
		if !strings.Contains(hash, want) {
			t.Errorf("kql/launcher-hash-not-published.kql: the header must explain %q", want)
		}
	}
}

// kqlSettleHasRun runs the three ways of finding `agent-tag run` on a command line in the engine
// and pins what it answers (first run 2026-12-04, engine 1.0.9834.19174). The padded
// `has " run "` of the v1 rules is not the bare term `has "run"`: it needs a space on both sides,
// so it misses a run at the end of the line, and it matches any space-delimited run, launch or not
// (`verify run --json`). The claim-shape regex the rules use finds exactly the launch shape: run or
// wrap, which start the agent as their child, then a tag flag.
func kqlSettleHasRun(t *testing.T, c *kustoClient) {
	cases := []struct {
		cmd                 string
		padded, term, claim bool
	}{
		{`agent-tag run --tag agt2_x`, true, true, true},
		{`"C:\Program Files\agent-tag\agent-tag.exe" run --tag=agt_x`, true, true, true},
		{`agent-tag run -- claude --tag x`, true, true, true},
		{`agent-tag rerun --tag agt2_x`, false, false, false},
		{`agent-tag runner --tag agt2_x`, false, false, false},
		{`agent-tag verify --tag agt2_x run`, false, true, false},
		{`agent-tag verify run`, false, true, false},
		{`agent-tag verify run --json`, true, true, false},
		// wrap starts the agent as its child like run does: has " run " misses it, the claim
		// shape of the rules does not
		{`agent-tag wrap --tag agt2_x -- claude`, false, false, true},
		{`agent-tag unwrap --tag agt2_x`, false, false, false},
	}
	var rows []string
	for _, k := range cases {
		rows = append(rows, kqlLiteral("string", k.cmd))
	}
	q := "datatable(Cmd: string) [" + strings.Join(rows, ", ") + "]\n" +
		`| extend Padded = Cmd has " run ", Term = Cmd has "run", Claim = Cmd matches regex @"(^|\s)(run|wrap)\s(.*\s)?-{1,2}tag(\s|=)"`
	res, err := c.query(q)
	if err != nil {
		t.Fatalf("has-run query: %v", err)
	}
	if len(res.Rows) != len(cases) {
		t.Fatalf("has-run query returned %d rows, want %d", len(res.Rows), len(cases))
	}
	asBool := func(v any) string {
		s := kqlCell("bool", v)
		switch s {
		case "1":
			return "true"
		case "0":
			return "false"
		}
		return s
	}
	for i, k := range cases {
		got := [3]string{asBool(res.Rows[i][1]), asBool(res.Rows[i][2]), asBool(res.Rows[i][3])}
		want := [3]string{strconv.FormatBool(k.padded), strconv.FormatBool(k.term), strconv.FormatBool(k.claim)}
		t.Logf("%-62s has \" run \"=%s  has \"run\"=%s  claim regex=%s", k.cmd, got[0], got[1], got[2])
		if got != want {
			t.Errorf("%s: got has \" run \"=%s, has \"run\"=%s, claim regex=%s; want %s, %s, %s", k.cmd, got[0], got[1], got[2], want[0], want[1], want[2])
		}
	}
}

// A padded has " run " matches any space-delimited run, launch or not ('agent-tag verify run
// --json'), and misses a run at the end of the line (kqlSettleHasRun shows it in the engine); it
// cannot tell a launch from another use of the word. The rules use the claim-shape regex.
func TestKQLRulesDoNotUsePaddedHas(t *testing.T) {
	for _, rule := range kqlRuleFiles(t) {
		var code []string
		for _, line := range strings.Split(read(t, filepath.Join("kql", filepath.FromSlash(rule))), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "//") {
				code = append(code, line)
			}
		}
		if regexp.MustCompile(`has(_any)?\s*\(?\s*"\s[^"]*\s"`).MatchString(strings.Join(code, "\n")) {
			t.Errorf("%s uses a Kusto has with a needle padded with spaces; use the claim-shape regex", rule)
		}
	}
}
