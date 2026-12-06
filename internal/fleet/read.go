package fleet

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// Kinds of file Sniff tells apart.
const (
	KindReconcile  = "reconcile"
	KindGatewayLog = "gateway-log"
)

// Sniff tells which kind of file data is: KindReconcile for a JSON document
// with a "processes" or "counts" member, KindGatewayLog for JSON lines with a
// "decision" member, "" for anything else.
func Sniff(data []byte) string {
	b := bytes.TrimSpace(data)
	if len(b) == 0 || b[0] != '{' {
		return ""
	}
	first := b
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		first = b[:i]
	}
	var probe struct {
		Decision string `json:"decision"`
	}
	if json.Unmarshal(first, &probe) == nil && probe.Decision != "" {
		return KindGatewayLog
	}
	var doc struct {
		Processes json.RawMessage `json:"processes"`
		Counts    json.RawMessage `json:"counts"`
	}
	if json.Unmarshal(b, &doc) == nil && (doc.Processes != nil || doc.Counts != nil) {
		return KindReconcile
	}
	return ""
}

// ReadReconcile decodes a reconcile.json (or 'scan --json', or snapshot)
// document.
func ReadReconcile(name string, data []byte) (*reconcile.Report, error) {
	var rep reconcile.Report
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&rep); err != nil {
		return nil, fmt.Errorf("%s: not a reconcile report: %w", name, err)
	}
	if rep.V != reconcile.SchemaVersion {
		return nil, fmt.Errorf("%s: not a reconcile report (v is %d, want %d)", name, rep.V, reconcile.SchemaVersion)
	}
	return &rep, nil
}

// ReadGatewayLog decodes the JSON lines of a gateway log. Lines that do not
// parse are returned as problems, so one torn line does not lose the log.
func ReadGatewayLog(name string, data []byte) ([]gateway.LogRecord, []string) {
	var recs []gateway.LogRecord
	var problems []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		if chain.IsCheckpoint(b) {
			continue // a checkpoint describes the log, not a request
		}
		var rec gateway.LogRecord
		if err := json.Unmarshal(b, &rec); err != nil || rec.Decision == "" {
			if len(problems) < 20 {
				problems = append(problems, fmt.Sprintf("%s line %d: not a gateway log record", name, line))
			}
			continue
		}
		recs = append(recs, rec)
	}
	if err := sc.Err(); err != nil {
		problems = append(problems, fmt.Sprintf("%s: %v", name, err))
	}
	return recs, problems
}

// sniffFast is Sniff for the files of a fleet directory, which are many: a
// gateway log is told by its first line, and anything that mentions the
// members of a reconcile report is tried as one (reading it checks the rest).
func sniffFast(data []byte) string {
	b := bytes.TrimLeft(data, " \t\r\n\xef\xbb\xbf")
	if len(b) == 0 || b[0] != '{' {
		return ""
	}
	if i := bytes.IndexByte(b, '\n'); i > 0 && i < len(b)-1 && bytes.Contains(b[:i], []byte(`"decision"`)) {
		return Sniff(b)
	}
	if bytes.Contains(b, []byte(`"processes"`)) || bytes.Contains(b, []byte(`"counts"`)) {
		return KindReconcile
	}
	return Sniff(b)
}
