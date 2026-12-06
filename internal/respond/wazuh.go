package respond

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// maxMessage is the longest active response message read: an alert of any size Wazuh sends fits.
const maxMessage = 1 << 20

// Message is the JSON message Wazuh's execd writes to the standard input of an active response script
// (one line): {"version":1,"origin":{...},"command":"add","parameters":{"extra_args":[...],"alert":{...}}}.
type Message struct {
	Command    string `json:"command"`
	Parameters struct {
		ExtraArgs []string `json:"extra_args"`
		Alert     struct {
			Rule struct {
				ID string `json:"id"`
			} `json:"rule"`
			Data map[string]any `json:"data"`
		} `json:"alert"`
	} `json:"parameters"`
}

// ReadMessage reads the first line of r as a Wazuh active response message.
func ReadMessage(r io.Reader) (*Message, error) {
	line, err := bufio.NewReaderSize(io.LimitReader(r, maxMessage), 64<<10).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if strings.TrimSpace(line) == "" {
		return nil, errors.New("no message on standard input (Wazuh sends one JSON line)")
	}
	var m Message
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		return nil, fmt.Errorf("the message is not JSON: %w", err)
	}
	return &m, nil
}

// Request returns what the alert of the message says about an agent process. Wazuh's JSON decoder keeps
// every member of the event under data, as text.
func (m *Message) Request() (Request, error) {
	d := m.Parameters.Alert.Data
	get := func(k string) string {
		switch v := d[k].(type) {
		case string:
			return v
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		case bool:
			return strconv.FormatBool(v)
		}
		return ""
	}
	req := Request{
		Event: get("event"), Host: get("host"), Verdict: get("verdict"), ExePath: get("exe_path"),
		ExeSHA256: strings.ToLower(get("exe_sha256")), TagID: get("tag_id"), Rule: m.Parameters.Alert.Rule.ID,
	}
	if s := get("agent_pid"); s != "" {
		pid, err := strconv.Atoi(s)
		if err != nil {
			return req, fmt.Errorf("agent_pid %q is not a number", s)
		}
		req.PID = pid
	}
	if s := get("agent_start"); s != "" {
		t, err := telemetry.ParseTime(s)
		if err != nil {
			return req, fmt.Errorf("agent_start %q is not a time: %v", s, err)
		}
		req.Start = t
	}
	return req, nil
}

// Real returns the system of this machine.
func Real(cat *catalog.Catalog) (System, error) {
	host, err := os.Hostname()
	if err != nil {
		return System{}, err
	}
	return System{
		Host:      host,
		Self:      []int{os.Getpid(), os.Getppid()},
		Inspect:   proc.Inspect,
		Hash:      proc.FileSHA256,
		Alive:     proc.Alive,
		Terminate: terminate,
		Catalog:   cat,
		Sleep:     time.Sleep,
	}, nil
}

// LogLine returns the line an active response writes to the active-responses.log of the Wazuh agent:
// the date, the script and the result as JSON, which Wazuh's own decoder (ar_log_json) reads.
func LogLine(now time.Time, res Result) string {
	b, _ := json.Marshal(res)
	return now.Format("2006/01/02 15:04:05") + " active-response/bin/agent-tag-ar: " + string(b)
}
