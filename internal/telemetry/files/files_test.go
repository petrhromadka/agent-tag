package files

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func read(t *testing.T, name string, rd Reader) []Event {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Event
	if err := rd(f, func(e Event) error {
		out = append(out, e)
		return nil
	}); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return out
}

func brief(es []Event) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Op+" "+e.Device+" "+e.Path)
	}
	return out
}

func check(t *testing.T, got []Event, want []string) {
	t.Helper()
	if g := brief(got); strings.Join(g, "\n") != strings.Join(want, "\n") {
		t.Errorf("events:\n got %q\nwant %q", g, want)
	}
}

func TestReadSysmonFileCreate(t *testing.T) {
	es := read(t, "sysmon-file.xml", ReadSysmon)
	check(t, es, []string{
		`write build-1.example.com C:\Users\builder\proj\.claude\settings.json`,
		`write build-1.example.com C:\Users\builder\proj\.claude\settings.json`,
		`write build-1.example.com C:\Users\builder\AppData\Local\Temp\x.tmp`,
	})
	e := es[0]
	if e.PID != 4100 || e.EntityID != "{e9a10000-0000-0000-0000-000000001004}" || e.Image != `C:\Program Files\nodejs\node.exe` || e.User != `EXAMPLE\builder` {
		t.Errorf("the process of the first event: %+v", e)
	}
	if !e.Time.Equal(time.Date(2026, 12, 6, 9, 0, 21, 512000000, time.UTC)) {
		t.Errorf("time %s", e.Time)
	}
	if es[2].User != "" {
		t.Errorf("a '-' user is read as %q", es[2].User)
	}
	if es[1].Source != SourceSysmon {
		t.Errorf("source %q", es[1].Source)
	}
}

func TestReadDefenderFileEvents(t *testing.T) {
	es := read(t, "defender-file.csv", ReadDefender)
	check(t, es, []string{
		`write build-1.example.com C:\Users\builder\proj\.claude\settings.json`,
		`write build-1.example.com C:\Users\builder\proj\.vscode\tasks.json`,
		`read build-1.example.com C:\Users\builder\.ssh\id_ed25519`,
	})
	e := es[0]
	if e.PID != 4100 || e.Start.IsZero() || e.Image != `C:\Program Files\nodejs\node.exe` || e.User != `EXAMPLE\builder` || e.DeviceID != "dev1" {
		t.Errorf("the process of the first event: %+v", e)
	}
	if es[1].Image != `C:\Program Files\nodejs\node.exe` {
		t.Errorf("an image given as folder and name: %q", es[1].Image)
	}
}

func TestReadOSQueryFileEvents(t *testing.T) {
	es := read(t, "osquery-file.json", ReadOSQuery)
	check(t, es, []string{
		"write  /home/dev/work/app/.claude/settings.json",
		"read  /home/dev/.ssh/id_ed25519",
		"write  /home/dev/work/app/.mcp.json", // a rename names the new file in dest_path
	})
	if es[0].PID != 4102 || es[0].Image != "/usr/bin/node" || es[0].Time.Unix() != 1796547621 {
		t.Errorf("first event: %+v", es[0])
	}
	log := read(t, "osquery-file.log", ReadOSQuery)
	check(t, log, []string{
		"write dev-laptop.example.com /home/dev/work/app/.claude/settings.json",
		"read dev-laptop.example.com /home/dev/.aws/credentials",
	})
	if log[0].DeviceID != "dev-laptop" {
		t.Errorf("host identifier %q", log[0].DeviceID)
	}
}

func TestReadESLoggerEvents(t *testing.T) {
	es := read(t, "eslogger.jsonl", ReadESLogger)
	check(t, es, []string{
		"read  /Users/dev/.ssh/id_ed25519",                 // FREAD only
		"write  /Users/dev/work/app/.claude/settings.json", // FREAD|FWRITE
		"write  /Users/dev/work/app/.vscode/tasks.json",    // a create in a directory
		"write  /Users/dev/work/app/.mcp.json",             // a write event
	})
	if es[0].PID != 4102 || es[0].Image != "/usr/local/bin/node" || es[0].Start.IsZero() {
		t.Errorf("first event: %+v", es[0])
	}
	if es[3].Start.Unix() != 1796547620 {
		t.Errorf("a numeric start_time: %v", es[3].Start)
	}
}

func TestReadEventsStrict(t *testing.T) {
	good := `{"op":"read","time":"2026-12-06T09:00:00Z","device":"d","pid":1,"path":"/home/u/.netrc"}` + "\n"
	var n int
	if err := ReadEvents(strings.NewReader(good), func(e Event) error { n++; return nil }); err != nil || n != 1 {
		t.Fatalf("a good line: %d events, %v", n, err)
	}
	for name, bad := range map[string]string{
		"unknown member": `{"op":"read","time":"2026-12-06T09:00:00Z","pid":1,"path":"/x","extra":1}`,
		"bad op":         `{"op":"delete","time":"2026-12-06T09:00:00Z","pid":1,"path":"/x"}`,
		"no path":        `{"op":"read","time":"2026-12-06T09:00:00Z","pid":1}`,
		"no time":        `{"op":"read","pid":1,"path":"/x"}`,
	} {
		if err := ReadEvents(strings.NewReader(bad+"\n"), func(Event) error { return nil }); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadersRefuseWhatTheyCannotRead(t *testing.T) {
	for name, c := range map[string]struct {
		rd Reader
		in string
	}{
		"sysmon event 11 without a process": {ReadSysmon, `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>11</EventID><TimeCreated SystemTime="2026-12-06T09:00:00Z"/><Computer>h</Computer></System><EventData><Data Name="UtcTime">2026-12-06 09:00:00.000</Data><Data Name="TargetFilename">C:\x</Data></EventData></Event>`},
		"osquery that is not osquery":       {ReadOSQuery, `[{"a":1}]`},
		"eslogger without a process":        {ReadESLogger, `{"time":"2026-12-06T09:00:00Z","event":{"open":{"file":{"path":"/x"}}},"process":{}}`},
	} {
		if err := c.rd(strings.NewReader(c.in), func(Event) error { return nil }); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
