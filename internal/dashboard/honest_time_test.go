package dashboard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The relative times of the pages (web/timefmt.js, no DOM) are tested under node: a zero time is no time, a time
// ahead of the clock says so, and a page whose server is gone says "as of" the last answer. CI has node; elsewhere
// the test is skipped, and the browser run in the pull request covers it.

const timeHarness = `
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const ctx = { window: {}, console, Intl, Date };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), ctx);
const T = ctx.window.ATTime;
const NOW = Date.UTC(2026, 11, 6, 10, 0, 0);
const at = (ms) => new Date(NOW + ms).toISOString();
const MIN = 60000, HOUR = 3600000;

// Go's zero time and the epoch are no time at all: nothing to say, never "739955d ago".
for (const zero of ['0001-01-01T00:00:00Z', '1970-01-01T00:00:00Z', '', null, undefined]) {
  assert.strictEqual(T.parse(zero), null, 'parse(' + zero + ')');
  assert.strictEqual(T.ago(zero, NOW), '', 'ago(' + zero + ')');
  assert.strictEqual(T.unset(zero), true, 'unset(' + zero + ')');
}
assert.strictEqual(T.unset('not a time'), false, 'text that is no time is shown as it is, not hidden');
assert.strictEqual(T.parse('not a time'), null);

// Ordinary times keep their short form.
assert.strictEqual(T.ago(at(-2 * MIN), NOW), '2m ago');
assert.strictEqual(T.ago(at(-3 * HOUR), NOW), '3h ago');
assert.strictEqual(T.ago(at(-2000), NOW), 'just now');
assert.strictEqual(T.ago(at(30 * 1000), NOW), 'just now', 'a little skew between machines is not news');
assert.strictEqual(T.ago(at(5 * MIN), NOW), 'just now', 'five minutes ahead is still inside the tolerance');

// A time ahead of the clock: "clock ahead", with how far.
assert.strictEqual(T.ago(at(7 * HOUR), NOW), 'clock ahead (7 h)');
assert.strictEqual(T.ago(at(7 * HOUR + 20 * MIN), NOW), 'clock ahead (7 h)');
assert.strictEqual(T.ago(at(40 * MIN), NOW), 'clock ahead (40 min)');
assert.strictEqual(T.ago(at(3 * 86400000), NOW), 'clock ahead (3 d)');
assert.strictEqual(T.ahead(at(7 * HOUR), NOW), 7 * HOUR);
assert.strictEqual(T.ahead(at(-HOUR), NOW), 0);
assert.strictEqual(T.span(90 * 1000), '2 min');
// Expiry is expected to be in the future: the plain distance keeps "in".
assert.strictEqual(T.agoRaw(at(3 * 86400000), NOW), 'in 3d');
assert.strictEqual(T.agoRaw(at(-86400000), NOW), '1d ago');

// Offline: every relative time says "as of" the last answer, and is counted to it, not to the wall clock.
let dim = null;
T.net.onChange = (v) => { dim = v; };
const lastAnswer = NOW - 90 * 1000;
T.setOffline(true, lastAnswer);
assert.strictEqual(dim, true);
const asOf = T.asOfText();
assert.match(asOf, /^as of \d\d:\d\d:\d\d/, asOf);
assert.strictEqual(T.ago(at(-90 * 1000)), asOf, 'scanned at the last answer: as of it, not "just now"');
assert.strictEqual(T.ago(at(-10 * MIN - 90 * 1000)), '10m ago, ' + asOf, 'ten minutes before the last answer');
assert.ok(/^clock ahead \(\d+ h\), as of /.test(T.ago(new Date(lastAnswer + 7 * HOUR).toISOString())), 'a time ahead keeps its warning offline');
assert.strictEqual(T.ago(at(-5 * MIN), NOW), '5m ago, ' + asOf, 'a caller that gives its own now still gets the mark');
assert.strictEqual(T.ago('0001-01-01T00:00:00Z'), '', 'a missing time stays missing');
T.setOffline(false);
assert.strictEqual(dim, false);
assert.strictEqual(T.net.offline, false);
assert.strictEqual(T.ago(at(-2 * MIN), NOW), '2m ago', 'back online: no mark');

// Every absolute time says its time zone on hover: the local time with the zone's name, the zone, and the same
// moment in UTC, which is what the logs hold.
const nine = new Date(Date.UTC(2026, 11, 6, 9, 0, 0));
assert.strictEqual(T.utcText(nine), '2026-12-06 09:00:00 UTC');
assert.strictEqual(T.utcText('2026-12-06T09:00:00.123456Z'), '2026-12-06 09:00:00 UTC', 'to the second');
assert.strictEqual(T.utcText('0001-01-01T00:00:00Z'), '', 'a zero time has no text');
assert.strictEqual(T.full('0001-01-01T00:00:00Z'), '');
assert.strictEqual(T.full('not a time'), '');
const zone = T.zoneName();
assert.ok(zone.length > 0, 'a zone name');
const full = T.full(nine);
assert.ok(full.endsWith(' · ' + zone + ' · 2026-12-06 09:00:00 UTC'), full);
assert.ok(T.full(nine.toISOString()) === full, 'an ISO string and a Date give the same text');
assert.ok(T.zoneShort(nine).length > 0, 'a short zone name');
if (zone === 'Europe/Prague') {
  assert.match(T.local(nine), /10:00:00/, T.local(nine));
  assert.match(T.local(nine), /CET|GMT\+1/, T.local(nine));
  assert.match(T.zoneShort(nine), /^(CET|GMT\+1)$/);
}
console.log('ok');
`

func TestTimeHelpersRunUnderNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is not installed: the time helpers cannot be tested")
		}
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "harness.js")
	if err := os.WriteFile(harness, []byte(timeHarness), 0o600); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "timefmt.js")
	if err := os.WriteFile(src, []byte(webFiles(t)["timefmt.js"]), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), node, harness, src)
	cmd.Env = append(os.Environ(), "TZ=Europe/Prague")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "ok") {
		t.Errorf("unexpected output %q", out)
	}
}
