// agent-tag dashboard: relative times that tell the truth.
// No DOM and no dependencies, so that it is tested under node (internal/dashboard/honest_time_test.go).
//
// A time is not always what it looks like: Go writes a field that was never set as 0001-01-01, a gateway
// whose clock runs ahead writes requests in the future, and a page whose server is gone still holds the
// last answer. These helpers say so instead of printing "739955d ago", "in 7h" or "just now".
'use strict';

(() => {
  const clockFmt = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });

  // SKEW_MS is how far ahead of this clock a time may be before it is called ahead; some skew between two
  // machines is normal. The server uses the same number (dashboard.ClockTolerance).
  const SKEW_MS = 5 * 60 * 1000;

  // net is what the page knows of its connection: after the server went away, offline is true and asOf is
  // the time of the last good answer. Every relative time then says "as of" that time instead of passing
  // for fresh. onChange (set by core.js) is called when the state changes, to dim the page.
  const net = { offline: false, asOf: 0, onChange: null };

  function setOffline(on, asOf) {
    net.offline = !!on;
    net.asOf = on ? asOf || Date.now() : 0;
    if (net.onChange) net.onChange(net.offline);
  }

  function asOfText() { return 'as of ' + clockFmt.format(new Date(net.asOf)); }

  // A time at or before the Unix epoch is no time: Go writes its zero value as 0001-01-01, and a field
  // that was never set must read as missing, never as a date 739,955 days ago.
  function parse(iso) {
    const t = iso ? new Date(iso) : null;
    return t && !isNaN(t) && t.getTime() > 0 ? t : null;
  }

  // unset is true for an empty time or a zero one (but not for text that is no time at all).
  function unset(iso) {
    if (!iso) return true;
    const t = new Date(iso);
    return !isNaN(t) && t.getTime() <= 0;
  }

  // span says how long ms is, roughly: 7 h, 40 min, 3 d.
  function span(ms) {
    ms = Math.abs(ms);
    if (ms >= 2 * 86400000) return Math.round(ms / 86400000) + ' d';
    if (ms >= 3600000) return Math.round(ms / 3600000) + ' h';
    return Math.max(1, Math.round(ms / 60000)) + ' min';
  }

  // ahead is how far a time is ahead of the clock (ms), or 0 when it is not, beyond the tolerance.
  function ahead(iso, now = Date.now()) {
    const t = parse(iso);
    return t && t - now > SKEW_MS ? t - now : 0;
  }

  // agoRaw is the plain distance to now, in the future too ("in 3d"): for expiry, where the future is
  // expected. With quiet, a time within the tolerance ahead reads as just now.
  function agoRaw(iso, now = Date.now(), quiet = false) {
    const t = parse(iso);
    if (!t) return '';
    if (quiet && t - now > 0 && t - now <= SKEW_MS) return 'just now';
    let s = Math.round((now - t) / 1000);
    const future = s < 0;
    s = Math.abs(s);
    const units = [[86400, 'd'], [3600, 'h'], [60, 'm']];
    let out = s + 's';
    for (const [n, u] of units) {
      if (s >= n) { out = Math.floor(s / n) + u; break; }
    }
    if (s < 5) return 'just now';
    return future ? 'in ' + out : out + ' ago';
  }

  // ago is the relative time of something that happened: "5m ago". A missing time is empty. A time more
  // than the tolerance in the future says "clock ahead (7 h)", because an event cannot be in the future.
  // While the server is unreachable the time is counted to the last good answer and says "as of" it.
  function ago(iso, now) {
    const t = parse(iso);
    if (!t) return '';
    const ref = now === undefined ? (net.offline ? net.asOf : Date.now()) : now;
    const skew = ahead(iso, ref);
    let out = skew ? 'clock ahead (' + span(skew) + ')' : agoRaw(iso, ref, true);
    if (net.offline) out = out === 'just now' ? asOfText() : out + ', ' + asOfText();
    return out;
  }

  window.ATTime = { SKEW_MS, clockFmt, net, setOffline, asOfText, parse, unset, span, ahead, agoRaw, ago };
})();
