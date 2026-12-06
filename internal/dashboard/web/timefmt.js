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

  // Absolute times and their time zone. A time on a page is in this browser's zone, and the rows say how long ago
  // it was; what the page does not say is which zone that clock is in. Every absolute time therefore carries it on
  // hover: the local time with the zone's name ("CET"), then the same moment in UTC, which is what the logs hold.
  const zoneFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'long' });

  // utcText writes a moment in UTC to the second: 2026-12-06 09:00:00 UTC.
  function utcText(when) {
    const t = when instanceof Date ? when : parse(when);
    return t ? t.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : '';
  }

  // zoneName is this browser's time zone: the IANA name (Europe/Prague), or "local time" where it cannot tell.
  function zoneName() {
    try { return new Intl.DateTimeFormat().resolvedOptions().timeZone || 'local time'; } catch (e) { return 'local time'; }
  }

  // zoneShort is the zone's short name now (CET, or GMT+1 where the browser has no short name).
  function zoneShort(when) {
    const t = when instanceof Date ? when : new Date();
    const part = zoneFmt.formatToParts(t).find((p) => p.type === 'timeZoneName');
    return part ? part.value : '';
  }

  // local writes a moment with its zone's short name: Dec 6, 2026, 10:00:00 AM CET.
  function local(when) {
    const t = when instanceof Date ? when : parse(when);
    return t ? zoneFmt.format(t) : '';
  }

  // note says in which zone the times of a text are: for a line that has a clock in it ("written 10:33 PM").
  function note() { return 'Times are in ' + zoneName() + ' (' + zoneShort() + ').'; }

  // full is the hover text of an absolute time: local with the zone, then UTC.
  function full(when) {
    const t = when instanceof Date ? when : parse(when);
    return t ? local(t) + ' · ' + zoneName() + ' · ' + utcText(t) : '';
  }

  window.ATTime = { SKEW_MS, clockFmt, net, setOffline, asOfText, parse, unset, span, ahead, agoRaw, ago, utcText, zoneName, zoneShort, local, full, note };
})();
