// agent-tag dashboard: shared helpers, state and the app shell.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// Shared components for page scripts (all exposed on window.AT; classes live in app.css):
//
//   h(tag, props, ...kids)            build DOM. props: class, text, on<event>, any attribute.
//   icon(name, size)                  16x16 stroke icon. Names: check ring diamond x bang search chevron arrow dot
//                                     info warn pause copy lock inbox offline clock minus.
//   badge(cat, text)                  verdict badge (icon + text). cat is one of the five verdict keys.
//   tone(tone, text, title)           status badge with a shape: good check, warn triangle, bad x, info i,
//                                     other diamond, neutral minus. Never colour alone.
//   pageHead(title, sub, actions)     h1 + subtitle; actions is an optional node or list shown on the right.
//   sectionHeader(title, sub, actions)   h2 row between blocks on a page.
//   statTile({label, value, sub, cat, tone, href, icon, title})
//                                     big number tile (a link when href is set); same look as the verdict tiles.
//                                     Put tiles in <div class="tiles auto"> for a flexible row.
//   meter(value, total, cat, label)   single progress bar. sparkline(values, {cat, width, height, label}) inline trend.
//   kvList(pairs, mono)               <dl class="kv">; pairs = [[key, value, mono?], ...]; empty values are skipped.
//   banner(tone, title, body)         note/alert box. tone: warn (default) bad info good. bad uses role=alert.
//   emptyState(title, text, command, opts)  card with icon, text and an optional copyable command.
//                                     opts: {icon, action: {label, href}}.
//   errorBox(err)                     the load error banner (class error-box; the router removes it).
//   skeleton(kind, n)                 loading placeholder. kind: lines (default), tiles, rows, card.
//   toolbar(...kids)                  filter row: searchBox, chipGroup, button, count, .toolbar-end.
//   filterBar({search, selects, chips, count, views, end, onClear})   the one filter bar of the list pages (see its section); filterSelect(label, select, {view}) and filterChips(label, el) make its parts.
//   filterToggle(foldEls)             {el, setActive(n)}: the "Filters" button of a phone. Put el next to the search box; the
//                                     elements in foldEls stay where they are on wide screens and fold away under 720px.
//   button(label, onClick, {primary, ghost, icon, href, title})   .btn button or link.
//   tabs(label, items, current, onPick)   {el, select(key)}: items = [{key, label}]; arrow keys move.
//   hint(text)                        focusable "i" with a tooltip. tip(el, text) adds a tooltip to any focusable el.
//   toast(text, tone)                 short message at the bottom (tone: bad for errors). Announced to screen readers.
//   copyButton(text, what)            small copy button with feedback.
//
// Utility classes: .muted .small .mono .num .nowrap .clamp .stack .grid (2 col) .grid-auto .card .card-head
// .card-body .table-wrap .dense (on table) .page-head-actions .toolbar-end. Colour tokens: --bg --surface
// --surface-2 --surface-3 --border --border-strong --text --muted --accent and, per verdict, --mine-bg/ink/bar
// (also verified, other, invalid, untagged, neutral). Type scale --fs-xs..--fs-3xl, spacing --sp-1..--sp-10.
// The header pill is driven from the #live button (see the status section below); pages do not touch it.
'use strict';

(() => {
  const REFRESH_MS = 5000;
  const SVG = 'http://www.w3.org/2000/svg';

  // ---------- small DOM helpers ----------

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, v);
    }
    append(el, kids);
    return el;
  }

  function append(el, kids) {
    for (const kid of kids.flat(Infinity)) {
      if (kid == null || kid === false) continue;
      el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
  }

  const ICONS = {
    check: 'M3.5 8.5l3 3 6-7',
    ring: 'M8 3.2a4.8 4.8 0 1 0 0 9.6 4.8 4.8 0 0 0 0-9.6z',
    diamond: 'M8 2.6l5.4 5.4L8 13.4 2.6 8z',
    x: 'M4.3 4.3l7.4 7.4M11.7 4.3l-7.4 7.4',
    bang: 'M8 3.4v5.3M8 11.6v.1',
    search: 'M7 11.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9zM10.4 10.4l3.6 3.6',
    chevron: 'M6 3.5l4.5 4.5L6 12.5',
    arrow: 'M4 6.5L8 10.5l4-4',
    dot: 'M8 6.4v.1',
    minus: 'M3.5 8h9',
    info: 'M8 2.2a5.8 5.8 0 1 0 0 11.6A5.8 5.8 0 0 0 8 2.2zM8 7.3v3.4M8 5v.1',
    warn: 'M8 2.6l6 10.6H2zM8 6.8v3M8 11.4v.1',
    pause: 'M5.5 3.5v9M10.5 3.5v9',
    copy: 'M5.5 5.5h7v8h-7zM3.5 10.5v-8h7',
    lock: 'M4.5 7V5a3.5 3.5 0 0 1 7 0v2M3.5 7h9v6.5h-9z',
    inbox: 'M2.5 9.5l1.7-5.6h7.6l1.7 5.6v3.6h-11zM2.5 9.5h3.2l.8 1.6h3l.8-1.6h3.2',
    offline: 'M2 6.2a8.5 8.5 0 0 1 12 0M4.6 8.8a5 5 0 0 1 6.8 0M8 11.6v.1M2.5 2.5l11 11',
    clock: 'M8 2.2a5.8 5.8 0 1 0 0 11.6A5.8 5.8 0 0 0 8 2.2zM8 4.8V8l2.2 1.5',
    filter: 'M2.5 3.5h11l-4.2 5v4.2l-2.6 1.1V8.5z',
    // navigation and the shell
    overview: 'M2.5 2.5h4.5v5.5h-4.5zM9 2.5h4.5v3h-4.5zM9 7.5h4.5v6h-4.5zM2.5 10h4.5v3.5h-4.5z',
    agents: 'M3.5 5.5h9v7.5h-9zM8 5.5V2.8M8 2.5v.1M6 9h.1M10 9h.1M6.3 11.2h3.4M1.8 8.5v2.5M14.2 8.5v2.5',
    tag: 'M2.5 3.2v4.3l6.3 6.3 5-5-6.3-6.3H3.2zM5.4 5.4v.1',
    pulse: 'M1.8 8.5h2.6l1.6-4.5 3.2 8.5 1.7-4h3.3',
    shield: 'M8 1.9l5.2 2v4c0 3.1-2.3 5.3-5.2 6.2-2.9-.9-5.2-3.1-5.2-6.2v-4zM5.7 8.1l1.6 1.6 3-3.3',
    gateway: 'M2.5 5.2h10.5M10.3 2.5l2.7 2.7-2.7 2.7M13.5 10.8H3M5.7 8.1L3 10.8l2.7 2.7',
    keyboard: 'M1.8 4.2h12.4v7.6H1.8zM4.4 6.8h.1M6.8 6.8h.1M9.2 6.8h.1M11.6 6.8h.1M5 9.4h6',
    back: 'M12.5 8h-9M7 4.5L3.5 8 7 11.5',
    forward: 'M3.5 8h9M9 4.5L12.5 8 9 11.5',
    file: 'M4 1.9h5l3 3v9.2H4zM9 1.9v3h3',
    user: 'M8 7.8a2.6 2.6 0 1 0 0-5.2 2.6 2.6 0 0 0 0 5.2zM3 13.6c.6-2.4 2.6-3.8 5-3.8s4.4 1.4 5 3.8',
    ban: 'M8 2.2a5.8 5.8 0 1 0 0 11.6A5.8 5.8 0 0 0 8 2.2zM3.9 3.9l8.2 8.2',
    tree: 'M3.5 2.5v9h4M3.5 6.5h4M9.5 5h4.5v3H9.5zM9.5 10h4.5v3H9.5z',
    terminal: 'M2 3h12v10H2zM4.5 6l2 2-2 2M8 10.2h3.5',
    // the fleet: a globe; hosts: two stacked servers; changes: a clock that turns back
    fleet: 'M8 2.2a5.8 5.8 0 1 0 0 11.6A5.8 5.8 0 0 0 8 2.2zM2.4 8h11.2M8 2.2c1.6 1.6 2.4 3.5 2.4 5.8S9.6 12.2 8 13.8M8 2.2C6.4 3.8 5.6 5.7 5.6 8s.8 4.2 2.4 5.8',
    hosts: 'M2.5 2.5h11v4.5h-11zM2.5 9h11v4.5h-11zM5 4.75h.01M5 11.25h.01M8 4.75h3M8 11.25h3',
    changes: 'M3 8a5 5 0 1 0 1.5-3.6M2.8 2.2v2.6h2.6M8 5.2V8l2 1.3',
    // approvals: a clipboard with a check
    approval: 'M5.8 2.5h4.4v2H5.8zM4 3.7h8v9.8H4zM6 8.8l1.4 1.4L10.2 7',
  };

  function icon(name, size = 14) {
    const svg = document.createElementNS(SVG, 'svg');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('width', size);
    svg.setAttribute('height', size);
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    const p = document.createElementNS(SVG, 'path');
    p.setAttribute('d', ICONS[name] || ICONS.dot);
    p.setAttribute('fill', 'none');
    p.setAttribute('stroke', 'currentColor');
    p.setAttribute('stroke-width', name === 'bang' ? 2.2 : 1.8);
    p.setAttribute('stroke-linecap', 'round');
    p.setAttribute('stroke-linejoin', 'round');
    svg.append(p);
    return svg;
  }

  // ---------- verdicts ----------

  // The five kinds of agent, worst first. "Verified" in the reconciler
  // includes the agents that are mine; the dashboard splits them.
  const CATS = [
    { key: 'claim-invalid', label: 'Claim invalid', icon: 'x', help: 'Claims a tag it has no right to' },
    { key: 'untagged', label: 'Untagged', icon: 'bang', help: 'A known agent that runs with no tag' },
    { key: 'other-owner', label: 'Other owner', icon: 'diamond', help: 'A valid tag of another trusted owner' },
    { key: 'verified', label: 'Verified', icon: 'ring', help: 'A valid tag of a key you trust' },
    { key: 'mine', label: 'Mine', icon: 'check', help: 'A valid tag of your own key' },
  ];
  const CAT = Object.fromEntries(CATS.map((c, i) => [c.key, { ...c, rank: i }]));

  function catOf(row) {
    if (row.verdict === 'verified') return row.mine ? 'mine' : 'verified';
    return row.verdict in CAT ? row.verdict : 'untagged';
  }

  function badge(cat, text) {
    const c = CAT[cat];
    return h('span', { class: 'badge', 'data-cat': cat, title: c.help }, icon(c.icon, 13), text || c.label);
  }

  // ---------- enforcement ----------

  // An agent whose tag no longer holds while it runs carries `enforce`: why, and what 'agent-tag
  // watch --enforce' did about it. [tone, word, sentence] per outcome; no outcome means no watch
  // has acted.
  const ENFORCE_STATE = {
    reported: ['warn', 'reported', 'Report mode: it was logged and alerted on, and left running.'],
    terminated: ['bad', 'stopped', 'It and the processes it started exited after the request to exit.'],
    killed: ['bad', 'killed', 'It and the processes it started were ended; those that ignored the request to exit were killed after the grace period.'],
    denied: ['bad', 'not permitted', 'agent-tag may not end it: it runs as another account. Run agent-tag as root or administrator.'],
    failed: ['bad', 'still running', 'Processes of it still ran after they were killed.'],
    gone: ['', 'gone first', 'It exited before it was signalled.'],
    skipped: ['warn', 'skipped', 'The agent-tag process that enforces runs inside it, so it was not stopped.'],
  };
  // ---------- reasons ----------

  // The words for a reason code (internal/ui/reasons.go, written into reasons.js): a short title for a chip, a
  // cell or a row, and a sentence for a detail panel. The code is for a tooltip (reasonEl) and for a <code> in
  // a detail panel (reasonCode); a screen does not ask a person to know it. A code that is not in the table
  // reads as plain words, never as the code: "device-not-listed" is "Device not listed".
  const REASON_ROWS = window.ATReasons || {};

  function reasonHumanize(code) {
    const s = String(code).replace(/[-_]+/g, ' ').replace(/:\s*/g, ': ').trim();
    return s.charAt(0).toUpperCase() + s.slice(1);
  }

  function reasonRow(code) {
    if (!code) return null;
    if (REASON_ROWS[code]) return REASON_ROWS[code];
    if (code.startsWith('ssf:')) return REASON_ROWS.ssf || null;
    if (code.startsWith('config:')) return REASON_ROWS.config || null;
    if (code.startsWith('binding-mismatch')) return ['Does not match its tag', 'The tag is bound to something this process does not match.'];
    return null;
  }

  function reasonTitle(code) {
    if (!code) return '';
    if (/\s/.test(code)) return code; // a sentence (the cause of a refused launch), not a code
    if (code.startsWith('ssf:')) return 'Shared Signals: ' + reasonHumanize(code.slice(4)).toLowerCase();
    const r = reasonRow(code);
    return r ? r[0] : reasonHumanize(code);
  }

  function reasonText(code) {
    const r = reasonRow(code);
    return r ? r[1] : '';
  }

  // reasonEl: the title of a reason as text, with the code in the tooltip.
  function reasonEl(code, cls) {
    return h('span', { class: cls || 'reason', title: code, text: reasonTitle(code) });
  }

  // reasonCode: the code itself, for the detail of a row. Always a <code>.
  function reasonCode(code) {
    return h('code', { class: 'reason-code', text: code });
  }

  // The same for a finding code (a badge or a row title): AT.findingTitle, AT.findingText.
  const FINDING_ROWS = window.ATFindings || {};
  const findingTitle = (code) => (FINDING_ROWS[code] ? FINDING_ROWS[code][0] : code ? reasonHumanize(code) : '');
  const findingText = (code) => (FINDING_ROWS[code] ? FINDING_ROWS[code][1] : '');

  function enforceWhy(reason) {
    if (!reason) return 'Not valid';
    // The verdict word, not the gateway's "No tag": an agent that the policy puts in scope for being untagged.
    if (reason === 'untagged') return 'Untagged';
    return reasonTitle(reason);
  }

  // enforceInfo describes the enforcement state of an agent row for a badge: null when its tag holds.
  // state is the word on the badge, label the whole phrase for summaries and the overview.
  function enforceInfo(a) {
    const e = a && a.enforce;
    if (!e) return null;
    const st = ENFORCE_STATE[e.outcome];
    const why = enforceWhy(e.reason);
    if (!st) {
      return { tone: 'warn', state: 'not enforced', label: why + ' · not enforced', why, reason: e.reason, outcome: '',
        text: 'The tag no longer holds while this agent runs, and no "agent-tag watch --enforce" has acted on it. Run watch with --enforce=stop, or set enforce: stop in the machine policy, to end such agents.', detail: e.detail || '' };
    }
    return { tone: st[0], state: st[1], label: why + ' · ' + st[1], why, reason: e.reason, outcome: e.outcome, text: st[2], detail: e.detail || '', action: e.action, time: e.time };
  }

  const TONE_ICON = { good: 'check', warn: 'bang', bad: 'x', info: 'info', other: 'diamond', neutral: 'minus' };

  function tone(tone, text, title) {
    return h('span', { class: 'badge', 'data-tone': tone, title }, icon(TONE_ICON[tone] || 'dot', 13), text);
  }

  // scopeView draws the tool scope a tag signs: one row per matcher, what it allows and what it denies. It is the
  // owner's text from the signed tag; it reaches the page as text only.
  const SCOPE_ORDER = ['tools', 'classes', 'commands', 'paths', 'mcp_servers', 'mcp_tools', 'hosts', 'args'];
  function scopeView(s) {
    if (!s || typeof s !== 'object') return null;
    const fmt = (e) => (typeof e === 'string' ? e : e.pointer + ' = ' + e.glob);
    const rows = [];
    for (const k of SCOPE_ORDER) {
      const l = s[k];
      if (!l) continue;
      const parts = [];
      if (l.allow && l.allow.length) parts.push(h('span', { class: 'scope-allow' }, h('b', { text: 'allow' }), ' ', l.allow.map(fmt).join(', ')));
      if (l.deny && l.deny.length) parts.push(h('span', { class: 'scope-deny' }, h('b', { text: 'deny' }), ' ', l.deny.map(fmt).join(', ')));
      if (parts.length) rows.push(h('li', {}, h('code', { class: 'scope-name', text: k }), h('div', { class: 'scope-vals' }, parts)));
    }
    if (s.outside_workspace === false) rows.push(h('li', {}, h('code', { class: 'scope-name', text: 'outside_workspace' }), h('div', { class: 'scope-vals' }, h('span', { class: 'scope-deny' }, h('b', { text: 'deny' }), ' paths outside the workspace'))));
    if (s.strict) rows.push(h('li', {}, h('code', { class: 'scope-name', text: 'strict' }), h('div', { class: 'scope-vals' }, h('span', { class: 'scope-deny' }, h('b', { text: 'refuse' }), ' a command that cannot be read'))));
    return rows.length ? h('ul', { class: 'scope' }, rows) : null;
  }

  // ---------- formatting ----------

  const dayFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' });
  const clockFmt = window.ATTime.clockFmt;

  // The time helpers have no DOM and are tested under node: see timefmt.js.
  const { net, parse, unset, span, ahead, agoRaw, ago, asOfText } = window.ATTime;
  net.onChange = (offline) => document.documentElement.toggleAttribute('data-offline', offline);
  const setOffline = window.ATTime.setOffline;

  // subAgo is the small relative-time line under a time in a table cell; one that is ahead of the clock is
  // marked (the words say it, the colour only adds to them).
  function subAgo(iso) {
    return h('div', { class: 'cell-sub' + (ahead(iso) ? ' ahead' : ''), text: ago(iso) });
  }

  // gatewayAhead tells whether a gateway log has requests dated ahead of this clock: the server counted them
  // when it read the log, and the page checks that the newest still is ahead now. Null when not.
  function gatewayAhead(g) {
    const ms = g && g.ahead ? ahead(g.last) : 0;
    return ms ? { requests: g.ahead.requests, ms } : null;
  }

  // clock shows the time of day, with the date when it is not today.
  function clock(iso) {
    const t = parse(iso);
    if (!t) return unset(iso) ? '' : iso;
    const today = new Date();
    return t.toDateString() === today.toDateString() ? clockFmt.format(t) : dayFmt.format(t) + ', ' + clockFmt.format(t);
  }

  function timeEl(iso, text) {
    const t = parse(iso);
    if (!t) return h('span', { text: unset(iso) ? '' : iso });
    const skew = ahead(iso);
    // A time ahead of this clock carries both clocks in its tooltip.
    const title = window.ATTime.full(t) + (skew ? '. This clock says ' + window.ATTime.local(new Date()) + ': the time is ' + span(skew) + ' ahead.' : '');
    return h('time', { datetime: iso, title, text: text || clock(iso), 'data-ahead': skew ? '1' : null });
  }

  // zoned puts the time zone on hover on an element that shows an absolute time without a <time> of its own
  // (a label on a chart's axis, a day name): the same text a <time> gets. A moment that cannot be read is left alone.
  function zoned(el, when) {
    const t = typeof when === 'number' ? new Date(when) : parse(when);
    if (t) el.title = window.ATTime.full(t);
    return el;
  }

  function shortId(id) {
    if (!id) return '';
    return id.length > 26 ? id.slice(0, 13) + '…' + id.slice(-6) : id;
  }

  function bytes(n) {
    if (!n) return '0 B';
    const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n : n.toFixed(n < 10 ? 1 : 0)) + ' ' + u[i];
  }

  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many || one + 's'); }

  function basename(p) { return (p || '').split(/[\\/]/).pop(); }

  // ---------- data ----------

  class HTTPError extends Error {
    constructor(status, message) { super(message); this.status = status; }
  }

  async function api(path) {
    let res;
    try {
      res = await fetch(path, { headers: { Accept: 'application/json' }, cache: 'no-cache', credentials: 'same-origin' });
    } catch (e) {
      throw new HTTPError(0, 'Cannot reach the dashboard. Is agent-tag dashboard still running?');
    }
    if (res.status === 401) {
      throw new HTTPError(401, 'The access token is missing or no longer valid. Open the URL that agent-tag dashboard printed again.');
    }
    let body = null;
    try { body = await res.json(); } catch (e) { /* not JSON */ }
    if (!res.ok) throw new HTTPError(res.status, (body && body.error) || res.statusText);
    return body;
  }

  // ---------- application state ----------

  const root = document.getElementById('main');
  const app = {
    meta: null,
    frameworks: null,
    live: true,
    timer: null,
    view: null,
    sig: '',
    expanded: new Set(),
    filters: { agents: { q: '', cat: '', sort: 'verdict', dir: 'asc' }, report: { q: '', cat: '', sort: 'verdict', dir: 'asc' },
      tags: { q: '', status: '' }, launches: { q: '', event: '' }, gateway: { q: '', decision: '', deny: '' } },
  };

  // route reads the hash: #/<page>[/<argument>][?<filters>]. #/agent/<launch id> is the activity timeline of a
  // launch (the page of a running agent is #/agent?k=...).
  const ALIASES = { log: 'launches', 'launch-log': 'launches', pending: 'approvals', reconcile: 'report', activity: 'agent', 'activity-timeline': 'agent', gw: 'gateway' };
  function route() {
    const hash = location.hash.replace(/^#\/?/, '');
    const [path, query] = hash.split('?');
    const [seg, rest] = path.split('/');
    let arg = rest || '';
    try { arg = decodeURIComponent(arg); } catch (e) { arg = ''; }
    // Older and plainer names of the pages stay good as addresses: #/log and #/launch-log are the Launch log, #/pending the
    // Approvals, #/reconcile the Reconcile report, #/activity the Activity timeline of a launch (#/activity/<launch id>).
    let name = AT.routes[ALIASES[seg] || seg] ? ALIASES[seg] || seg : 'overview';
    if (name === 'agent' && arg) name = 'timeline';
    return { name, arg, params: new URLSearchParams(query || '') };
  }

  // ---------- shared pieces ----------

  function pageHead(title, sub, actions) {
    const head = h('div', { class: 'page-head' }, h('h1', { tabindex: '-1', text: title }),
      actions ? h('div', { class: 'page-head-actions' }, actions) : null, h('p', { class: 'page-sub', text: sub || '' }));
    return { el: head, sub: head.querySelector('.page-sub') };
  }

  function sectionHeader(title, sub, actions) {
    return h('div', { class: 'section-head' }, h('h2', { text: title }), sub ? h('p', { text: sub }) : null, actions || null);
  }

  // noticeIcon is the drawn glyph at the start of a notice: ! for a warning, x for an error, i, or a check.
  const NOTICE_ICON = { warn: 'bang', bad: 'x', info: 'info', good: 'check' };
  function noticeIcon(tone) {
    return h('span', { class: 'notice-icon', 'aria-hidden': 'true' }, icon(NOTICE_ICON[tone] || 'bang', 14));
  }

  // banner: tone is warn (default), bad, info or good. body is text or nodes.
  function banner(tone, title, body) {
    const kind = tone === 'warn' ? '' : ' ' + tone;
    return h('div', { class: 'notice' + kind, role: tone === 'bad' ? 'alert' : 'note' }, noticeIcon(tone),
      title ? h('strong', { text: title }) : null, body ? h('p', {}, body) : null);
  }

  function errorBox(err) {
    return h('div', { class: 'notice bad error-box', role: 'alert' }, noticeIcon('bad'), h('strong', { text: 'Cannot load this page. ' }), err.message);
  }

  function emptyState(title, text, command, opts) {
    const o = opts || {};
    return h('div', { class: 'card empty' },
      h('span', { class: 'empty-icon' }, icon(o.icon || 'inbox', 20)),
      h('h2', { text: title }), h('p', { text }),
      command ? cmdBlock(command, 'the command') : null,
      o.action ? button(o.action.label, null, { primary: true, href: o.action.href }) : null);
  }

  function skeleton(kind, n) {
    const count = n || (kind === 'tiles' ? 5 : kind === 'rows' ? 5 : 3);
    const wrap = h('div', { class: 'skel-ph', 'aria-hidden': 'true' });
    if (kind === 'tiles') {
      wrap.className = 'tiles skel-ph';
      for (let i = 0; i < count; i++) wrap.append(h('span', { class: 'skel skel-tile' }));
    } else if (kind === 'rows') {
      wrap.className = 'card skel-ph';
      for (let i = 0; i < count; i++) wrap.append(h('span', { class: 'skel skel-row' }));
    } else if (kind === 'card') {
      wrap.className = 'card skel-wrap skel-ph';
      wrap.append(h('span', { class: 'skel skel-line short' }), h('span', { class: 'skel skel-line' }), h('span', { class: 'skel skel-line mid' }));
    } else {
      for (let i = 0; i < count; i++) wrap.append(h('span', { class: 'skel skel-line' + (i === count - 1 ? ' short' : '') }));
    }
    return wrap;
  }

  function notes(list, bad) {
    if (!list || !list.length) return null;
    return h('div', { class: 'notice' + (bad ? ' bad' : ''), role: 'note' }, noticeIcon(bad ? 'bad' : 'warn'),
      h('strong', { text: plural(list.length, 'note') + ' on this verification' }),
      h('ul', {}, list.slice(0, 8).map((n) => h('li', { text: n })),
        list.length > 8 ? h('li', { text: '… and ' + (list.length - 8) + ' more' }) : null));
  }

  function copyButton(text, what) {
    const b = h('button', { type: 'button', class: 'copy', 'aria-label': 'Copy ' + what, text: 'Copy' });
    b.addEventListener('click', async () => {
      let ok = true;
      try { await navigator.clipboard.writeText(text); } catch (e) { ok = false; }
      b.textContent = ok ? 'Copied' : 'Press Ctrl+C';
      if (ok) b.setAttribute('data-done', ''); else b.removeAttribute('data-done');
      toast(ok ? 'Copied ' + what : 'Could not copy. Select the text and press Ctrl+C.', ok ? '' : 'bad');
      setTimeout(() => { b.textContent = 'Copy'; b.removeAttribute('data-done'); }, 1600);
    });
    return b;
  }

  // cmdBlock: a command that wraps, with its copy button (the .cmd component of app.css).
  function cmdBlock(text, what) {
    return h('div', { class: 'cmd' }, h('pre', { text }), copyButton(text, what));
  }

  function button(label, onClick, opts) {
    const o = opts || {};
    const cls = 'btn' + (o.primary ? ' btn-primary' : '') + (o.ghost ? ' btn-ghost' : '');
    const kids = [o.icon ? icon(o.icon, 14) : null, label];
    if (o.href) return h('a', { class: cls, href: o.href, title: o.title }, kids);
    const b = h('button', { type: 'button', class: cls, title: o.title }, kids);
    if (onClick) b.addEventListener('click', onClick);
    return b;
  }

  function toolbar(...kids) { return h('div', { class: 'toolbar' }, kids); }

  // ---------- density ----------

  // The log pages (Gateway, Launch log, Hosts) hold many rows: comfortable is the roomy default, compact fits
  // about half as many rows again on a screen. The choice is the person's, so it is kept in this browser and is
  // one setting for every page (the root element's data-density, which the CSS reads).
  const DENSITY_KEY = 'agent-tag.density';
  function density() {
    try { return localStorage.getItem(DENSITY_KEY) === 'compact' ? 'compact' : 'comfortable'; } catch (e) { return 'comfortable'; }
  }
  document.documentElement.dataset.density = density();

  // densityToggle: two buttons, comfortable and compact, one pressed. Put it in a toolbar.
  function densityToggle() {
    const mk = (key, label) => h('button', { type: 'button', class: 'chip density-btn', 'data-density': key, 'aria-pressed': 'false', text: label });
    const btns = [mk('comfortable', 'Comfortable'), mk('compact', 'Compact')];
    const el = h('div', { class: 'density', role: 'group', 'aria-label': 'Row density' }, btns);
    const sync = () => { const d = document.documentElement.dataset.density; for (const b of btns) b.setAttribute('aria-pressed', String(b.dataset.density === d)); };
    for (const b of btns) {
      b.addEventListener('click', () => {
        document.documentElement.dataset.density = b.dataset.density;
        try { localStorage.setItem(DENSITY_KEY, b.dataset.density); } catch (e) { /* the choice lasts until the page is closed */ }
        sync();
      });
    }
    sync();
    return el;
  }

  // filterToggle: under 720px the filter controls take more room than the results. The caller keeps its
  // layout and passes the elements that may fold (chips, selects, group and sort controls); the search box
  // and the result count stay out of the list, so they are always visible. The CSS (filters.css) hides a
  // folded element on a narrow screen and shows the button; on a wide screen the button is hidden and
  // nothing folds. setActive(n) shows how many filters are on, so a closed panel still tells.
  function filterToggle(fold) {
    const els = fold.filter(Boolean);
    const ids = els.map((el) => {
      if (!el.id) el.id = 'fold-' + Math.random().toString(36).slice(2, 8);
      el.classList.add('f-fold');
      return el.id;
    });
    const n = h('span', { class: 'f-n', 'aria-hidden': 'true' });
    const b = h('button', { type: 'button', class: 'btn f-toggle', 'aria-expanded': 'false', 'aria-controls': ids.join(' ') },
      icon('filter', 14), h('span', { text: 'Filters' }), n);
    let active = 0;
    function set(open) {
      b.setAttribute('aria-expanded', String(open));
      for (const el of els) el.classList.toggle('f-open', open);
    }
    b.addEventListener('click', () => set(b.getAttribute('aria-expanded') !== 'true'));
    for (const el of els) {
      el.addEventListener('keydown', (e) => {
        if (e.key !== 'Escape' || b.getAttribute('aria-expanded') !== 'true' || !b.offsetParent) return;
        set(false);
        b.focus();
      });
    }
    return {
      el: b,
      setActive(count) {
        if (count === active && n.textContent !== '') return;
        active = count;
        n.textContent = count ? String(count) : '';
        n.hidden = !count;
        b.setAttribute('aria-label', count ? 'Filters, ' + count + ' on' : 'Filters');
      },
    };
  }

  // ---------- the filter bar ----------

  // One component for the list pages (Agents, Tags, Launch log, Hosts, Gateway): the same rows in the same
  // places, so a person who has used one has used them all.
  //
  //   search     the search box (searchBox(), or the agents' own)         row 1, first
  //   selects    filterSelect()s: one for each dimension with many values  row 1, label above in sentence case
  //   chips      filterChips()s: a dimension of up to six values, counts   row 2
  //   count      the result count (p.count), left of the footer           row 3
  //   views      filterSelect(..., {view: true}): Group by, Sort by         row 3, right
  //   end        more controls of the footer: the density toggle            row 3, right
  //   onClear    what "Clear filters" does; the button shows while setActive(n) has n > 0
  //
  // A phone folds the selects, chips and views behind one "Filters" button (filterToggle). Returns
  // {el, setActive(n), clear} where clear is the "Clear filters" button (hidden while no filter is on).
  function filterSelect(label, sel, o) {
    if (!sel.id) sel.id = 'fs-' + Math.random().toString(36).slice(2, 8);
    const opt = o || {};
    return h('div', { class: 'f-sel' + (opt.view ? ' f-view' : '') + (opt.phoneOnly ? ' f-phone' : ''), 'data-f': opt.key || null },
      h('label', { for: sel.id, text: label }), sel);
  }

  // filterChips puts a chip group (chipGroup().el or one of a page's own) under a small label.
  function filterChips(label, el, ...more) {
    return h('div', { class: 'f-chips' }, h('span', { class: 'f-chips-l', text: label }), el, more);
  }

  function filterBar(o) {
    const selects = (o.selects || []).filter(Boolean);
    const chips = (o.chips || []).filter(Boolean);
    const views = (o.views || []).filter(Boolean);
    const toggle = filterToggle([...selects, ...chips, ...views]);
    const clear = h('button', { type: 'button', class: 'btn f-clear', hidden: true, text: 'Clear filters' });
    if (o.onClear) clear.addEventListener('click', o.onClear);
    const rows = [h('div', { class: 'fbar-row fbar-main' }, o.search, toggle.el, selects)];
    if (chips.length) rows.push(h('div', { class: 'fbar-row fbar-chips' }, chips));
    rows.push(h('div', { class: 'fbar-row fbar-foot' }, h('div', { class: 'fbar-sum' }, o.count, clear), h('div', { class: 'fbar-end' }, views, o.end || [])));
    return {
      el: h('div', { class: 'fbar' }, rows),
      clear,
      toggle,
      setActive(n) {
        toggle.setActive(n);
        clear.hidden = !n;
      },
    };
  }

  function statTile(o) {
    const kids = [h('div', { class: 'tile-n', text: o.value }),
      h('div', { class: 'tile-l' }, o.icon ? icon(o.icon, 14) : null, o.label),
      o.sub ? h('div', { class: 'tile-sub', text: o.sub }) : null];
    // A tile that counts nothing is quiet: its number is muted, so the tiles with something in them stand out.
    const attrs = { class: 'tile' + (Number(o.value) === 0 ? ' is-zero' : ''), 'data-cat': o.cat || null, title: o.title };
    return o.href ? h('a', { ...attrs, href: o.href }, kids) : h('div', attrs, kids);
  }

  function meter(value, total, cat, label) {
    const m = h('span', { class: 'meter', role: 'meter', 'aria-valuemin': 0, 'aria-valuemax': total, 'aria-valuenow': value,
      'aria-label': label || null, 'data-cat': cat || null }, h('span', {}));
    m.firstChild.style.width = (total ? Math.min(100, Math.max(value ? 2 : 0, (100 * value) / total)) : 0) + '%';
    return m;
  }

  function sparkline(values, o) {
    const opt = o || {};
    const w = opt.width || 80, ht = opt.height || 22;
    const svg = document.createElementNS(SVG, 'svg');
    svg.setAttribute('class', 'spark');
    svg.setAttribute('viewBox', '0 0 ' + w + ' ' + ht);
    svg.setAttribute('width', w);
    svg.setAttribute('height', ht);
    if (opt.cat) svg.setAttribute('data-cat', opt.cat);
    if (opt.label) { svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', opt.label); } else svg.setAttribute('aria-hidden', 'true');
    if (!values || values.length < 2) return svg;
    const max = Math.max(...values), min = Math.min(...values), span = max - min || 1;
    const pts = values.map((v, i) => [(i * (w - 2)) / (values.length - 1) + 1, ht - 2 - ((v - min) / span) * (ht - 4)]);
    const line = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join('');
    const area = document.createElementNS(SVG, 'path');
    area.setAttribute('class', 'area');
    area.setAttribute('d', line + 'L' + (w - 1) + ' ' + ht + 'L1 ' + ht + 'z');
    const stroke = document.createElementNS(SVG, 'path');
    stroke.setAttribute('d', line);
    svg.append(area, stroke);
    return svg;
  }

  function kvList(pairs, mono) {
    const kids = [];
    for (const [k, v, m] of pairs) {
      if (v == null || v === '' || v === false) continue;
      kids.push(h('dt', { text: k }), h('dd', { class: m || mono ? 'mono' : null }, v));
    }
    return h('dl', { class: 'kv' }, kids);
  }

  function tip(el, text) {
    el.setAttribute('data-tip', text);
    if (!el.matches('a, button, input, select, textarea, [tabindex]')) el.setAttribute('tabindex', '0');
    return el;
  }

  function hint(text) {
    const el = h('span', { class: 'hint', role: 'img', 'aria-label': text }, icon('info', 14));
    return tip(el, text);
  }

  function tabs(label, items, current, onPick) {
    const list = h('div', { class: 'tabs', role: 'tablist', 'aria-label': label });
    const btns = items.map((it) => {
      const b = h('button', { type: 'button', class: 'tab', role: 'tab', id: 'tab-' + it.key, 'data-key': it.key }, it.label);
      b.addEventListener('click', () => onPick(it.key));
      return b;
    });
    function select(key) {
      for (const b of btns) {
        const on = b.dataset.key === key;
        b.setAttribute('aria-selected', String(on));
        b.tabIndex = on ? 0 : -1;
      }
    }
    list.addEventListener('keydown', (e) => {
      const i = btns.indexOf(document.activeElement);
      if (i < 0 || !['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(e.key)) return;
      e.preventDefault();
      const j = e.key === 'Home' ? 0 : e.key === 'End' ? btns.length - 1 : (i + (e.key === 'ArrowRight' ? 1 : -1) + btns.length) % btns.length;
      btns[j].focus();
      onPick(btns[j].dataset.key);
    });
    btns.forEach((b) => list.append(b));
    select(current);
    return { el: list, select };
  }

  // The live region exists from the start, so the first toast is read out too.
  const toastHost = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' });
  document.body.append(toastHost);
  function toast(text, tone) {
    const t = h('div', { class: 'toast', 'data-tone': tone || null }, icon(tone === 'bad' ? 'x' : 'check', 14), text);
    toastHost.append(t);
    setTimeout(() => t.remove(), 2600);
    return t;
  }

  function searchBox(label, placeholder, value, onInput) {
    const id = 'q-' + Math.random().toString(36).slice(2, 8);
    const input = h('input', { id, type: 'search', placeholder, value, autocomplete: 'off', spellcheck: 'false' });
    input.addEventListener('input', () => onInput(input.value));
    return h('div', { class: 'search' }, h('label', { for: id, class: 'sr-only', text: label }), icon('search', 16), input);
  }

  function chipGroup(label, items, current, onPick) {
    const group = h('div', { class: 'chips', role: 'group', 'aria-label': label });
    const buttons = [];
    for (const it of items) {
      const b = h('button', { type: 'button', class: 'chip', 'aria-pressed': String(it.key === current) }, it.label, ' ', h('span', { class: 'n', text: '' }));
      b.addEventListener('click', () => onPick(it.key));
      b._key = it.key;
      buttons.push(b);
      group.append(b);
    }
    return {
      el: group,
      update(counts, cur) {
        for (const b of buttons) {
          b.setAttribute('aria-pressed', String(b._key === cur));
          b.querySelector('.n').textContent = counts[b._key] ?? 0;
        }
      },
    };
  }

  // sortHeader makes a column header that sorts when pressed.
  function sortHeader(col, label, st, onSort) {
    const th = h('th', { scope: 'col', 'data-col': col });
    const b = h('button', { type: 'button', class: 'sort' }, label, icon('arrow', 8));
    b.addEventListener('click', () => onSort(col));
    th.append(b);
    th._update = () => {
      if (st.sort === col) th.setAttribute('aria-sort', st.dir === 'asc' ? 'ascending' : 'descending');
      else th.removeAttribute('aria-sort');
      const arrow = b.querySelector('svg');
      arrow.style.transform = st.sort === col && st.dir === 'asc' ? 'rotate(180deg)' : '';
    };
    th._update();
    return th;
  }

  function compare(a, b) {
    if (typeof a === 'number' && typeof b === 'number') return a - b;
    return String(a ?? '').localeCompare(String(b ?? ''), undefined, { numeric: true, sensitivity: 'base' });
  }

  function td(label, kids, cls) {
    return h('td', { 'data-label': label, class: cls || null }, h('div', { class: 'cv' }, kids));
  }

  // ---------- app shell: connection pill and navigation ----------
  // main.js drives the #live button (data-state ok|error, aria-pressed, label text, title on every
  // successful refresh). This code reads those and renders the pill: the state in words, a dot whose
  // shape also changes, and how fresh the data is, ticking once a second.

  (() => {
    const pill = document.getElementById('live');
    const label = document.getElementById('live-label');
    const fresh = document.getElementById('live-fresh');
    const announce = document.getElementById('announce');
    if (!pill || !label || !fresh) return;
    let lastOk = 0;
    let view = '';

    function asOfAt(ms) { return 'as of ' + clockFmt.format(new Date(ms)); }

    function age(s) {
      if (s < 2) return 'just now';
      if (s < 60) return s + 's ago';
      if (s < 3600) return Math.floor(s / 60) + 'm ago';
      return Math.floor(s / 3600) + 'h ago';
    }

    function render() {
      const err = pill.dataset.state === 'error';
      const paused = pill.getAttribute('aria-pressed') === 'false';
      let next = 'live';
      if (err) next = 'error';
      else if (!lastOk) next = 'connecting';
      else if (paused) next = 'paused';
      else if (Date.now() - lastOk > (app.refreshMs || REFRESH_MS) * 3 + 2000) next = 'stale';
      let word = { live: 'Live', paused: 'Paused', stale: 'Live', connecting: 'Connecting', error: 'Offline' }[next];
      if (err && /signed out/i.test(label.textContent)) word = 'Signed out';
      let note = '';
      if (next === 'error') note = word === 'Signed out' ? ': open the printed URL again' : (lastOk ? ' · ' + asOfAt(lastOk) : ': retrying');
      else if (next !== 'connecting') note = ' · ' + age(Math.round((Date.now() - lastOk) / 1000));
      if (label.textContent !== word) label.textContent = word;
      if (fresh.textContent !== note) fresh.textContent = note;
      if (pill.dataset.view !== next) pill.dataset.view = next;
      if (next !== view) {
        // An error is announced by its own alert box; clearing the region lets "Live" be read again on recovery.
        if (view && announce) announce.textContent = next === 'error' ? '' : word + (next === 'stale' ? ', data is stale' : '');
        view = next;
      }
    }

    // main.js sets the title on every successful refresh: that is the freshness signal.
    new MutationObserver((records) => {
      if (records.some((r) => r.attributeName === 'title')) lastOk = Date.now();
      render();
    }).observe(pill, { attributes: true, attributeFilter: ['data-state', 'aria-pressed', 'title'] });
    setInterval(() => { if (!document.hidden) render(); }, 1000);
    render();
  })();

  // The shell's icons come from the one icon set above, so the HTML carries names, not path data.
  (() => {
    for (const a of document.querySelectorAll('.nav a[data-icon]')) a.prepend(h('span', { class: 'nav-icon', 'aria-hidden': 'true' }, icon(a.dataset.icon, 16)));
    const put = (sel, name, size) => { const el = document.querySelector(sel); if (el) el.append(icon(name, size)); };
    put('.find-icon', 'search', 15);
    put('.keys-icon', 'keyboard', 16);
    put('.rail-lock-icon', 'lock', 13);
    // Apple keyboards say Command, the others Control.
    const mac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '');
    const kbd = document.getElementById('find-kbd');
    if (kbd && mac) kbd.textContent = '⌘K';
  })();

  // navCount sets the small count next to a page in the navigation. tone: warn or bad draws it as an alert.
  function navCount(route, n, tone, label) {
    const el = document.getElementById('nav-n-' + route);
    if (!el) return;
    const text = n ? String(n) : '';
    if (el.textContent !== text) el.textContent = text;
    if ((el.dataset.tone || '') !== (tone || '')) { if (tone) el.dataset.tone = tone; else delete el.dataset.tone; }
    const a = el.closest('a');
    if (a) {
      const name = a.querySelector('.nav-label').textContent;
      a.setAttribute('aria-label', n && label ? name + ', ' + label : name);
    }
  }

  (() => {
    const nav = document.getElementById('nav');
    if (!nav) return;
    function more() {
      const left = nav.scrollLeft > 4;
      const right = nav.scrollLeft + nav.clientWidth < nav.scrollWidth - 4;
      const v = left && right ? 'both' : left ? 'left' : right ? 'right' : '';
      if (v) nav.dataset.more = v; else delete nav.dataset.more;
    }
    function reveal() {
      const cur = nav.querySelector('[aria-current="page"]');
      if (!cur || nav.scrollWidth <= nav.clientWidth) return;
      const quiet = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      nav.scrollTo({ left: cur.offsetLeft - (nav.clientWidth - cur.offsetWidth) / 2, behavior: quiet ? 'auto' : 'smooth' });
    }
    nav.addEventListener('scroll', more, { passive: true });
    window.addEventListener('resize', () => { more(); reveal(); });
    new MutationObserver(() => { reveal(); more(); }).observe(nav, { attributes: true, attributeFilter: ['aria-current'], subtree: true });
    more();
  })();

  // Escape hides a tooltip that is showing (it comes back when the pointer or the focus moves on).
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') document.documentElement.classList.add('tips-off'); });
  for (const ev of ['mousemove', 'focusin']) document.addEventListener(ev, () => document.documentElement.classList.remove('tips-off'), { passive: true });

  window.AT = {
    routes: {},
    REFRESH_MS,
    h,
    append,
    icon,
    CATS,
    CAT,
    catOf,
    badge,
    tone,
    scopeView,
    enforceInfo,
    parse,
    unset,
    ahead,
    span,
    net,
    setOffline,
    asOfText,
    subAgo,
    gatewayAhead,
    ago,
    agoRaw,
    clock,
    timeEl,
    zoned,
    densityToggle,
    shortId,
    bytes,
    plural,
    basename,
    api,
    HTTPError,
    root,
    app,
    route,
    pageHead,
    errorBox,
    emptyState,
    notes,
    copyButton,
    cmdBlock,
    searchBox,
    chipGroup,
    sortHeader,
    compare,
    td,
    clockFmt,
    sectionHeader,
    banner,
    skeleton,
    button,
    toolbar,
    filterToggle,
    filterSelect,
    filterChips,
    filterBar,
    statTile,
    meter,
    sparkline,
    kvList,
    tip,
    hint,
    tabs,
    toast,
    navCount,
    noticeIcon,
    reasonTitle,
    reasonText,
    reasonEl,
    reasonCode,
    findingTitle,
    findingText,
    pageKeys: [],
  };
})();
