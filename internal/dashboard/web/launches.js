// agent-tag dashboard: Launch log page.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// The log is a list of records. This page joins the start and stop record of a launch (same
// launch_id) into one session row, shows refused launches with their reason, and keeps the
// records of 'agent-tag watch' (agent-start, agent-change, agent-stop) apart behind a toggle.
'use strict';

(() => {
  const AT = window.AT;
  const { h, icon, catOf, CAT, tone, parse, ago, shortId, plural, basename, api, root, app, route, pageHead, searchBox, chipGroup, copyButton, clockFmt } = AT;

  // ---------- exported helpers (used by the overview page) ----------

  const EVENT_TONE = { start: 'info', stop: '', refused: 'bad', attach: 'other', 'agent-start': 'good', 'agent-change': 'warn', 'agent-stop': '', enforced: 'bad' };

  function eventBadge(ev) { return tone(EVENT_TONE[ev] || '', ev); }

  function launchTitle(r) {
    const who = r.agent || r.catalog_agent || basename(r.exe_path) || basename((r.command || '').split(' ')[0]) || 'agent';
    return who + (r.owner ? ' · ' + r.owner : '');
  }

  function launchSub(r) {
    return [r.tag_id ? shortId(r.tag_id) : '', r.launch && r.launch !== 'run' ? r.launch : '', r.reason ? AT.reasonTitle(r.reason) : '', r.verdict ? (CAT[r.verdict] ? CAT[r.verdict].label : r.verdict) : ''].filter(Boolean).join(' · ') || r.command || '';
  }

  // ---------- time and number formatting ----------

  const MIN = 60e3, HOUR = 3600e3, DAY = 86400e3;
  const STEPS = [200, 1000, 5000];
  const NEW_MS = 45e3; // how long a new record keeps its marker
  const STALE_MS = DAY; // a launch without a stop record this old is no longer called running

  const dayLabelFmt = new Intl.DateTimeFormat(undefined, { weekday: 'short', month: 'short', day: 'numeric' });
  const dayLongFmt = new Intl.DateTimeFormat(undefined, { weekday: 'long', month: 'long', day: 'numeric', year: 'numeric' });
  const msFmt = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3 });
  const bucketFmt = new Intl.DateTimeFormat(undefined, { weekday: 'short', hour: '2-digit', minute: '2-digit' });
  const SVG_NS = 'http://www.w3.org/2000/svg';

  function ms(iso) { const t = parse(iso); return t ? t.getTime() : 0; }

  function utcText(iso) { return iso ? iso.replace('T', ' ').replace(/(\.\d{1,3})\d*Z$/, '$1 UTC').replace(/Z$/, ' UTC') : ''; }

  // clockEl shows the local time of day; the title has the full local time and the UTC time.
  function clockEl(iso, fmt) {
    const t = parse(iso);
    if (!t) return h('span', { text: iso || '' });
    return h('time', { datetime: iso, title: window.ATTime.full(t), text: (fmt || clockFmt).format(t) });
  }

  function dur(n) {
    if (n < 0) n = 0;
    if (n < 1000) return n < 100 ? '<0.1 s' : (n / 1000).toFixed(1) + ' s';
    const s = Math.round(n / 1000);
    if (s < 60) return s + ' s';
    const m = Math.floor(s / 60);
    if (m < 60) return m + 'm ' + String(s % 60).padStart(2, '0') + 's';
    const hr = Math.floor(m / 60);
    if (hr < 24) return hr + 'h ' + String(m % 60).padStart(2, '0') + 'm';
    return Math.floor(hr / 24) + 'd ' + (hr % 24) + 'h';
  }

  const EXIT_NOTE = { 0: 'success', 1: 'general error', 2: 'misuse or usage error', 126: 'not executable', 127: 'command not found', 130: 'interrupted (SIGINT)', 137: 'killed (SIGKILL)', 143: 'terminated (SIGTERM)' };

  function exitText(code) { return 'exit ' + code + (EXIT_NOTE[code] ? ' (' + EXIT_NOTE[code] + ')' : ''); }

  function agentName(r) { return r.agent || r.catalog_agent || basename(r.exe_path) || basename((r.command || '').split(' ')[0]) || ''; }

  function userText(u) {
    if (!u) return '';
    const name = u.upn || u.name;
    return name ? name + (u.id ? ' (id ' + u.id + ')' : '') : u.id || '';
  }

  // ---------- joining records into items ----------

  // buildItems turns the records (newest first) into items: one per launch (start and stop
  // joined), one per refused, attach or watch record. Items are ordered newest first by the
  // time of their first record.
  function buildItems(records) {
    const byId = new Map();
    const items = [];
    for (const r of records) {
      const isRun = r.event === 'start' || r.event === 'stop';
      let it = isRun && r.launch_id ? byId.get(r.launch_id) : null;
      if (!it) {
        it = { kind: r.event === 'refused' ? 'refused' : r.event === 'config-findings' ? 'config' : r.event === 'enforced' ? 'enforced' : r.event === 'attach' ? 'attach' : r.event.startsWith('agent-') ? 'watch' : r.event.startsWith('ssf-') ? 'ssf' : isRun ? 'session' : 'other', start: null, stop: null, rec: r };
        items.push(it);
        if (isRun && r.launch_id) byId.set(r.launch_id, it);
      }
      if (r.event === 'stop') it.stop = it.stop || r;
      else if (r.event === 'start') it.start = it.start || r;
    }
    for (const it of items) {
      const r = it.start || it.stop || it.rec;
      it.rec = r;
      it.m = it.start && it.stop ? Object.assign({}, it.stop, it.start) : r; // merged view for details
      it.t = ms(r.time);
      if (it.kind === 'session') {
        it.status = !it.stop ? 'running' : it.stop.exit_code === 0 ? 'ok' : it.stop.exit_code == null ? 'ended' : 'failed';
        it.key = r.launch_id ? 'L:' + r.launch_id : 'S:' + r.event + r.time + (r.child_pid || '');
        it.sig = (it.start ? it.start.time : '') + '|' + (it.stop ? it.stop.time : '');
      } else {
        it.status = it.kind === 'refused' ? 'refused' : it.kind === 'attach' ? 'attach' : it.kind === 'enforced' ? 'enforced' : it.kind === 'ssf' ? 'ssf' : '';
        it.key = 'R:' + r.event + '|' + r.time + '|' + (r.agent_pid || r.launcher_pid || r.child_pid || '') + '|' + (r.launch_id || r.tag_id || '');
        it.sig = r.time;
      }
      it.agent = agentName(it.m);
      it.owner = it.m.owner || '';
      it.tag = it.m.tag_id || '';
    }
    const known = new Map();
    for (const it of items) if (it.tag && it.agent && !known.has(it.tag)) known.set(it.tag, it);
    for (const it of items) {
      const k = it.tag && !it.agent ? known.get(it.tag) : null;
      if (k) { it.agent = k.agent; it.owner = it.owner || k.owner; }
    }
    items.sort((a, b) => b.t - a.t);
    return items;
  }

  function haystack(it) {
    if (!it._hay) {
      const parts = [];
      for (const r of [it.start, it.stop, it.rec]) {
        if (!r) continue;
        parts.push(r.event, r.agent, r.catalog_agent, r.owner, r.tag_id, r.kind, r.launch, r.launch_id, r.launcher_pid, r.child_pid, r.agent_pid, r.command, r.reason, r.detail,
          r.verdict, r.action, r.outcome, r.host, r.exe_path, r.exe_sha256, r.script_path, r.gateway, r.session_id, r.exit_code != null ? 'exit ' + r.exit_code : '', userText(r.user));
      }
      it._hay = parts.filter((p) => p != null && p !== '').join(' ').toLowerCase();
    }
    return it._hay;
  }

  // ---------- status of an item ----------

  const WATCH_LABEL = { 'agent-start': 'Appeared', 'agent-change': 'Changed', 'agent-stop': 'Gone' };

  // What enforcement did about an agent whose tag no longer holds: label, tone and icon of the badge, and a sentence.
  const ENFORCED = {
    reported: { label: 'Reported', tone: 'warn', ic: 'bang', text: 'Report mode: the agent was logged and alerted on, and left running.' },
    terminated: { label: 'Stopped', tone: 'bad', ic: 'x', text: 'The agent and the processes it started exited after the request to exit (SIGTERM).' },
    killed: { label: 'Killed', tone: 'bad', ic: 'x', text: 'The agent and the processes it started were ended; those that did not exit within the grace period were killed.' },
    denied: { label: 'Not permitted', tone: 'bad', ic: 'x', text: 'The account that runs agent-tag may not end this agent, which runs as another account. Run it as root or administrator.' },
    failed: { label: 'Still running', tone: 'bad', ic: 'x', text: 'Processes of the agent still ran after they were killed.' },
    gone: { label: 'Gone first', tone: '', ic: 'ring', text: 'The agent exited before it was signalled.' },
    skipped: { label: 'Skipped', tone: 'warn', ic: 'bang', text: 'This agent-tag process runs inside the agent, so it was not stopped.' },
  };

  // A received Shared Signals event that stopped (or flagged) an agent has the enforced reason "ssf:<event>"; its detail
  // says "SSF: <event> from <issuer>".
  function ssfReason(reason) { return typeof reason === 'string' && reason.startsWith('ssf:'); }

  // ssfDescribe is the row of a Shared Signals record: an event that was received or one that was sent.
  const SSF_TONE = { accepted: ['good', 'check'], delivered: ['good', 'check'], written: ['good', 'check'], acknowledged: ['good', 'check'], queued: ['info', 'ring'], ignored: ['', 'ring'], rejected: ['bad', 'x'], failed: ['bad', 'x'] };
  function ssfDescribe(r) {
    const recv = r.event === 'ssf-receive';
    const t = SSF_TONE[r.outcome] || ['', 'ring'];
    const line2 = recv
      ? [r.reason, r.issuer ? (r.outcome === 'rejected' ? 'claimed by ' : 'from ') + r.issuer : ''].filter(Boolean).join(' ')
      : [r.reason, r.receiver ? 'to ' + r.receiver : '', r.action ? 'by ' + r.action : ''].filter(Boolean).join(' ');
    return { label: recv ? 'Signal in' : 'Signal out', tone: t[0], ic: t[1], out: r.outcome || '', line2,
      title: recv ? 'A Shared Signals event (a Security Event Token) that this machine received.' : 'A Shared Signals event (a Security Event Token) that agent-tag sent to a receiver.' };
  }

  // reasonDetail is a reason for a detail panel: its words, then the code in a <code>.
  function reasonDetail(code) {
    return code ? [h('strong', { text: AT.reasonTitle(code) }), ' ', AT.reasonCode(code)] : '';
  }

  // describe says how a row looks: badge, outcome text and the second line.
  function describe(it, now) {
    const m = it.m;
    if (it.kind === 'refused') return { label: 'Refused', tone: 'bad', ic: 'x', out: '', line2: m.reason || 'no reason recorded', refused: true };
    if (it.kind === 'enforced') {
      const e = ENFORCED[m.outcome] || { label: m.outcome || 'Enforced', tone: 'warn', ic: 'bang', text: '' };
      return { label: e.label, tone: e.tone, ic: e.ic, out: m.action ? m.action + ' mode' : '', line2: [ssfReason(m.reason) && m.detail ? m.detail : AT.reasonTitle(m.reason), m.agent_pid ? 'pid ' + m.agent_pid : ''].filter(Boolean).join(' · '), enforced: true, title: e.text };
    }
    if (it.kind === 'config') {
      const n = Math.max(m.config_total || 0, (m.config || []).length);
      const first = (m.config || [])[0];
      return { label: 'Config gate', tone: 'warn', ic: 'bang', out: plural(n, 'artifact') + ' on no allow-list', line2: first ? first.scope + ' ' + first.kind + ' ' + first.name + ' (' + first.source + ')' : 'config', title: 'The launch went ahead (gate ' + (m.gate || 'report') + '); these artifacts of the agent\'s configuration are on no allow-list of a trusted owner.' };
    }
    if (it.kind === 'attach') return { label: 'Attached', tone: 'other', ic: 'diamond', out: m.agent_pid ? 'to pid ' + m.agent_pid : '', line2: m.command || m.kind || '' };
    if (it.kind === 'watch') return { label: WATCH_LABEL[it.rec.event] || it.rec.event, tone: '', ic: 'ring', out: '', line2: [AT.reasonTitle(m.reason), m.agent_pid ? 'pid ' + m.agent_pid : ''].filter(Boolean).join(' · '), watch: true };
    if (it.kind === 'ssf') return ssfDescribe(it.rec);
    if (it.kind === 'other') return { label: it.rec.event, tone: '', ic: 'ring', out: '', line2: m.command || '' };
    const line2 = m.command || [basename(m.exe_path), m.kind].filter(Boolean).join(' ');
    if (!it.start) return { label: it.stop.exit_code === 0 ? 'Exit 0' : it.stop.exit_code != null ? 'Exit ' + it.stop.exit_code : 'Stopped', tone: it.stop.exit_code === 0 ? 'good' : 'warn', ic: it.stop.exit_code === 0 ? 'check' : 'bang', out: 'start is older than this view', line2: line2 || 'stop record only' };
    if (!it.stop) {
      const age = now - it.t;
      if (age > STALE_MS) return { label: 'No stop seen', tone: 'warn', ic: 'bang', out: 'started ' + dur(age) + ' ago', line2, title: 'There is no stop record. The launcher may have been killed.' };
      return { label: 'Running', tone: 'info', ic: 'ring', out: 'running for ' + dur(age), line2, running: true, title: 'No stop record yet' };
    }
    const code = it.stop.exit_code;
    const took = 'ran ' + dur(ms(it.stop.time) - it.t);
    if (code === 0) return { label: 'Exit 0', tone: 'good', ic: 'check', out: took, line2 };
    if (code == null) return { label: 'Stopped', tone: '', ic: 'ring', out: took, line2 };
    return { label: 'Exit ' + code, tone: 'warn', ic: 'bang', out: took, line2, title: exitText(code) };
  }

  function statusBadge(d) {
    return h('span', { class: 'badge', 'data-tone': d.tone || null, title: d.title || null }, icon(d.ic, 13), d.label);
  }

  function verdictBadge(r) {
    if (!r.verdict) return null;
    if (r.verdict in CAT) return AT.badge(catOf(r));
    return tone('', r.verdict);
  }

  // ---------- detail panel ----------

  function absTime(iso) {
    const t = parse(iso);
    return t ? [h('span', { class: 'l-abs' }, clockEl(iso, fullDateFmt)), h('span', { class: 'l-abs muted', text: utcText(iso) })] : iso || '';
  }
  const fullDateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'long' });

  function procStart(iso) { return iso ? [' started ', clockEl(iso, msFmt)] : null; }

  // kv builds a definition list from [label, value, options]; empty values are skipped.
  function kv(rows) {
    const list = h('dl', { class: 'kv' });
    for (const [k, v, o] of rows) {
      if (v == null || v === '' || (Array.isArray(v) && !v.length)) continue;
      list.append(h('dt', { text: k }), h('dd', { class: o && o.mono ? 'mono' : null }, v, o && o.copy ? copyButton(o.copy, o.what || k.toLowerCase()) : null));
    }
    return list;
  }

  const KIND_WORD = { mcp: 'MCP server', hook: 'hook', skill: 'skill', rules: 'rules file' };

  function cap(x) { return x ? x.charAt(0).toUpperCase() + x.slice(1) : x; }

  function section(title, list) {
    return list.children.length ? h('div', { class: 'l-dsec' }, h('h3', { text: title }), list) : null;
  }

  function buildDetail(it, now) {
    const m = it.m;
    const d = describe(it, now);
    const when = [];
    if (it.kind === 'session') {
      when.push(['Started', it.start ? absTime(it.start.time) : 'before this view'], ['Stopped', it.stop ? absTime(it.stop.time) : d.running ? 'not yet' : 'no stop record'],
        ['Ran for', it.start && it.stop ? dur(ms(it.stop.time) - it.t) : d.running ? dur(now - it.t) + ' so far' : ''],
        ['Exit code', it.stop && it.stop.exit_code != null ? exitText(it.stop.exit_code) : '']);
    } else {
      when.push(['Time', absTime(it.rec.time)]);
    }
    if (it.kind === 'refused') when.push(['Why refused', h('strong', { text: m.reason || 'no reason recorded' })], ['Result', 'The agent was not started.']);
    if (it.kind === 'enforced') {
      const e = ENFORCED[m.outcome] || { text: '' };
      when.push(['Outcome', h('strong', { text: m.outcome || 'unknown' })], ['What it means', e.text],
        ['Mode', m.action], ['Why', reasonDetail(m.reason)], ['Explanation', m.detail], ['Verdict at the launch', verdictBadge(m)], ['Processes', (m.pids || []).length ? 'pid ' + m.pids.join(', ') : '']);
    }
    if (it.kind === 'ssf') {
      const recv = m.event === 'ssf-receive';
      when.push(['Outcome', h('strong', { text: m.outcome || 'unknown' })], ['Event', m.reason], [recv ? 'Transmitter' : 'Receiver', recv ? m.issuer : m.receiver, { mono: true }],
        [recv ? 'Received by' : 'Delivery', m.action], ['Explanation', m.detail], ['SET id (jti)', m.jti, { mono: true, copy: m.jti, what: 'jti' }]);
    }
    if (it.kind === 'watch') when.push(['Verdict', verdictBadge(m)], ['Reason', reasonDetail(m.reason)], ['Explanation', m.detail], ['Mine', m.mine ? 'yes, a tag of one of your keys' : '']);
    if (it.kind !== 'ssf') when.push(['Launch mode', m.launch || (it.kind === 'watch' ? '' : 'run')], ['Gateway', m.gateway, { mono: true }]);
    if (it.kind !== 'watch' && it.kind !== 'ssf') when.push(['Launch ID', m.launch_id, { mono: true, copy: m.launch_id, what: 'launch id' }]);
    if (m.launch_id) when.push(['Activity', h('a', { href: '#/agent/' + encodeURIComponent(m.launch_id), text: 'Open the activity timeline' })]);

    const who = [['Agent', m.agent ? m.agent + (m.kind ? ' (' + m.kind + ')' : '') : m.catalog_agent], ['Owner', m.owner], ['Purpose', m.purpose],
      ['Tag', m.tag_id, { mono: true, copy: m.tag_id, what: 'tag id' }], ['User', userText(m.user)], ['Host', m.host]];

    const proc = [];
    if (m.launcher_pid) proc.push(['Launcher', [h('span', { class: 'num', text: 'pid ' + m.launcher_pid }), procStart(m.launcher_start)]]);
    if (m.child_pid) proc.push(['Agent process', [h('span', { class: 'num', text: 'pid ' + m.child_pid }), procStart(m.child_start)]]);
    if (m.agent_pid) proc.push(['Agent process', [h('span', { class: 'num', text: 'pid ' + m.agent_pid }), procStart(m.agent_start)]]);
    proc.push(['Executable', m.exe_path, { mono: true, copy: m.exe_path, what: 'executable path' }], ['SHA-256', m.exe_sha256, { mono: true, copy: m.exe_sha256, what: 'executable hash' }],
      ['Signer', m.exe_signer], ['Script', m.script_path, { mono: true, copy: m.script_path, what: 'script path' }], ['Script SHA-256', m.script_sha256, { mono: true, copy: m.script_sha256, what: 'script hash' }],
      ['Session', m.session_id, { mono: true, copy: m.session_id, what: 'session id' }]);

    const out = h('div', { class: 'l-detail-in' }, h('div', { class: 'l-dgrid' }, section(it.kind === 'refused' ? 'Refusal' : 'When', kv(when)), section('Who', kv(who)), section('Process', kv(proc))));
    // The configuration gate: the artifacts that no trusted allow-list approved, each with the command that approves it.
    if ((m.config || []).length) {
      const rows = [];
      for (const c of m.config) {
        const cmd = 'agent-tag allow ' + c.kind + ' ' + c.hash;
        rows.push([cap(c.scope) + ' ' + (KIND_WORD[c.kind] || c.kind), [h('strong', { text: c.name }), ' in ', h('span', { class: 'mono', text: c.source })]], ['Approve it', cmd, { mono: true, copy: cmd, what: 'allow command' }]);
      }
      const more = Math.max(m.config_total || 0, m.config.length) - m.config.length;
      if (more > 0) rows.push(['And', plural(more, 'more artifact') + '. agent-tag inventory lists them all.']);
      out.append(h('div', { class: 'l-dgrid l-cfg' }, section('On no allow-list of a trusted owner (gate ' + (m.gate || 'report') + ')', kv(rows))));
    }
    if (m.command) {
      out.append(h('div', { class: 'l-cmdhead' }, h('h3', { text: 'Command' }), copyButton(m.command, 'command')), h('pre', { class: 'l-cmd', text: m.command }));
    }
    return out;
  }

  // ---------- activity strip ----------

  // The bin is chosen from the span of the data, not fixed: the smallest of these that draws at most MAX_BINS bars.
  // Two minutes of data are 5 second bars, not one block of 15 minutes; a month of data is days.
  const BIN_SIZES = [1e3, 5e3, 15e3, 30e3, MIN, 5 * MIN, 15 * MIN, HOUR, 6 * HOUR, DAY];
  const MAX_BINS = 96;
  const MIN_BINS = 24;
  function bucketSize(span) {
    for (const s of BIN_SIZES) if (span / s <= MAX_BINS) return s;
    return DAY;
  }

  function bucketBase(t0, size) {
    const a = new Date(t0);
    if (size >= DAY) a.setHours(0, 0, 0, 0);
    else if (size >= HOUR) a.setHours(Math.floor(a.getHours() / (size / HOUR)) * (size / HOUR), 0, 0, 0);
    else if (size >= MIN) a.setMinutes(Math.floor(a.getMinutes() / (size / MIN)) * (size / MIN), 0, 0);
    else a.setSeconds(Math.floor(a.getSeconds() / (size / 1e3)) * (size / 1e3), 0);
    return a.getTime();
  }

  // binUnit names one bin for the sentence under the chart.
  function binUnit(size) {
    if (size >= DAY) return 'day';
    if (size === HOUR) return 'hour';
    if (size > HOUR) return size / HOUR + ' hours';
    if (size === MIN) return 'minute';
    if (size > MIN) return size / MIN + ' minutes';
    return size === 1e3 ? 'second' : size / 1e3 + ' seconds';
  }
  const secondFmt = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit', second: '2-digit' });
  const binFmt = (size) => (size >= DAY ? dayLabelFmt : size < MIN ? secondFmt : bucketFmt);

  function svg(tag, attrs, ...kids) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
    for (const k of kids) if (k) el.append(k);
    return el;
  }

  function spanText(span) {
    if (span < MIN) return Math.max(1, Math.round(span / 1e3)) + ' seconds';
    if (span < HOUR) return plural(Math.max(1, Math.round(span / MIN)), 'minute');
    if (span < DAY) return plural(Math.round(span / HOUR), 'hour');
    return plural(Math.round(span / DAY), 'day');
  }

  // ---------- the page ----------

  function mountLaunches() {
    const st = app.filters.launches;
    if (st.status == null) { st.status = ''; st.agent = ''; st.owner = ''; st.tag = ''; st.watch = false; }
    if (!st.limit) st.limit = STEPS[0];
    if (!(st.open instanceof Set)) st.open = new Set();

    let data = { records: [] };
    let items = [];
    let first = true;
    let newest = 0;
    let loading = false;
    const seen = new Set();
    const marks = new Map(); // item key -> time it was first seen as new
    const rowCache = new Map(); // item key -> { sig, li, tick }
    const dayCache = new Map(); // day key -> { sec, head, label, sub, list }

    // controls
    // A link can carry a search (#/launches?q=<launch id>), from an agent's page for example.
    if (route().params.has('q')) st.q = route().params.get('q');
    const head = pageHead('Launch log', '');
    const search = searchBox('Search the launch log', 'Search agent, tag, command…', st.q, (v) => { st.q = v; draw(); });
    const sels = {};
    function makeSelect(key, label) {
      const id = 'lf-' + key;
      const sel = h('select', { id });
      sel.addEventListener('change', () => { st[key] = sel.value; draw(); });
      let sig = '';
      sels[key] = {
        el: AT.filterSelect(label, sel),
        set(opts, cur) {
          if (cur && !opts.some((o) => o.value === cur)) opts = opts.concat([{ value: cur, label: cur }]);
          const s = JSON.stringify([opts, cur]);
          if (s === sig) return;
          sig = s;
          sel.replaceChildren(...opts.map((o) => h('option', { value: o.value, text: o.label })));
          sel.value = cur;
        },
      };
    }
    makeSelect('agent', 'Agent');
    makeSelect('owner', 'Owner');
    makeSelect('tag', 'Tag');
    // The outcome of a launch is one dimension of five values; the rarer kinds of record are one select.
    const chips = chipGroup('Filter by outcome', [{ key: '', label: 'All' }, { key: 'running', label: 'Running' }, { key: 'ok', label: 'Exit 0' }, { key: 'failed', label: 'Non-zero exit' }, { key: 'refused', label: 'Refused' }],
      st.status, (k) => { st.status = k; draw(); });
    const KINDS = [['attach', 'Attached'], ['enforced', 'Enforced'], ['ssf', 'Shared Signals']];
    const kindSel = h('select', { id: 'lf-kind' }, h('option', { value: '', text: 'Any record' }), KINDS.map(([v, l]) => h('option', { value: v, text: l })));
    kindSel.addEventListener('change', () => { st.status = kindSel.value; draw(); });
    const watchN = h('span', { class: 'n', text: '0' });
    const watchBtn = h('button', { type: 'button', class: 'chip l-watch', 'aria-pressed': String(st.watch), title: 'Records written by agent-tag watch: an agent appeared, changed its verdict or is gone' }, 'Watch events ', watchN);
    watchBtn.addEventListener('click', () => { st.watch = !st.watch; draw(); });
    const count = h('p', { class: 'count', role: 'status', 'aria-live': 'polite' });
    const folds = AT.filterBar({ search, selects: [sels.agent.el, sels.owner.el, sels.tag.el, AT.filterSelect('Kind of record', kindSel)],
      chips: [AT.filterChips('Outcome', chips.el, watchBtn)], count, end: [AT.densityToggle()],
      onClear: () => { st.q = ''; st.status = ''; st.agent = ''; st.owner = ''; st.tag = ''; st.watch = false; search.querySelector('input').value = ''; draw(); } });
    const bar1 = folds.el;

    // activity strip
    const stripSvg = h('div', { class: 'l-strip' });
    const axis = h('div', { class: 'l-axis', 'aria-hidden': 'true' });
    const summary = h('p', { class: 'l-summary' });
    const legend = h('ul', { class: 'l-legend' },
      h('li', {}, h('span', { class: 'sw sw-run' }), 'Launches'), h('li', {}, h('span', { class: 'sw sw-ref' }), 'Refused or enforced'), h('li', { class: 'l-legend-watch' }, h('span', { class: 'sw sw-watch' }), 'Watch events'));
    const activity = h('section', { class: 'card l-activity', 'aria-label': 'Activity over time' }, stripSvg, axis, h('div', { class: 'l-actfoot' }, summary, legend));
    let stripSig = '';

    // list, empty state and load more
    const days = h('div', { class: 'l-days' });
    const empty = h('div', { class: 'card empty', hidden: true });
    const moreNote = h('p', { class: 'small muted' });
    const moreErr = h('p', { class: 'small l-err', role: 'alert', hidden: true });
    const moreBtns = STEPS.slice(1).map((n) => {
      const b = h('button', { type: 'button', class: 'l-btn', text: 'Load ' + n + ' records', hidden: true });
      b.addEventListener('click', () => loadMore(n, b));
      b._n = n;
      return b;
    });
    const more = h('div', { class: 'l-more', hidden: true }, moreNote, h('div', { class: 'l-morebtns' }, moreBtns), moreErr);
    root.append(head.el, bar1, activity, days, empty, more);

    async function loadMore(n, btn) {
      if (loading) return;
      loading = true;
      moreErr.hidden = true;
      btn.textContent = 'Loading…';
      btn.disabled = true;
      const prev = st.limit;
      st.limit = n;
      try {
        const d = await api('/api/launches?limit=' + n);
        d._limit = n;
        update(d);
      } catch (e) {
        st.limit = prev;
        moreErr.textContent = 'Could not load more: ' + e.message;
        moreErr.hidden = false;
      }
      btn.disabled = false;
      loading = false;
      draw();
      if (btn.hidden) { const h1 = head.el.querySelector('h1'); if (h1) h1.focus({ preventScroll: true }); }
    }

    // ---- filtering ----

    function matches(it, q) {
      if (st.agent && it.agent !== st.agent) return false;
      if (st.owner && it.owner !== st.owner) return false;
      if (st.tag && it.tag !== st.tag) return false;
      return !q || haystack(it).includes(q);
    }

    function optionsOf(list, key, label) {
      const counts = new Map();
      for (const it of list) if (it[key]) counts.set(it[key], (counts.get(it[key]) || 0) + 1);
      const arr = [...counts].map(([value, n]) => ({ value, label: label(value, list) + ' (' + n + ')' }));
      arr.sort((a, b) => a.label.localeCompare(b.label, undefined, { numeric: true, sensitivity: 'base' }));
      return arr;
    }

    function syncSelects() {
      const pool = items.filter((it) => it.kind !== 'watch' || st.watch);
      const tagLabel = (id) => {
        const it = pool.find((x) => x.tag === id);
        return (it && it.agent ? it.agent + ' · ' : '') + shortId(id);
      };
      sels.agent.set([{ value: '', label: 'All agents' }, ...optionsOf(pool, 'agent', (v) => v)], st.agent);
      sels.owner.set([{ value: '', label: 'All owners' }, ...optionsOf(pool, 'owner', (v) => v)], st.owner);
      sels.tag.set([{ value: '', label: 'All tags' }, ...optionsOf(pool, 'tag', tagLabel)], st.tag);
    }

    // ---- drawing ----

    function dayKey(t) { const d = new Date(t); return d.getFullYear() + '-' + (d.getMonth() + 1) + '-' + d.getDate(); }

    function dayName(t, now) {
      const key = dayKey(t);
      if (key === dayKey(now)) return 'Today';
      if (key === dayKey(now - DAY)) return 'Yesterday';
      return dayLabelFmt.format(new Date(t));
    }

    function buildRow(it, now) {
      const d = describe(it, now);
      const id = 'ld-' + Math.random().toString(36).slice(2, 9);
      const open = st.open.has(it.key);
      const t = parse(it.rec.time);
      const agoEl = h('span', { class: 'l-ago' });
      const outEl = h('span', { class: 'l-out', text: d.out });
      const who = h('span', { class: 'l-who' }, h('strong', { text: it.agent || (it.kind === 'ssf' ? 'Shared Signals event' : 'unknown agent') }), it.owner ? [' by ', it.owner] : null);
      if (it.tag && !d.watch) who.append(' ', h('span', { class: 'tagid muted', text: shortId(it.tag), title: it.tag }));
      const line2 = h('span', { class: 'l-line2' + (d.refused ? ' is-refused' : '') + (it.kind === 'session' || it.kind === 'attach' ? ' mono' : ''), text: d.refused ? 'Refused: ' + d.line2 : d.line2 });
      const vb = d.watch ? verdictBadge(it.m) : null;
      const main = h('span', { class: 'l-main' }, who, line2);
      const btn = h('button', { type: 'button', class: 'l-rowbtn', 'aria-expanded': String(open), 'aria-controls': id },
        h('span', { class: 'l-when' }, h('span', { class: 'l-clock' }, clockEl(it.rec.time)), agoEl),
        h('span', { class: 'l-status' }, statusBadge(d), h('span', { class: 'l-newtag', text: 'New' })),
        main,
        h('span', { class: 'l-outcol' }, vb, outEl),
        h('span', { class: 'l-chev', 'aria-hidden': 'true' }, icon('chevron', 14)));
      const detail = h('div', { class: 'l-detail', id, hidden: !open });
      if (open) detail.append(buildDetail(it, now));
      const li = h('li', { class: 'l-row' + (open ? ' is-open' : ''), 'data-kind': it.kind === 'watch' ? 'watch' : d.refused ? 'refused' : d.enforced ? 'enforced' : d.running ? 'running' : it.kind, 'data-key': it.key }, btn, detail);
      btn.addEventListener('click', () => {
        const o = btn.getAttribute('aria-expanded') !== 'true';
        if (o) st.open.add(it.key); else st.open.delete(it.key);
        btn.setAttribute('aria-expanded', String(o));
        li.classList.toggle('is-open', o);
        detail.hidden = !o;
        if (o && !detail.firstChild) detail.append(buildDetail(it, Date.now()));
      });
      const ent = {
        sig: it.sig,
        li,
        tick(now2) {
          const a = t ? ago(it.rec.time, now2) : '';
          if (agoEl.textContent !== a) agoEl.textContent = a;
          if (it.kind === 'session' && !it.stop) {
            const d2 = describe(it, now2);
            if (outEl.textContent !== d2.out) outEl.textContent = d2.out;
            const badgeEl = btn.querySelector('.badge');
            if (badgeEl.lastChild.textContent !== d2.label) { badgeEl.replaceWith(statusBadge(d2)); li.dataset.kind = d2.running ? 'running' : 'session'; }
          }
          const m = marks.get(it.key);
          li.classList.toggle('is-new', !!m && now2 - m < NEW_MS);
        },
      };
      return ent;
    }

    function syncChildren(parent, wanted) {
      let i = 0;
      for (const el of wanted) {
        if (parent.children[i] !== el) parent.insertBefore(el, parent.children[i] || null);
        i++;
      }
      while (parent.children.length > wanted.length) parent.lastElementChild.remove();
    }

    function drawStrip(rows, now) {
      const all = data.records;
      if (!all.length) { stripSig = ''; activity.hidden = true; return; }
      activity.hidden = false;
      const t0 = ms(all[all.length - 1].time);
      const size = bucketSize(now - t0);
      // never fewer than MIN_BINS bars: a few seconds of data are a few thin bars at the right end, not three fat ones
      const base = bucketBase(Math.min(t0, now - (MIN_BINS - 1) * size), size);
      const n = Math.min(400, Math.floor((now - base) / size) + 1);
      const b = Array.from({ length: n }, () => ({ run: 0, ref: 0, watch: 0 }));
      let launches = 0, attaches = 0, refused = 0, watch = 0, enforced = 0, signals = 0;
      for (const it of rows) {
        const i = Math.min(n - 1, Math.max(0, Math.floor((it.t - base) / size)));
        if (it.kind === 'refused') { b[i].ref++; refused++; }
        else if (it.kind === 'enforced') { b[i].ref++; enforced++; }
        else if (it.kind === 'watch') { b[i].watch++; watch++; }
        else { b[i].run++; if (it.kind === 'attach') attaches++; else if (it.kind === 'ssf') signals++; else launches++; }
      }
      let best = 0;
      b.forEach((x, i) => { if (x.run + x.ref > b[best].run + b[best].ref) best = i; });
      const bestN = b[best].run + b[best].ref;
      const unit = binUnit(size);
      const parts = [plural(launches, 'launch', 'launches'), attaches ? plural(attaches, 'attach', 'attaches') : '', plural(refused, 'refused launch', 'refused launches'), enforced ? plural(enforced, 'enforcement') : '', signals ? plural(signals, 'signal') : '', st.watch ? plural(watch, 'watch event') : ''].filter(Boolean);
      const text = 'Last ' + spanText(now - t0) + ': ' + parts.join(', ') + '.' + (bestN ? ' Busiest ' + unit + ': ' + binFmt(size).format(new Date(base + best * size)) + ' with ' + plural(bestN, 'launch', 'launches') + '.' : '');
      const sig = JSON.stringify([b, base, size, text, st.watch]);
      legend.querySelector('.l-legend-watch').hidden = !st.watch;
      if (sig === stripSig) return;
      stripSig = sig;
      summary.textContent = text;
      summary.title = window.ATTime.note();
      const max = Math.max(1, ...b.map((x) => x.run + x.ref + x.watch));
      const W = n * 10;
      const root2 = svg('svg', { viewBox: '0 0 ' + W + ' 100', preserveAspectRatio: 'none', 'aria-hidden': 'true', focusable: 'false' });
      root2.append(svg('line', { class: 'l-base', x1: 0, x2: W, y1: 99.5, y2: 99.5 }));
      const axisEls = [h('span', { class: 'l-ax l-ax-l', text: binFmt(size).format(new Date(base)) })];
      for (let m = new Date(base).setHours(24, 0, 0, 0); m < now; m = new Date(m).setHours(24, 0, 0, 0)) {
        const x = ((m - base) / size) * 10;
        if (x <= 0 || x >= W) continue;
        root2.append(svg('line', { class: 'l-day-line', x1: x, x2: x, y1: 0, y2: 100 }));
        const pct = (x / W) * 100;
        if (pct > 16 && pct < 88) {
          const lab = h('span', { class: 'l-ax', text: dayLabelFmt.format(new Date(m)) });
          lab.style.left = pct + '%';
          axisEls.push(lab);
        }
      }
      axisEls.push(h('span', { class: 'l-ax l-ax-r', text: 'Now' }));
      let y = 98;
      b.forEach((x, i) => {
        const tot = x.run + x.ref + x.watch;
        if (!tot) return;
        const g = svg('g', {}, svg('title', {}, document.createTextNode(binFmt(size).format(new Date(base + i * size)) + ': ' + [x.run ? plural(x.run, 'launch', 'launches') : '', x.ref ? x.ref + ' refused' : '', x.watch ? plural(x.watch, 'watch event') : ''].filter(Boolean).join(', '))));
        y = 98;
        for (const [k, cls] of [['run', 'l-b-run'], ['ref', 'l-b-ref'], ['watch', 'l-b-watch']]) {
          if (!x[k]) continue;
          const hgt = Math.max(5, (x[k] / max) * 94);
          y -= hgt;
          g.append(svg('rect', { class: cls, x: i * 10 + 1, y, width: 8, height: hgt }));
          y -= 1;
        }
        root2.append(g);
      });
      stripSvg.replaceChildren(root2);
      axis.replaceChildren(...axisEls);
    }

    function draw() {
      const now = Date.now();
      syncSelects();
      const q = st.q.trim().toLowerCase();
      const base = items.filter((it) => matches(it, q));
      const counts = { '': 0 };
      let watchCount = 0;
      for (const it of base) {
        if (it.kind === 'watch') { watchCount++; continue; }
        counts['']++;
        if (it.status) counts[it.status] = (counts[it.status] || 0) + 1;
      }
      chips.update(counts, st.status);
      kindSel.value = KINDS.some((k) => k[0] === st.status) ? st.status : '';
      for (const o of kindSel.options) o.textContent = o.value ? KINDS.find((k) => k[0] === o.value)[1] + ' (' + (counts[o.value] || 0) + ')' : 'Any record';
      watchN.textContent = watchCount;
      watchBtn.setAttribute('aria-pressed', String(st.watch));
      watchBtn.disabled = false;
      const rows = base.filter((it) => (it.kind === 'watch' ? st.watch && !st.status : !st.status || it.status === st.status));
      folds.setActive([st.q.trim(), st.status, st.agent, st.owner, st.tag, st.watch].filter(Boolean).length);
      const fresh = [...marks.values()].filter((t) => now - t < NEW_MS).length;
      const loaded = data.records.length;
      const pool = items.length - (st.watch ? 0 : items.filter((it) => it.kind === 'watch').length);
      count.textContent = (rows.length === pool ? plural(rows.length, 'row') : 'Showing ' + rows.length + ' of ' + pool + ' rows') + ' from ' + plural(loaded, 'record') + (fresh ? ' · ' + fresh + ' new' : '');

      drawStrip(rows, now);

      // rows by day
      const wantedDays = [];
      let group = null;
      for (const it of rows) {
        const k = dayKey(it.t);
        if (!group || group.key !== k) {
          let dc = dayCache.get(k);
          if (!dc) {
            const label = h('span', { class: 'l-day-name' });
            const sub = h('span', { class: 'l-day-date muted' });
            const info = h('span', { class: 'l-day-info muted' });
            const list = h('ul', { class: 'l-list' });
            const hd = h('h2', { class: 'l-day-h' }, label, sub);
            dc = { key: k, sec: h('section', { class: 'l-day' }, h('div', { class: 'l-day-head' }, hd, info), list), label, sub, info, list, lis: [], n: { run: 0, ref: 0, w: 0, live: 0 } };
            dayCache.set(k, dc);
          }
          dc.lis = [];
          dc.n = { run: 0, ref: 0, w: 0, live: 0 };
          dc.t = it.t;
          group = dc;
          wantedDays.push(dc);
        }
        let ent = rowCache.get(it.key);
        if (!ent || ent.sig !== it.sig) { ent = buildRow(it, now); rowCache.set(it.key, ent); }
        ent.tick(now);
        group.lis.push(ent.li);
        if (it.kind === 'refused') group.n.ref++; else if (it.kind === 'enforced') group.n.enf = (group.n.enf || 0) + 1; else if (it.kind === 'watch') group.n.w++; else if (it.kind === 'ssf') group.n.sig = (group.n.sig || 0) + 1; else group.n.run++;
        if (it.status === 'running') group.n.live++;
      }
      const active = document.activeElement && document.activeElement.closest ? document.activeElement.closest('.l-row') : null;
      const activeKey = active && days.contains(active) ? active.dataset.key : null;
      for (const dc of wantedDays) {
        dc.label.textContent = dayName(dc.t, now);
        dc.sub.textContent = dayLongFmt.format(new Date(dc.t));
        dc.info.textContent = [dc.n.run ? plural(dc.n.run, 'launch', 'launches') : '', dc.n.live ? dc.n.live + ' running' : '', dc.n.ref ? dc.n.ref + ' refused' : '', dc.n.enf ? dc.n.enf + ' enforced' : '', dc.n.sig ? plural(dc.n.sig, 'signal') : '', dc.n.w ? plural(dc.n.w, 'watch event') : ''].filter(Boolean).join(' · ');
        syncChildren(dc.list, dc.lis);
      }
      syncChildren(days, wantedDays.map((dc) => dc.sec));
      if (activeKey && !days.contains(document.activeElement)) {
        const li = [...days.querySelectorAll('.l-row')].find((e) => e.dataset.key === activeKey);
        if (li) li.querySelector('.l-rowbtn').focus({ preventScroll: true });
      }
      for (const k of [...dayCache.keys()]) if (!wantedDays.some((dc) => dc.key === k)) dayCache.delete(k);

      // empty state
      empty.hidden = rows.length > 0;
      days.hidden = !rows.length;
      if (!rows.length) {
        const hidden = !st.watch && !st.status ? items.filter((it) => it.kind === 'watch' && matches(it, q)).length : 0;
        if (!items.length) empty.replaceChildren(h('h2', { text: 'The launch log is empty' }), h('p', { text: 'Every agent-tag run, wrap and attach appends a record to ' + (data.path || 'the launch log') + '. agent-tag watch adds what it sees.' }));
        else empty.replaceChildren(h('h2', { text: 'No record matches' }), h('p', { text: filtered ? 'Change the search or the filters.' : 'Only watch events are in the log.' }),
          ...(hidden ? [h('p', { text: plural(hidden, 'watch event') + ' hidden. Use the Watch events button to show them.' })] : []));
      }

      // load more
      const total = data.total || loaded;
      const canMore = total > loaded;
      let covered = false;
      for (const b of moreBtns) {
        const useful = canMore && b._n > st.limit && !covered;
        if (useful && b._n >= total) covered = true;
        b.hidden = !useful;
        if (!loading) b.textContent = b._n >= total ? 'Load all ' + total + ' records' : 'Load ' + b._n + ' records';
      }
      more.hidden = !canMore;
      moreNote.textContent = canMore ? 'Loaded the newest ' + loaded + ' of ' + total + ' records.' + (st.limit >= STEPS[STEPS.length - 1] ? ' The dashboard reads at most ' + STEPS[STEPS.length - 1] + ' records; older ones are in the log file.' : '') : '';
    }

    function update(d) {
      if (d._limit != null && d._limit !== st.limit) return; // an answer to an older request
      const now = Date.now();
      data = d;
      head.sub.textContent = (d.path || '') + ' · newest first' + (d.skipped ? ' · ' + plural(d.skipped, 'line') + ' skipped as not records' : '');
      items = buildItems(d.records || []);
      if (first && st.watch === false && items.length && !items.some((it) => it.kind !== 'watch')) st.watch = true;
      const top = items.length ? Math.max(...items.map((it) => it.t)) : 0;
      for (const it of items) {
        if (!seen.has(it.key)) {
          if (!first && it.t > newest) marks.set(it.key, now);
          seen.add(it.key);
        }
      }
      newest = Math.max(newest, top);
      const keys = new Set(items.map((it) => it.key));
      for (const k of [...rowCache.keys()]) if (!keys.has(k)) rowCache.delete(k);
      for (const k of [...marks.keys()]) if (!keys.has(k) || now - marks.get(k) > NEW_MS) marks.delete(k);
      first = false;
      draw();
    }

    // keep relative times and running durations fresh between data refreshes
    const timer = setInterval(() => {
      if (!days.isConnected) { clearInterval(timer); return; }
      if (document.hidden) return;
      const now = Date.now();
      let expired = false;
      for (const [k, t] of marks) if (now - t >= NEW_MS) { marks.delete(k); expired = true; }
      for (const ent of rowCache.values()) if (ent.li.isConnected) ent.tick(now);
      if (expired) count.textContent = count.textContent.replace(/ · \d+ new$/, '');
    }, 10e3);

    return update;
  }

  AT.routes.launches = {
    title: 'Launch log',
    load: async () => {
      const limit = app.filters.launches.limit || STEPS[0];
      const d = await api('/api/launches?limit=' + limit);
      d._limit = limit;
      return d;
    },
    mount: mountLaunches,
  };
  AT.launch = { eventBadge, launchTitle, launchSub };
})();
