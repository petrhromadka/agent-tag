// agent-tag dashboard: the model of the activity timeline (#/agent/<launch id>).
// Plain JavaScript, no dependencies, and no DOM: it only turns the events of /api/timeline into rows, a
// window of rows, chart buckets and keyboard moves, so that the page can stay fast with ten thousand
// events and the logic can be tested without a browser (timeline_model_test.go runs it under node).
'use strict';

(() => {
  const AT = (window.AT = window.AT || {});

  const KINDS = [
    { key: 'launch', label: 'Launch', icon: 'forward' },
    { key: 'verdict', label: 'Verdicts', icon: 'shield' },
    { key: 'tool', label: 'Tool calls', icon: 'terminal' },
    { key: 'config', label: 'Configuration', icon: 'file' },
    { key: 'gateway', label: 'Gateway', icon: 'gateway' },
    { key: 'process', label: 'Processes', icon: 'tree' },
    { key: 'enforce', label: 'Enforcement', icon: 'ban' },
  ];
  const KIND_KEYS = KINDS.map((k) => k.key);

  // A run of at least MIN_GROUP tool calls with nothing else between them is one collapsible group.
  const MIN_GROUP = 4;
  // Above this many tool calls the groups start collapsed (a group that holds a refusal or an error does not).
  const OPEN_BELOW = 200;

  function ms(ev) { return Date.parse(ev.t); }

  // needsLook: what a person scanning the timeline should not miss.
  function needsLook(ev) { return ev.tone === 'bad' || ev.tone === 'warn'; }

  // The searchable text of an event, made once per event.
  const texts = new WeakMap();
  function text(ev) {
    let t = texts.get(ev);
    if (t === undefined) { t = words(ev); texts.set(ev, t); }
    return t;
  }

  function words(ev) {
    return [ev.title, ev.summary, ev.detail, ev.tool, ev.mcp_server, ev.mcp_tool, ev.verdict, ev.reason, ev.decision, ev.status, ev.outcome, ev.action,
      ev.class, ev.call_id, ev.tag_id, ev.finding, ...(ev.sensitive || []), ...(ev.approval ? [ev.approval.state, ev.approval.request, ev.approval.rule, 'approval'] : []), ev.pid ? String(ev.pid) : '', ...(ev.items || []).map((i) => i.name + ' ' + i.kind)]
      .filter(Boolean).join(' ').toLowerCase();
  }

  // filterEvents keeps the events of the chosen kinds (an empty set means all) that contain every word of q
  // and, with attention on, need a look.
  function filterEvents(events, f) {
    const kinds = f.kinds && f.kinds.size ? f.kinds : null;
    const words = (f.q || '').toLowerCase().split(/\s+/).filter(Boolean);
    if (!kinds && !words.length && !f.attention) return events;
    const out = [];
    for (const ev of events) {
      if (kinds && !kinds.has(ev.kind)) continue;
      if (f.attention && !needsLook(ev)) continue;
      if (words.length) {
        const t = text(ev);
        if (!words.every((w) => t.includes(w))) continue;
      }
      out.push(ev);
    }
    return out;
  }

  // isHeld: a call that a rule holds until a person approves it (or would hold, in report mode), as it stands now.
  function isHeld(ev) {
    const s = ev.approval && ev.approval.state;
    return s === 'waiting' || s === 'unlisted' || s === 'would-hold';
  }

  // summarize describes a run of tool calls: the tools by count, and the calls that were refused or failed.
  function summarize(events) {
    const by = new Map();
    let denied = 0, held = 0, failed = 0, flagged = 0;
    for (const ev of events) {
      const name = ev.mcp_server ? 'mcp ' + ev.mcp_server : ev.tool || 'tool';
      by.set(name, (by.get(name) || 0) + 1);
      // A call that a require_approval rule holds is waiting for a person, not denied: only a deny rule, the
      // tool scope, a halt or the policy decision point deny.
      if (ev.approval) { if (isHeld(ev)) held++; else if (ev.status === 'error') failed++; }
      else if (ev.decision === 'deny' || (ev.decision || '').startsWith('denied:')) denied++;
      else if (ev.status === 'error') failed++;
      if (ev.finding) flagged++;
    }
    const tools = [...by.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
    return { tools, denied, held, failed, flagged, count: events.length };
  }

  // buildRows lays the events out as rows: events, and groups of tool calls with their calls under them when the
  // group is open. open maps a group id to the choice made by the user; a group without a choice uses the default.
  function buildRows(events, open, totalTools) {
    const rows = [];
    const defaultOpen = (totalTools == null ? events.length : totalTools) <= OPEN_BELOW;
    const top = [];
    const push = (row) => { rows.push(row); if (row.level === 1) top.push(row); };
    let i = 0;
    while (i < events.length) {
      const ev = events[i];
      if (ev.kind !== 'tool') { push({ type: 'event', ev, level: 1 }); i++; continue; }
      let j = i;
      while (j < events.length && events[j].kind === 'tool') j++;
      const run = events.slice(i, j);
      i = j;
      if (run.length < MIN_GROUP) {
        for (const e of run) push({ type: 'event', ev: e, level: 1 });
        continue;
      }
      const id = 'grp-' + run[0].id;
      const sum = summarize(run);
      const choice = open && open.get(id);
      const isOpen = choice != null ? choice : defaultOpen || sum.denied > 0 || sum.held > 0 || sum.failed > 0 || sum.flagged > 0;
      push({ type: 'group', id, level: 1, open: isOpen, events: run, first: run[0], last: run[run.length - 1], sum });
      if (isOpen) run.forEach((e, k) => rows.push({ type: 'event', ev: e, level: 2, group: id, pos: k + 1, size: run.length }));
    }
    // The position of a row among its siblings, for a screen reader: only the rows in view exist in the page.
    top.forEach((row, k) => { row.pos = k + 1; row.size = top.length; });
    return rows;
  }

  // windowRange returns the rows [start, end) to draw for a scroll position: those in view and a few more on each side.
  function windowRange(scrollTop, viewHeight, rowHeight, total, overscan) {
    const o = overscan == null ? 6 : overscan;
    if (!total || rowHeight <= 0) return [0, 0];
    const first = Math.floor(Math.max(0, scrollTop) / rowHeight);
    const last = Math.ceil((Math.max(0, scrollTop) + Math.max(0, viewHeight)) / rowHeight);
    // A scroll position past the end (the list shrank under it) shows the last rows, never a negative window.
    const end = Math.min(total, last + o);
    return [Math.min(Math.max(0, first - o), end), end];
  }

  // nav moves the keyboard through the rows like a tree: Up and Down, Home and End, PageUp and PageDown, Right
  // opens a group or steps into it, Left closes it or goes back to it, Enter and Space open or close a group.
  // It returns the new index and, for a group to open or close, {id, open}.
  function nav(rows, index, key, page) {
    const n = rows.length;
    if (!n) return { index: -1, toggle: null };
    const cur = Math.min(Math.max(index, 0), n - 1);
    const row = rows[cur];
    const step = Math.max(1, page || 10);
    switch (key) {
      case 'ArrowDown': return { index: Math.min(n - 1, cur + 1), toggle: null };
      case 'ArrowUp': return { index: Math.max(0, cur - 1), toggle: null };
      case 'Home': return { index: 0, toggle: null };
      case 'End': return { index: n - 1, toggle: null };
      case 'PageDown': return { index: Math.min(n - 1, cur + step), toggle: null };
      case 'PageUp': return { index: Math.max(0, cur - step), toggle: null };
      case 'ArrowRight':
        if (row.type === 'group' && !row.open) return { index: cur, toggle: { id: row.id, open: true } };
        if (row.type === 'group') return { index: Math.min(n - 1, cur + 1), toggle: null };
        return { index: cur, toggle: null };
      case 'ArrowLeft':
        if (row.type === 'group' && row.open) return { index: cur, toggle: { id: row.id, open: false } };
        if (row.type === 'event' && row.group) {
          for (let k = cur - 1; k >= 0; k--) if (rows[k].type === 'group' && rows[k].id === row.group) return { index: k, toggle: null };
        }
        return { index: cur, toggle: null };
      case 'Enter':
      case ' ':
        if (row.type === 'group') return { index: cur, toggle: { id: row.id, open: !row.open } };
        return { index: cur, toggle: null };
      default: return null;
    }
  }

  // rowKey identifies a row across refreshes: the event, or the group by its first call.
  function rowKey(row) { return row.type === 'group' ? row.id : row.ev.id; }

  function indexOfKey(rows, key) {
    if (key == null) return -1;
    for (let i = 0; i < rows.length; i++) if (rowKey(rows[i]) === key) return i;
    return -1;
  }

  // indexAtTime: the first row at or after a time (ms since the epoch), the last row when all are before it.
  function indexAtTime(rows, t) {
    let lo = 0, hi = rows.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      const row = rows[mid];
      const rt = row.type === 'group' ? ms(row.first) : ms(row.ev);
      if (rt < t) lo = mid + 1; else hi = mid;
    }
    return Math.min(lo, rows.length - 1);
  }

  // buckets divides the span of the session into n slots and counts what happened in each: tool calls (and how
  // many of them were refused or failed), gateway requests (and refusals), and the other events by kind.
  function buckets(events, first, last, n) {
    const t0 = Date.parse(first), t1 = Date.parse(last);
    const out = Array.from({ length: n }, () => ({ tools: 0, bad: 0, requests: 0, rejected: 0, marks: [] }));
    if (!(t1 >= t0) || n < 1) return out;
    const span = Math.max(1, t1 - t0);
    const slot = (t) => Math.min(n - 1, Math.max(0, Math.floor(((t - t0) / span) * n)));
    for (const ev of events) {
      const t = ms(ev);
      if (ev.kind === 'config' && (t < t0 || t > t1)) { out[t < t0 ? 0 : n - 1].marks.push(ev); continue; }
      const b = out[slot(t)];
      if (ev.kind === 'tool') {
        b.tools++;
        if ((ev.decision === 'deny' && !ev.approval) || ev.status === 'error') b.bad++;
      } else if (ev.kind === 'gateway') {
        b.requests += ev.requests || 0;
        b.rejected += ev.rejected || 0;
      } else {
        b.marks.push(ev);
      }
    }
    return out;
  }

  // offset formats the time since the start as +m:ss (or +h:mm:ss).
  function offset(msSince) {
    const neg = msSince < 0;
    let s = Math.floor(Math.abs(msSince) / 1000);
    const h = Math.floor(s / 3600);
    s -= h * 3600;
    const m = Math.floor(s / 60);
    s -= m * 60;
    const pad = (x) => String(x).padStart(2, '0');
    return (neg ? '-' : '+') + (h ? h + ':' + pad(m) : m) + ':' + pad(s);
  }

  function duration(msSpan) {
    if (msSpan < 1000) return 'under a second';
    const s = Math.round(msSpan / 1000);
    if (s < 60) return s + 's';
    if (s < 3600) return [Math.floor(s / 60) + 'm', s % 60 ? (s % 60) + 's' : ''].filter(Boolean).join(' ');
    return [Math.floor(s / 3600) + 'h', Math.floor((s % 3600) / 60) ? Math.floor((s % 3600) / 60) + 'm' : ''].filter(Boolean).join(' ');
  }

  AT.timelineModel = { KINDS, KIND_KEYS, MIN_GROUP, OPEN_BELOW, needsLook, filterEvents, summarize, buildRows, windowRange, nav, rowKey, indexOfKey, indexAtTime, buckets, offset, duration };
})();
