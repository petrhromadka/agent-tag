// agent-tag dashboard: Tags and revocations page.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// The page answers: which tags exist, who owns them, what are they allowed to do, which are about
// to expire or are revoked. Revocations are joined to tags by id; revoked ids that have no tag in
// the store get their own section. Filters live in app.filters.tags and in the URL hash
// (#/tags?status=revoked&q=...), so a refresh every 5 seconds never loses them.
'use strict';

(() => {
  const AT = window.AT;
  const { h, icon, parse, ago, timeEl, shortId, plural, api, root, app, route, pageHead, copyButton, searchBox, sortHeader, compare, td } = AT;

  const DAY = 86400000;
  const EXPIRING_DAYS = 14;
  const COLS = 7;

  // ---------- status vocabulary ----------

  // key is what the page filters on. rank orders the default sort: what needs a look comes first.
  const STATUS = {
    expiring: { label: 'Expiring soon', tone: 'warn', icon: 'bang', rank: 0, help: 'Valid now, but it expires in under ' + EXPIRING_DAYS + ' days.', next: 'Issue a replacement before it expires, then move the agents that use it to the new tag.' },
    expired: { label: 'Expired', tone: 'neutral', icon: 'ring', rank: 1, help: 'Past its expiry date. An agent that shows it fails verification.', next: 'Issue a replacement if the agent should keep running.' },
    revoked: { label: 'Revoked', tone: 'bad', icon: 'x', rank: 2, help: 'Its owner revoked it. Verification refuses it wherever the revocation list is read.', next: 'A revoked tag stays revoked. Issue a new tag if the agent should run again.' },
    untrusted: { label: 'Untrusted', tone: 'bad', icon: 'bang', rank: 3, help: 'Signed by a key this machine does not trust, so it cannot be verified here.', next: 'If you know the owner, trust their public key. Otherwise leave it.' },
    'not-yet-valid': { label: 'Not yet valid', tone: 'other', icon: 'dot', rank: 4, help: 'Its start time is still ahead, or the clock of this machine is behind.', next: 'Wait for the start time, or check the clock of this machine.' },
    'other-host': { label: 'Other host', tone: 'info', icon: 'diamond', rank: 5, help: 'Signed and current, but its host list does not include this machine.', next: 'Run the agent on one of its hosts, or issue a tag that lists this machine.' },
    other: { label: 'Other problem', tone: 'warn', icon: 'bang', rank: 6, help: 'Verification failed for another reason. The raw status is shown on the row.', next: 'Run agent-tag verify on the tag to see why.' },
    valid: { label: 'Valid', tone: 'good', icon: 'check', rank: 7, help: 'Signature, expiry, host and revocation checks all pass on this machine.', next: 'Nothing to do until it nears its expiry.' },
  };
  const STATUS_ORDER = ['valid', 'expiring', 'expired', 'revoked', 'not-yet-valid', 'other-host', 'untrusted', 'other'];
  const RAW_OTHER = {
    invalid: ['Invalid', 'The tag failed verification: a bad signature or a malformed tag.'],
    'old-format': ['Old format', 'Issued in a tag format this version of agent-tag no longer accepts.'],
    'no-current-revocations': ['No recent revocation list', 'Verification needs a recent revocation list for its key, and there is none.'],
  };
  const ALIAS = { 'expiring-soon': 'expiring', expiring_soon: 'expiring', not_yet_valid: 'not-yet-valid', other_host: 'other-host' };

  const TILES = [
    ['valid', 'More than ' + EXPIRING_DAYS + ' days left'],
    ['expiring', 'Under ' + EXPIRING_DAYS + ' days left'],
    ['expired', 'Past their expiry'],
    ['revoked', 'On a revocation list'],
  ];

  const SORTS = { status: 'Status', agent: 'Agent', owner: 'Owner', key: 'Key', expires: 'Expires', source: 'Source' };
  const GROUPS = { owner: 'Owner', key: 'Key', status: 'Status', source: 'Source' };
  const DEFAULTS = { q: '', status: '', owner: '', kid: '', source: '', group: '', sort: 'status', dir: 'asc' };
  const PARAMS = { q: 'q', status: 'status', owner: 'owner', kid: 'key', source: 'source', group: 'group', sort: 'sort', dir: 'dir' };

  // ---------- small helpers ----------

  const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
  const kid12 = (t) => (t.kid || '').slice(0, 12);
  const cssId = (s) => s.replace(/[^a-zA-Z0-9]+/g, '-');
  const setText = (el, s) => { if (el.textContent !== s) el.textContent = s; };

  function day(iso) {
    const t = parse(iso);
    return t ? dateFmt.format(t) : iso || '';
  }

  // dur says how long ms is in words a screen reader reads well.
  function dur(ms) {
    ms = Math.abs(ms);
    const units = [[DAY, 'day'], [3600000, 'hour'], [60000, 'minute']];
    for (const [n, u] of units) if (ms >= n) return plural(Math.floor(ms / n), u);
    return 'less than a minute';
  }

  function left(iso, now) {
    const t = parse(iso);
    if (!t) return '';
    const d = AT.agoRaw(iso, now);
    if (d === 'just now') return 'expires now';
    return t > now ? d.replace(/^in /, '') + ' left' : 'expired ' + d;
  }

  function leftLong(iso, now) {
    const t = parse(iso);
    if (!t) return '';
    return t > now ? dur(t - now) + ' left' : 'expired ' + dur(now - t) + ' ago';
  }

  function sourceLabel(s) {
    if (!s || s === 'store') return 'Your store';
    let x = s.replace(/^[a-z]+:\/\//i, '').replace(/\/+$/, '');
    const parts = x.split('/');
    if (parts.length > 2) x = '.../' + parts.slice(-2).join('/');
    return 'Registry ' + x;
  }

  function sh(s) {
    if (/^[\w@%+=:,./-]+$/.test(s)) return s;
    if (/^[\w @%+=:,./()-]+$/.test(s)) return '"' + s + '"';
    return "'" + s.replace(/'/g, "'\\''") + "'";
  }

  function renewCommand(t) {
    const iss = parse(t.issued), exp = parse(t.expires);
    let ttl = '90d';
    if (iss && exp && exp > iss) {
      const ms = exp - iss;
      ttl = ms >= DAY ? Math.round(ms / DAY) + 'd' : Math.max(1, Math.round(ms / 3600000)) + 'h';
    }
    const parts = ['agent-tag issue', '--agent ' + sh(t.agent || '<agent>'), '--owner ' + sh(t.owner || '<owner>')];
    if (t.kind) parts.push('--kind ' + sh(t.kind));
    if (t.purpose) parts.push('--purpose ' + sh(t.purpose));
    for (const host of t.hosts || []) parts.push('--host ' + sh(host));
    parts.push('--ttl ' + ttl);
    if (kid12(t)) parts.push('--key ' + kid12(t));
    return parts.join(' ');
  }

  // classify gives the status the page shows. The server status is as of the last refresh, so expiry
  // is checked against the clock again here; a revocation list entry always wins.
  function classify(t, rev, now) {
    if (rev || t.status === 'revoked') return 'revoked';
    const exp = parse(t.expires);
    if (t.status === 'expired' || ((t.status === 'valid' || !t.status) && exp && exp <= now)) return 'expired';
    if (t.status === 'valid') return exp && exp - now < EXPIRING_DAYS * DAY ? 'expiring' : 'valid';
    return ['not-yet-valid', 'other-host', 'untrusted'].includes(t.status) ? t.status : 'other';
  }

  function statusInfo(r) {
    if (r.key === 'other' && RAW_OTHER[r.t.status]) return { ...STATUS.other, label: RAW_OTHER[r.t.status][0], help: RAW_OTHER[r.t.status][1] };
    return STATUS[r.key];
  }

  function statusBadge(r) {
    const s = statusInfo(r);
    return h('span', { class: 'badge', 'data-tone': s.tone, title: s.help }, icon(s.icon, 13), s.label);
  }

  // life draws the issue-to-expiry bar with a marker for today. The bar is an image for assistive
  // technology and carries the whole story in its label.
  function lifeText(r, now) {
    const t = r.t;
    return 'Issued ' + day(t.issued) + '. Expires ' + day(t.expires) + ', ' + leftLong(t.expires, now) + '. ' + Math.round(r.pct) + ' percent of its life is used.';
  }

  function life(r, now, big) {
    const fill = h('span', { class: 'life-fill' });
    const mark = h('span', { class: 'life-now' });
    fill.style.width = r.pct + '%';
    mark.style.left = r.pct + '%';
    const kids = [h('span', { class: 'life-track' }, fill, mark)];
    if (big) {
      const today = h('span', { class: 'life-today', 'aria-hidden': 'true', text: 'Today' });
      today.style.left = r.pct + '%';
      if (r.pct < 12) today.classList.add('at-start');
      else if (r.pct > 88) today.classList.add('at-end');
      kids.unshift(today);
    }
    return h('span', { class: 'life' + (big ? ' big' : ''), 'data-st': r.key, role: 'img', 'aria-label': lifeText(r, now) }, kids);
  }

  // ---------- data ----------

  async function loadTags() {
    const [tags, revoked] = await Promise.all([api('/api/tags'), api('/api/revoked')]);
    return { tags: tags || [], revoked: revoked || [] };
  }

  function derive(data, now) {
    const revMap = new Map(data.revoked.map((r) => [r.id, r]));
    const ids = new Set(data.tags.map((t) => t.id));
    const rows = data.tags.map((t) => {
      const rev = revMap.get(t.id) || null;
      const key = classify(t, rev, now);
      const iss = parse(t.issued), exp = parse(t.expires);
      let pct = exp && now >= exp ? 100 : 0;
      if (iss && exp && exp > iss) pct = Math.min(100, Math.max(0, ((now - iss) / (exp - iss)) * 100));
      const r = { t, rev, key, pct, left: left(t.expires, now), expMs: exp ? exp.getTime() : 0 };
      r.text = [t.id, t.kid, t.owner, t.agent, t.kind, t.purpose, t.source, t.status, statusInfo(r).label, (t.hosts || []).join(' '), rev && rev.reason].join(' ').toLowerCase();
      return r;
    });
    const orphans = data.revoked.filter((r) => !ids.has(r.id)).map((o) => ({ o, text: [o.id, o.kid, o.reason, 'revoked'].join(' ').toLowerCase() }));
    return { rows, orphans };
  }

  // ---------- page ----------

  function mountTags() {
    const st = app.filters.tags;
    for (const [k, v] of Object.entries(DEFAULTS)) if (st[k] == null) st[k] = v;
    applyParams(st);

    let data = null;
    let ver = 0;
    let lastSig = '';

    const head = pageHead('Tags and revocations', '');

    // summary tiles that filter
    const tileEls = {};
    const tiles = h('div', { class: 'tiles tg-tiles' }, TILES.map(([key, hint]) => {
      const s = STATUS[key];
      const n = h('div', { class: 'tile-n', text: '0' });
      const hintEl = h('span', { class: 'tg-tile-h', text: hint });
      const b = h('button', { type: 'button', class: 'tile', 'data-st': key, 'aria-pressed': 'false' }, n, h('div', { class: 'tile-l' }, icon(s.icon, 14), s.label), hintEl);
      b.addEventListener('click', () => { st.status = st.status === key ? '' : key; draw(); });
      tileEls[key] = { b, n, hintEl, hint };
      return b;
    }));

    const legend = h('details', { class: 'tg-legend' }, h('summary', { text: 'What the statuses mean' }),
      h('dl', { class: 'tg-legend-list' }, STATUS_ORDER.flatMap((key) => {
        const s = key === 'other' ? { ...STATUS.other, label: 'Other problem', help: 'Invalid, old format, or no recent revocation list for its key. The row names the exact reason.' } : STATUS[key];
        return [h('dt', {}, h('span', { class: 'badge', 'data-tone': s.tone }, icon(s.icon, 13), s.label)), h('dd', { text: s.help })];
      })));

    // filters
    const search = searchBox('Search tags', 'Search id, owner, agent, key…', st.q, (v) => { st.q = v; draw(); });
    const searchInput = search.querySelector('input');
    const selects = {};
    function fsel(name, label, onChange, narrowOnly) {
      const id = 'f-' + name;
      const sel = h('select', { id, class: 'input' });
      sel.addEventListener('change', () => { onChange(sel.value); draw(); });
      selects[name] = sel;
      return h('div', { class: 'tg-fsel' + (narrowOnly ? ' narrow-only' : '') }, h('label', { for: id, text: label }), sel);
    }
    const fsels = [
      fsel('status', 'Status', (v) => { st.status = v; }),
      fsel('owner', 'Owner', (v) => { st.owner = v; }),
      fsel('kid', 'Key', (v) => { st.kid = v; }),
      fsel('source', 'Source', (v) => { st.source = v; }),
      fsel('group', 'Group by', (v) => { st.group = v; }),
      fsel('sort', 'Sort by', (v) => { st.sort = v; st.dir = 'asc'; }, true)];
    const folds = AT.filterToggle(fsels);
    const bar = h('div', { class: 'toolbar tg-bar' }, search, folds.el, fsels);
    const count = h('p', { class: 'count', role: 'status', 'aria-live': 'polite' });
    const clear = h('button', { type: 'button', class: 'btn', text: 'Clear filters', hidden: true });
    clear.addEventListener('click', () => { Object.assign(st, { q: '', status: '', owner: '', kid: '', source: '', group: '' }); searchInput.value = ''; draw(); });
    const meta = h('div', { class: 'tg-meta' }, count, clear);

    // tags table
    const tagHeading = h('h2', { id: 'h-tl', text: 'Tags' });
    const tagNote = h('span', { class: 'small muted', text: 'Status is as of now, for this machine' });
    function onSort(col) {
      if (st.sort === col) st.dir = st.dir === 'asc' ? 'desc' : 'asc';
      else { st.sort = col; st.dir = 'asc'; }
      draw();
    }
    const ths = Object.entries(SORTS).map(([col, label]) => sortHeader(col, label, st, onSort));
    const thead = h('thead', {}, h('tr', {}, ths, h('th', { scope: 'col' }, h('span', { class: 'sr-only', text: 'Details' }))));
    const table = h('table', { class: 'tg-table' }, h('caption', { class: 'sr-only', text: 'Tags known on this machine with their status and expiry' }), thead);
    const tableWrap = h('div', { class: 'table-wrap' }, table);
    const emptyBox = h('div', { class: 'empty', hidden: true });
    const tagCard = h('section', { class: 'card', 'aria-labelledby': 'h-tl' }, h('div', { class: 'card-head' }, tagHeading, tagNote), tableWrap, emptyBox);

    // revoked ids with no tag here
    const revHeading = h('h2', { id: 'h-rv', text: 'Revoked ids with no tag here' });
    const revSub = h('span', { class: 'small muted' });
    const revBody = h('div', {});
    const revCard = h('section', { class: 'card', 'aria-labelledby': 'h-rv', hidden: true }, h('div', { class: 'card-head' }, revHeading, revSub),
      h('p', { class: 'tg-note', text: 'These ids are on a verified revocation list, but this machine holds no tag file for them. They stay blocked: an agent that shows one fails verification.' }), revBody);
    const revNone = h('p', { class: 'muted small tg-none', hidden: true });

    root.append(head.el, tiles, legend, bar, meta, tagCard, revCard, revNone);

    // ---------- state in the URL ----------

    function applyParams(s) {
      const p = route().params;
      if (!Object.values(PARAMS).some((k) => p.has(k)) && !p.has('id')) return;
      Object.assign(s, DEFAULTS);
      for (const [k, name] of Object.entries(PARAMS)) if (p.has(name)) s[k] = p.get(name);
      s.status = ALIAS[s.status] || s.status;
      if (s.status && !STATUS[s.status]) s.status = '';
      if (!GROUPS[s.group]) s.group = '';
      if (!SORTS[s.sort]) s.sort = 'status';
      if (s.dir !== 'desc') s.dir = 'asc';
      if (p.has('id')) {
        s.q = p.get('id');
        app.expanded.add('tag:' + p.get('id'));
      }
    }

    function syncHash() {
      if (!head.el.isConnected || route().name !== 'tags') return;
      const p = new URLSearchParams();
      for (const [k, name] of Object.entries(PARAMS)) if (st[k] !== DEFAULTS[k]) p.set(name, st[k]);
      const qs = p.toString();
      const next = '#/tags' + (qs ? '?' + qs : '');
      if (location.hash !== next) history.replaceState(null, '', location.pathname + location.search + next);
    }

    // ---------- selects ----------

    function setOptions(name, options, cur) {
      const sel = selects[name];
      const list = options.slice();
      if (cur && !list.some((o) => o.value === cur)) list.push({ value: cur, label: cur + ' (none here)' });
      const sig = JSON.stringify(list);
      if (sel._sig !== sig) {
        sel._sig = sig;
        sel.replaceChildren(...list.map((o) => h('option', { value: o.value, text: o.label })));
      }
      if (sel.value !== cur) sel.value = cur;
    }

    function countBy(rows, fn) {
      const m = new Map();
      for (const r of rows) { const k = fn(r); if (k) m.set(k, (m.get(k) || 0) + 1); }
      return m;
    }

    function updateFilters(rows, orphans) {
      const statusCounts = countBy(rows, (r) => r.key);
      if (orphans.length) statusCounts.set('revoked', (statusCounts.get('revoked') || 0) + orphans.length);
      setOptions('status', [{ value: '', label: 'All statuses' }, ...STATUS_ORDER.filter((k) => statusCounts.get(k)).map((k) => ({ value: k, label: STATUS[k].label + ' (' + statusCounts.get(k) + ')' }))], st.status);
      const owners = countBy(rows, (r) => r.t.owner);
      setOptions('owner', [{ value: '', label: 'All owners' }, ...[...owners].sort((a, b) => compare(a[0], b[0])).map(([o, n]) => ({ value: o, label: o + ' (' + n + ')' }))], st.owner);
      const keyOwner = new Map();
      for (const r of rows) if (!keyOwner.has(kid12(r.t))) keyOwner.set(kid12(r.t), r.t.owner);
      const keys = countBy(rows, (r) => kid12(r.t));
      for (const o of orphans) { const k = (o.o.kid || '').slice(0, 12); if (k && !keys.has(k)) keys.set(k, 0); }
      setOptions('kid', [{ value: '', label: 'All keys' }, ...[...keys].sort((a, b) => compare(a[0], b[0])).map(([k, n]) => ({ value: k, label: k + (keyOwner.get(k) ? ' - ' + keyOwner.get(k) : '') + ' (' + n + ')' }))], st.kid);
      const sources = countBy(rows, (r) => r.t.source || 'store');
      setOptions('source', [{ value: '', label: 'All sources' }, ...[...sources].sort((a, b) => compare(a[0], b[0])).map(([s, n]) => ({ value: s, label: sourceLabel(s) + ' (' + n + ')' }))], st.source);
      setOptions('group', [{ value: '', label: 'No grouping' }, ...Object.entries(GROUPS).map(([v, l]) => ({ value: v, label: l }))], st.group);
      setOptions('sort', Object.entries(SORTS).map(([v, l]) => ({ value: v, label: l })), st.sort);
    }

    // ---------- filter, sort, group ----------

    const SORT_KEY = {
      status: (r) => STATUS[r.key].rank * 1e13 + r.expMs,
      agent: (r) => (r.t.agent || '').toLowerCase(),
      owner: (r) => (r.t.owner || '').toLowerCase(),
      key: (r) => kid12(r.t),
      expires: (r) => r.expMs,
      source: (r) => sourceLabel(r.t.source).toLowerCase(),
    };

    function keep(r, q) {
      return (!st.status || r.key === st.status) && (!st.owner || r.t.owner === st.owner) && (!st.kid || kid12(r.t) === st.kid)
        && (!st.source || (r.t.source || 'store') === st.source) && (!q || r.text.includes(q));
    }

    function keepOrphan(o, q) {
      return (!st.status || st.status === 'revoked') && !st.owner && !st.source && (!st.kid || (o.o.kid || '').slice(0, 12) === st.kid) && (!q || o.text.includes(q));
    }

    function groupOf(r) {
      switch (st.group) {
        case 'owner': return [r.t.owner || 'No owner', r.t.owner || '~'];
        case 'key': return [kid12(r.t) + (r.t.owner ? ' - ' + r.t.owner : ''), kid12(r.t)];
        case 'status': return [statusInfo(r).label, String(STATUS[r.key].rank)];
        case 'source': return [sourceLabel(r.t.source), sourceLabel(r.t.source).toLowerCase()];
        default: return ['', ''];
      }
    }

    // ---------- drawing ----------

    function draw(force) {
      if (!data) return;
      const now = Date.now();
      const { rows, orphans } = derive(data, now);
      const q = st.q.trim().toLowerCase();

      // cheap parts, updated in place
      const counts = countBy(rows, (r) => r.key);
      for (const [key, tile] of Object.entries(tileEls)) {
        const n = (counts.get(key) || 0) + (key === 'revoked' ? orphans.length : 0);
        setText(tile.n, String(n));
        setText(tile.hintEl, key === 'revoked' && orphans.length ? tile.hint + ', ' + orphans.length + ' with no tag here' : tile.hint);
        tile.b.setAttribute('aria-pressed', String(st.status === key));
      }
      updateFilters(rows, orphans);
      for (const th of ths) th._update();
      const shown = rows.filter((r) => keep(r, q));
      const active = !!(st.q || st.status || st.owner || st.kid || st.source || st.group);
      clear.hidden = !active;
      folds.setActive([st.status, st.owner, st.kid, st.source, st.group].filter(Boolean).length);
      const keyN = new Set(rows.map((r) => kid12(r.t))).size, ownerN = new Set(rows.map((r) => r.t.owner)).size;
      setText(head.sub, !rows.length && !orphans.length ? 'No tags yet.' : plural(rows.length, 'tag') + ' from ' + plural(ownerN, 'owner') + ' and ' + plural(keyN, 'key') + '.' + (orphans.length ? ' ' + plural(orphans.length, 'revoked id') + ' with no tag on this machine.' : ''));
      syncHash();

      const dir = st.dir === 'asc' ? 1 : -1;
      const keyFn = SORT_KEY[st.sort] || SORT_KEY.status;
      shown.sort((a, b) => dir * compare(keyFn(a), keyFn(b)) || a.expMs - b.expMs || compare(a.t.id, b.t.id));
      const visibleOrphans = orphans.filter((o) => keepOrphan(o, q));
      const filtered = shown.length !== rows.length || visibleOrphans.length !== orphans.length;
      setText(count, (filtered ? 'Showing ' + shown.length + ' of ' + plural(rows.length, 'tag') : plural(rows.length, 'tag'))
        + (visibleOrphans.length ? ' and ' + plural(visibleOrphans.length, 'revoked id') + ' with no tag here' : ''));
      const open = shown.filter((r) => app.expanded.has('tag:' + r.t.id)).map((r) => r.t.id);

      const sig = JSON.stringify([ver, st, shown.map((r) => [r.t.id, r.key, Math.round(r.pct), r.left]), open, visibleOrphans.map((o) => o.o.id)]);
      if (sig === lastSig && !force) return;
      lastSig = sig;

      const focusKey = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.focusKey : null;
      drawTags(shown, rows.length, now);
      drawOrphans(visibleOrphans, orphans.length, now);
      if (focusKey && !document.activeElement.isConnected) {
        const again = root.querySelector('[data-focus-key="' + CSS.escape(focusKey) + '"]');
        if (again) again.focus();
      }
    }

    function drawTags(shown, total, now) {
      for (const b of [...table.tBodies]) b.remove();
      emptyBox.replaceChildren();
      if (!shown.length) {
        tableWrap.hidden = true;
        emptyBox.hidden = false;
        if (total) {
          const reset = h('button', { type: 'button', class: 'btn', text: 'Clear filters' });
          reset.addEventListener('click', () => clear.click());
          emptyBox.append(h('h2', { text: 'No tag matches' }), h('p', { text: 'Change the search or the filters.' }), h('p', {}, reset));
        } else {
          emptyBox.append(h('h2', { text: 'No tags on this machine' }),
            h('p', { text: 'Create an owner key, then sign a tag for an agent. Tags from registries you pull are listed here too.' }),
            h('pre', { text: 'agent-tag keygen\nagent-tag issue --agent claude --owner "Your team" --purpose "release bot" --ttl 90d' }));
        }
        return;
      }
      tableWrap.hidden = false;
      emptyBox.hidden = true;

      if (!st.group) {
        table.append(h('tbody', {}, shown.flatMap((r) => rowPair(r, now))));
        return;
      }
      const groups = new Map();
      for (const r of shown) {
        const [name, order] = groupOf(r);
        if (!groups.has(name)) groups.set(name, { name, order, rows: [] });
        groups.get(name).rows.push(r);
      }
      for (const g of [...groups.values()].sort((a, b) => compare(a.order, b.order))) {
        table.append(h('tbody', { class: 'tg-group' },
          h('tr', { class: 'tg-group-row' }, h('th', { colspan: COLS + 1, scope: 'rowgroup' }, h('span', { class: 'tg-grp-name', text: g.name }), h('span', { class: 'tg-grp-n', text: plural(g.rows.length, 'tag') }))),
          g.rows.flatMap((r) => rowPair(r, now))));
      }
    }

    function toggle(r, btn) {
      const k = 'tag:' + r.t.id;
      if (app.expanded.has(k)) app.expanded.delete(k); else app.expanded.add(k);
      draw();
      const again = root.querySelector('[data-focus-key="' + CSS.escape(btn.dataset.focusKey) + '"]');
      if (again) again.focus();
    }

    function rowPair(r, now) {
      const t = r.t;
      const open = app.expanded.has('tag:' + t.id);
      const btn = h('button', { type: 'button', class: 'expand', 'aria-expanded': String(open), 'aria-controls': 'tdetail-' + cssId(t.id),
        'aria-label': 'Details of ' + (t.agent || 'tag') + ', ' + shortId(t.id), 'data-focus-key': t.id }, icon('chevron', 16));
      btn.addEventListener('click', () => toggle(r, btn));
      const s = statusInfo(r);
      const rawNote = r.key === 'other' && t.status && !RAW_OTHER[t.status] ? t.status : '';
      const tr = h('tr', { class: open ? 'has-detail' : null, 'data-st': r.key },
        td('Status', [statusBadge(r),
          r.rev ? h('div', { class: 'cell-reason' }, 'Revoked ', timeEl(r.rev.revoked_at, day(r.rev.revoked_at)), r.rev.reason ? ': ' + r.rev.reason : ' (no reason given)') : null,
          rawNote ? h('div', { class: 'cell-reason', text: rawNote }) : null], 'cell-first'),
        td('Agent', [h('div', { class: 'cell-main', text: t.agent || '?' }), t.purpose ? h('div', { class: 'cell-sub', text: t.purpose }) : null,
          h('div', { class: 'tagid tg-id', title: t.id, text: shortId(t.id) })]),
        td('Owner', [h('div', { class: 'cell-main', text: t.owner || '?' }), t.kind ? h('div', { class: 'cell-sub', text: t.kind }) : null]),
        td('Key', h('span', { class: 'tagid', title: t.kid, text: kid12(t) })),
        td('Expires', [h('div', {}, timeEl(t.expires, day(t.expires)), ' ', h('span', { class: 'cell-sub nowrap', text: r.left })), life(r, now, false)], 'tg-col-exp'),
        td('Source', h('span', { class: 'cell-sub', title: t.source, text: sourceLabel(t.source) })),
        td('', btn, 'cell-act ta-r'));
      return open ? [tr, detailRow(r, now, s)] : [tr];
    }

    function detailRow(r, now, s) {
      const t = r.t;
      const kv = [];
      const add = (k, v, mono) => { if (v != null && v !== '' && !(Array.isArray(v) && !v.length)) kv.push(h('dt', { text: k }), h('dd', { class: mono ? 'mono' : null }, v)); };
      add('Tag id', [h('span', { class: 'mono', text: t.id }), copyButton(t.id, 'the tag id')]);
      add('Status', [statusBadge(r), ' ', s.help]);
      if (r.rev) add('Revoked', [timeEl(r.rev.revoked_at, day(r.rev.revoked_at)), ' (' + ago(r.rev.revoked_at, now) + ')', r.rev.reason ? ': ' + r.rev.reason : ' - no reason given']);
      add('Owner', t.owner);
      add('Agent', t.agent);
      add('Kind', t.kind);
      add('Purpose', t.purpose);
      add('Key', [h('span', { class: 'mono', text: t.kid }), copyButton(t.kid, 'the key id')]);
      add('Allowed hosts', t.hosts && t.hosts.length ? t.hosts.join(', ') : 'Any host');
      // These fields come from the tag itself; the page shows them when the API sends them.
      add('Allowed users', t.users);
      add('Allowed programs', t.exe, true);
      add('Launch modes', t.launch && t.launch.join(', '));
      add('Tool scope', AT.scopeView(t.scope));
      add('Configuration gate', t.config === 'approved' ? 'Refuses a launch while the agent\'s hooks, MCP servers, skills or rules files are on no trusted allow-list' : '');
      add('Permission modes', t.modes && t.modes.length ? t.modes.join(', ') + ' (and below)' : 'Interactive only: a bypass or auto-approve flag is refused');
      add('Identity token', t.identity === 'required' ? 'Required: run and attach start the agent only after an identity token verified against the tag\'s SPIFFE ID or Entra agent id link' : 'Not required');
      if (t.links) for (const [k, v] of Object.entries(t.links)) add('Link ' + k, v, true);
      add('Source', t.source && t.source !== 'store' ? ['Pulled from the registry ', h('span', { class: 'mono', text: t.source })] : 'Your own store: a tag file on this machine');

      const right = h('div', { class: 'tg-right' }, h('h3', { text: 'Validity' }), life(r, now, true),
        h('div', { class: 'tg-scale' }, h('span', {}, 'Issued ', timeEl(t.issued, day(t.issued))), h('span', {}, 'Expires ', timeEl(t.expires, day(t.expires)))),
        h('p', { class: 'tg-sum', text: leftLong(t.expires, now) + ', ' + Math.round(r.pct) + '% of its life used.' }));
      right.append(h('h3', { text: 'What to run' }), h('p', { class: 'tg-next', text: s.next }));
      const own = t.source && t.source !== 'store';
      right.append(h('p', { class: 'muted small', text: own ? 'This tag comes from a registry, so only its owner can renew or revoke it. They run:' : 'Run on the machine that holds key ' + kid12(t) + '. The dashboard only reads; it changes nothing.' }));
      if (r.key === 'untrusted') right.append(cmd('Trust the owner key', 'agent-tag trust <public key file of ' + kid12(t) + '>', 'the trust command'));
      right.append(cmd(r.key === 'revoked' ? 'Issue a replacement' : 'Renew: issue a replacement', renewCommand(t), 'the renew command'));
      if (r.key !== 'revoked' && r.key !== 'expired') right.append(cmd('Revoke', 'agent-tag revoke ' + t.id + ' --reason "..."', 'the revoke command'));
      right.append(h('p', { class: 'muted small', text: 'Copy any options the old tag had (users, programs, launch modes, the configuration gate, links) from: agent-tag verify ' + shortId(t.id) }));

      return h('tr', { class: 'detail', id: 'tdetail-' + cssId(t.id) }, h('td', { colspan: COLS + 1 }, h('div', { class: 'detail-cols' }, h('dl', { class: 'kv' }, kv), right)));
    }

    function cmd(label, text, what) {
      return h('div', { class: 'tg-cmd' }, h('div', { class: 'tg-cmd-l', text: label }), h('div', { class: 'tg-cmd-row' }, h('pre', { class: 'tg-cmd-text', text }), copyButton(text, what)));
    }

    function drawOrphans(list, totalOrphans, now) {
      revBody.replaceChildren();
      revCard.hidden = !list.length;
      const none = !data.revoked.length;
      revNone.hidden = !none;
      if (none) revNone.replaceChildren('Nothing is revoked. To revoke a tag you issued: ', h('code', { text: 'agent-tag revoke <tag id> --reason "..."' }));
      setText(revSub, list.length === totalOrphans ? plural(list.length, 'id') : list.length + ' of ' + totalOrphans);
      if (!list.length) return;
      revBody.append(h('div', { class: 'table-wrap' }, h('table', { class: 'tg-rev-table' }, h('caption', { class: 'sr-only', text: 'Revoked tag ids that have no tag on this machine' }),
        h('thead', {}, h('tr', {}, ['Tag id', 'Key', 'Revoked', 'Reason'].map((c) => h('th', { scope: 'col', text: c })))),
        h('tbody', {}, list.map(({ o }) => h('tr', { 'data-st': 'revoked' },
          td('Tag id', [h('span', { class: 'mono tg-wrap', text: o.id }), copyButton(o.id, 'the tag id')], 'cell-first'),
          td('Key', h('span', { class: 'tagid', title: o.kid, text: (o.kid || '').slice(0, 12) })),
          td('Revoked', [timeEl(o.revoked_at, day(o.revoked_at)), h('div', { class: 'cell-sub', text: ago(o.revoked_at, now) })]),
          td('Reason', o.reason ? h('span', { text: o.reason }) : h('span', { class: 'muted', text: 'none given' }))))))));
    }

    // Relative times and the "today" markers move on their own; redraw now and then. draw() skips
    // the DOM work when nothing visible changed.
    const timer = setInterval(() => {
      if (!head.el.isConnected) clearInterval(timer);
      else draw();
    }, 30000);

    return (d) => {
      data = d;
      ver++;
      draw(true);
    };
  }

  AT.routes.tags = { title: 'Tags and revocations', load: loadTags, refreshMs: 15000, mount: mountTags };
})();
