// agent-tag dashboard: the Hosts page (one row per host of the fleet directory) and the page of one host.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// A host is one machine: the server tells hosts apart by their stable device id when a report has one, so a
// host that was renamed is one row, with its old names listed. The table is built a hundred rows at a time,
// so 500 hosts (or thousands) stay quick.
'use strict';

(() => {
  const AT = window.AT;
  const { h, icon, CAT, badge, ago, clock, timeEl, shortId, plural, api, root, route, pageHead, searchBox, chipGroup, sortHeader, compare, td, sparkline, button, emptyState } = AT;
  const F = AT.fleet;

  const PAGE = 100;
  const STALE_RANK = { silent: 0, late: 1, current: 2 };

  // The view survives the page's own refreshes (and a visit to a host and back).
  const view = { q: '', v: '', stale: '', sort: 'attention', dir: 'asc', limit: PAGE, key: '' };

  const VERDICTS = [
    { key: '', label: 'All' },
    { key: 'attention', label: 'Needing a look' },
    { key: 'invalid', label: 'Claim invalid' },
    { key: 'untagged', label: 'Untagged' },
    { key: 'other', label: 'Other owner' },
    { key: 'clean', label: 'Clean' },
  ];
  const STALES = [{ key: '', label: 'Any report' }, { key: 'current', label: 'Current' }, { key: 'late', label: 'Late' }, { key: 'silent', label: 'Silent' }];

  const verdictMatch = {
    '': () => true,
    attention: (r) => F.attention(r) > 0,
    invalid: (r) => r.invalid > 0,
    untagged: (r) => r.untagged > 0,
    other: (r) => r.other > 0,
    clean: (r) => F.attention(r) === 0,
  };

  const SORTS = {
    host: (a, b) => compare(a.name, b.name),
    seen: (a, b) => b.age - a.age || compare(a.name, b.name),
    status: (a, b) => STALE_RANK[a.stale] - STALE_RANK[b.stale] || compare(a.name, b.name),
    attention: (a, b) => b.invalid - a.invalid || b.untagged - a.untagged || b.other - a.other || b.total - a.total || compare(a.name, b.name),
    agents: (a, b) => b.total - a.total || compare(a.name, b.name),
  };
  const SORT_LABEL = { attention: 'Needing a look', host: 'Host', seen: 'Last report', status: 'Status', agents: 'Agents' };

  async function loadHosts() {
    const p = route().params;
    const key = p.get('host');
    if (key) {
      try {
        return { mode: 'host', host: await api('/api/fleet/host?key=' + encodeURIComponent(key)), key };
      } catch (e) {
        if (e.status === 404) {
          const hosts = await api('/api/fleet/hosts').catch(() => null);
          if (hosts) return { mode: 'missing', key };
        }
        throw e;
      }
    }
    return { mode: 'list', hosts: await api('/api/fleet/hosts') };
  }

  // The hash carries the filters, so a view can be linked: #/hosts?v=invalid&stale=silent&q=build.
  function readParams() {
    const p = route().params;
    if (p.has('host')) return;
    if (p.has('v') || p.has('stale') || p.has('q') || p.has('sort')) {
      view.v = VERDICTS.some((x) => x.key === p.get('v')) ? p.get('v') : '';
      view.stale = STALES.some((x) => x.key === p.get('stale')) ? p.get('stale') : '';
      view.q = p.get('q') || '';
      view.sort = SORTS[p.get('sort')] ? p.get('sort') : 'attention';
      view.dir = p.get('dir') === 'desc' ? 'desc' : 'asc';
      view.limit = PAGE;
    }
  }

  function writeParams() {
    const p = new URLSearchParams();
    if (view.v) p.set('v', view.v);
    if (view.stale) p.set('stale', view.stale);
    if (view.q) p.set('q', view.q);
    if (view.sort !== 'attention' || view.dir !== 'asc') { p.set('sort', view.sort); if (view.dir !== 'asc') p.set('dir', view.dir); }
    const s = p.toString();
    const next = '#/hosts' + (s ? '?' + s : '');
    if (location.hash !== next) history.replaceState(null, '', next);
  }

  function mountHosts() {
    const head = pageHead('Hosts', '');
    const slot = h('div', { class: 'fl-page' });
    root.append(head.el, slot);
    readParams();

    let list = null; // the list view's parts, built once
    let data = null;

    function buildList() {
      const search = searchBox('Search hosts', 'Search host, old name or device id', view.q, (v) => { view.q = v.trim(); view.limit = PAGE; renderList(); });
      const verdicts = chipGroup('Verdicts', VERDICTS, view.v, (k) => { view.v = k; view.limit = PAGE; renderList(); });
      const stales = chipGroup('Last report', STALES, view.stale, (k) => { view.stale = k; view.limit = PAGE; renderList(); });
      const count = h('p', { class: 'count', role: 'status' });
      const sortId = 'host-sort';
      const sortSel = h('select', { id: sortId }, Object.keys(SORT_LABEL).map((k) => h('option', { value: k, text: SORT_LABEL[k], selected: k === view.sort })));
      sortSel.addEventListener('change', () => { view.sort = sortSel.value; view.dir = 'asc'; renderList(); });
      const sortBox = AT.filterSelect('Sort by', sortSel, { view: true, phoneOnly: true });
      const toggle = AT.filterBar({ search, chips: [AT.filterChips('Verdict', verdicts.el), AT.filterChips('Last report', stales.el)], views: [sortBox], count, end: [AT.densityToggle()],
        onClear: () => { view.q = ''; view.v = ''; view.stale = ''; view.limit = PAGE; search.querySelector('input').value = ''; renderList(); } });
      const toolbar = toggle.el;

      const cols = [['host', 'Host'], ['seen', 'Last report'], ['status', 'Status'], ['attention', 'Verdicts'], ['spark', '14 days'], ['gw', 'Gateway']];
      const heads = cols.map(([c, label]) => (SORTS[c] ? sortHeader(c, label, view, (col) => {
        if (view.sort === col) view.dir = view.dir === 'asc' ? 'desc' : 'asc'; else { view.sort = col; view.dir = 'asc'; }
        sortSel.value = view.sort;
        renderList();
      }) : h('th', { scope: 'col', text: label })));
      const tbody = h('tbody');
      const table = h('table', { class: 'fl-hosts' }, h('caption', { class: 'sr-only', text: 'Hosts of the fleet' }), h('thead', {}, h('tr', {}, heads)), tbody);
      const more = h('div', { class: 'fl-more' });
      const hiddenCols = h('p', { class: 'small muted fl-hiddencols', hidden: true });
      const empty = h('div', { class: 'empty', hidden: true }, h('h2', { text: 'No host matches' }), h('p', { text: 'Clear the search or a filter to see more of the fleet.' }),
        button('Show all hosts', () => { view.q = ''; view.v = ''; view.stale = ''; search.querySelector('input').value = ''; renderList(); }));
      const wrap = h('section', { class: 'card', 'aria-label': 'Hosts' }, h('div', { class: 'table-wrap' }, table), hiddenCols, empty, more);
      return { toolbar, verdicts, stales, count, heads, tbody, more, empty, wrap, toggle, sortSel, search, table, hiddenCols };
    }

    function row(r) {
      const sub = [];
      if (r.aliases && r.aliases.length) sub.push('was ' + r.aliases.slice(0, 2).join(', ') + (r.aliases.length > 2 ? ' and ' + (r.aliases.length - 2) + ' more' : ''));
      if (r.device_id) sub.push(shortId(r.device_id));
      const spark = r.spark || [];
      const from = spark[0], to = spark[spark.length - 1];
      return h('tr', {},
        td('Host', h('span', { class: 'fl-host' }, h('a', { href: F.hostHref(r.key), text: r.name }), sub.length ? h('span', { class: 'cell-sub', text: sub.join(' · ') }) : null), 'cell-first'),
        td('Last report', [timeEl(r.last_seen), AT.subAgo(r.last_seen)], 'nowrap'),
        td('Status', F.staleChip(r.stale)),
        td('Verdicts', h('div', { class: 'fl-verdicts' }, F.mix(r), F.counts(r))),
        td('14 days', h('span', { class: 'fl-spark' }, sparkline(spark, { width: 84, height: 24,
          label: 'Agents needing a look at the end of each of the last ' + spark.length + ' days: ' + from + ' at the start, ' + to + ' now' }))),
        td('Gateway', r.has_gateway ? h('span', { class: 'fl-gw' }, h('span', { text: F.num(r.requests) + ' req' }), r.rejected ? [' · ', h('span', { text: F.num(r.rejected) + ' refused' })] : null) : h('span', { class: 'muted', text: 'none' }), r.has_gateway ? '' : 'is-empty'));
    }

    function renderList() {
      writeParams();
      const hosts = data.hosts.hosts;
      const q = view.q.toLowerCase();
      const byQ = hosts.filter((r) => !q || r.name.toLowerCase().includes(q) || (r.device_id || '').toLowerCase().includes(q) || (r.aliases || []).some((a) => a.toLowerCase().includes(q)));
      const vc = {}, sc = {};
      for (const v of VERDICTS) vc[v.key] = byQ.filter((r) => (!view.stale || r.stale === view.stale) && verdictMatch[v.key](r)).length;
      for (const s of STALES) sc[s.key] = byQ.filter((r) => (!s.key || r.stale === s.key) && verdictMatch[view.v](r)).length;
      list.verdicts.update(vc, view.v);
      list.stales.update(sc, view.stale);
      const rows = byQ.filter((r) => (!view.stale || r.stale === view.stale) && verdictMatch[view.v](r));
      const cmp = SORTS[view.sort] || SORTS.attention;
      rows.sort((a, b) => (view.dir === 'asc' ? cmp(a, b) : cmp(b, a)));
      for (const th of list.heads) if (th._update) th._update();
      list.sortSel.value = view.sort;
      list.count.textContent = rows.length === hosts.length ? plural(hosts.length, 'host') : rows.length + ' of ' + plural(hosts.length, 'host');
      list.toggle.setActive((view.q ? 1 : 0) + (view.v ? 1 : 0) + (view.stale ? 1 : 0));
      // A column that no host has anything in (no host sent gateway traffic) is left out, and the page says so.
      const noGw = !hosts.some((r) => r.has_gateway);
      list.table.classList.toggle('no-gw', noGw);
      list.hiddenCols.hidden = !noGw;
      list.hiddenCols.textContent = noGw ? 'Not shown, because no host has anything in it: Gateway.' : '';
      const shown = rows.slice(0, view.limit);
      list.tbody.replaceChildren(...shown.map(row));
      list.empty.hidden = rows.length > 0;
      list.wrap.querySelector('.table-wrap').hidden = rows.length === 0;
      const rest = rows.length - shown.length;
      list.more.hidden = rest <= 0;
      list.more.replaceChildren(...(rest > 0 ? [
        button('Show ' + Math.min(PAGE, rest) + ' more', () => { view.limit += PAGE; renderList(); }, { primary: true }),
        rest > PAGE ? button('Show all ' + F.num(rest), () => { view.limit = rows.length; renderList(); }) : null,
      ].filter(Boolean) : []));
    }

    // ---------- one host ----------

    function renderHost(d) {
      const r = d.host;
      head.el.querySelector('h1').textContent = r.name;
      head.sub.textContent = 'Last report ' + clock(r.last_seen) + ' (' + ago(r.last_seen) + ') · ' + plural(r.snapshots, 'report') + ' since ' + F.fmtDay(r.first_seen.slice(0, 10));
      const t = r;
      const mk = (cat, label, n, ic) => {
        const el = h('div', { class: 'fl-tile', 'data-cat': cat || null }, h('div', { class: 'fl-tile-n', text: n }), h('div', { class: 'fl-tile-l' }, ic === 'host' ? F.hostIcon(14) : ic ? icon(ic, 14) : null, label));
        if (!n && cat) el.dataset.zero = '1';
        return el;
      };
      const tiles = h('div', { class: 'fl-tiles' }, mk('', 'Agents', t.total, 'host'), F.CLASSES.map((c) => mk(c.cat, CAT[c.cat].label, t[c.member], CAT[c.cat].icon)));

      const idRows = [
        ['Status', h('span', {}, F.staleChip(r.stale), ' ', h('span', { class: 'muted', text: 'last report ' + ago(r.last_seen) }))],
        ['Names', [r.name, ...(r.aliases || [])].join(', ') + ((r.aliases || []).length ? ' (renamed: the device id tells it is one host)' : '')],
        ['Device id', r.device_id ? h('span', { class: 'fl-id', text: r.device_id }) : h('span', { class: 'muted', text: 'none: told by its name only, so a rename would make it a new host' })],
        ['First report', clock(r.first_seen)],
        ['Newest report', r.file],
        ['Gateway', r.has_gateway ? F.num(r.requests) + ' requests, ' + F.num(r.rejected) + ' refused' : ''],
      ].filter(([, v]) => v !== '' && v != null);
      const kv = h('dl', { class: 'kv' }, idRows.map(([k, v]) => [h('dt', { text: k }), h('dd', { class: k === 'Newest report' ? 'mono' : null }, v)]));

      const agents = d.host.agents;
      const agentTable = agents.length ? h('div', { class: 'table-wrap' }, h('table', {}, h('caption', { class: 'sr-only', text: 'Agents in the newest report of the host' }),
        h('thead', {}, h('tr', {}, ['Verdict', 'Agent', 'Process', 'Owner and tag', 'Account'].map((c) => h('th', { scope: 'col', text: c })))),
        h('tbody', {}, agents.slice(0, 300).map((a) => h('tr', {},
          td('Verdict', [badge(a.verdict), a.reason ? AT.reasonEl(a.reason, 'cell-reason') : null], 'cell-first'),
          td('Agent', h('div', { class: 'cell-main', text: a.agent })),
          td('Process', [h('div', { text: a.process || '' }), h('div', { class: 'cell-sub', text: 'pid ' + a.pid })]),
          td('Owner and tag', [h('div', { text: a.owner || '' }), a.tag_id ? h('div', { class: 'cell-sub tagid', title: a.tag_id, text: shortId(a.tag_id) }) : null]),
          td('Account', a.account || ''))))))
        : h('p', { class: 'fl-empty', text: 'The newest report of this host lists no agent.' });

      const history = d.host.history;
      const histRows = history.map((o, i) => {
        const next = history[i + 1];
        const renamed = next && next.name !== o.name ? 'named ' + o.name + ' (was ' + next.name + ' before)' : '';
        return h('li', {}, h('span', {}, timeEl(o.time)), F.mix(o), h('span', { class: 'fl-hist-c' }, F.counts(o), renamed ? h('span', { class: 'fl-renamed', text: renamed }) : null));
      });
      const histLimit = 40;
      const histList = h('ul', { class: 'fl-hist' }, histRows.slice(0, histLimit));
      const histMore = history.length > histLimit
        ? h('div', { class: 'fl-more' }, button('Show ' + (history.length - histLimit) + ' older reports', () => { histList.replaceChildren(...histRows); histMore.remove(); }))
        : null;

      slot.replaceChildren(
        h('a', { class: 'fl-back', href: '#/hosts' }, icon('chevron', 14), 'All hosts'),
        tiles,
        F.card('h-agents', 'Agents on this host', 'As of the newest report.', null, agentTable),
        h('div', { class: 'fl-grid' },
          F.card('h-ident', 'Identity', null, null, h('div', { class: 'card-body' }, kv)),
          F.card('h-hist', 'Reports', d.host.history_more ? plural(d.host.snapshots, 'report') + ', the newest ' + history.length + ' listed' : plural(d.host.snapshots, 'report') + ', newest first', null, histList, histMore || '')));
    }

    return (d) => {
      if (d && d.unconfigured) { data = null; F.notConfigured(head, slot); return; }
      if (d.mode === 'missing') {
        head.sub.textContent = '';
        slot.replaceChildren(h('a', { class: 'fl-back', href: '#/hosts' }, icon('chevron', 14), 'All hosts'),
          emptyState('No such host', 'The fleet directory has no host with this key. It may have been removed, or it was one of two hosts that were joined by their names.', null, { icon: 'search' }));
        return;
      }
      // The page paints the last data it had at once; data of the list must not replace a host that was asked for
      // (and must not rewrite the address), nor the reverse.
      const wantsHost = route().params.has('host');
      if (wantsHost !== (d.mode === 'host')) return;
      if (d.mode === 'host') { list = null; renderHost({ host: d.host }); return; }
      data = d;
      const hosts = d.hosts.hosts;
      head.el.querySelector('h1').textContent = 'Hosts';
      if (!hosts.length) {
        head.sub.textContent = '';
        slot.replaceChildren(F.noReports({ dir: 'the fleet directory' }));
        list = null;
        return;
      }
      head.sub.textContent = plural(hosts.length, 'host') + ' in the fleet directory. A host is one machine: its device id tells it from another with the same name, and keeps it one when it is renamed.';
      if (!list || !slot.contains(list.toolbar)) {
        list = buildList();
        slot.replaceChildren(list.toolbar, list.wrap);
      }
      renderList();
    };
  }

  AT.routes.hosts = { title: 'Hosts', load: loadHosts, refreshMs: 30000, mount: mountHosts };
})();
