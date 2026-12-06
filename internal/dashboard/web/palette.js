// agent-tag dashboard: the command palette, the keyboard help and the global shortcuts.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// Ctrl+K (Command+K on a Mac) or the search button in the rail opens a palette that finds pages,
// running agents (by name, pid, tag, owner, product or verdict) and tags, and runs a few actions.
// ? opens the list of shortcuts: the global ones and those the current page put in AT.pageKeys
// ([[keys], what] pairs, reset on every navigation). Both are <dialog> elements: they trap focus,
// close on Escape and give the focus back to where it was.
'use strict';

(() => {
  const AT = window.AT;
  const { h, icon, CAT, catOf, badge, tone, shortId, plural, api, app } = AT;

  const PAGES = [
    { key: '1', route: 'overview', label: 'Overview', icon: 'overview', sub: 'Fleet health at a glance' },
    { key: '2', route: 'agents', label: 'Agents', icon: 'agents', sub: 'Every agent running now, with its verdict' },
    { key: '3', route: 'tags', label: 'Tags', icon: 'tag', sub: 'Tags and revocations this machine knows' },
    { key: '4', route: 'launches', label: 'Launch log', icon: 'pulse', sub: 'Launches, refusals and attaches' },
    { key: '5', route: 'report', label: 'Reconcile', icon: 'shield', sub: 'A reconcile report from a file' },
    { key: '6', route: 'gateway', label: 'Gateway', icon: 'gateway', sub: 'A gateway log from a file' },
    { key: '7', route: 'fleet', label: 'Fleet', icon: 'fleet', sub: 'Snapshots of many machines, with --fleet' },
    { key: '8', route: 'hosts', label: 'Hosts', icon: 'hosts', sub: 'Every machine of the fleet and its agents' },
    { key: '9', route: 'changes', label: 'Changes', icon: 'changes', sub: 'What changed between two fleet snapshots' },
    { key: '0', route: 'approvals', label: 'Approvals', icon: 'approval', sub: 'Tool calls and routes held until a person approves' },
  ];
  const mac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '');
  const MOD = mac ? '⌘' : 'Ctrl';

  function typing(t) { return t && t.closest && t.closest('input, textarea, select, [contenteditable="true"], [contenteditable=""]'); }

  function go(hash) { if (location.hash !== hash) location.hash = hash; }

  // ---------- dialogs ----------

  let opener = null;
  function dialog(cls, label) {
    const d = h('dialog', { class: 'dlg ' + cls, 'aria-label': label });
    d.addEventListener('click', (e) => { if (e.target === d) d.close(); });   // a click on the backdrop
    d.addEventListener('close', () => {
      document.documentElement.classList.remove('dlg-open');
      if (opener && opener.isConnected) opener.focus({ preventScroll: true });
      opener = null;
    });
    document.body.append(d);
    return d;
  }

  function openDialog(d) {
    for (const o of document.querySelectorAll('dialog.dlg[open]')) if (o !== d) o.close();
    if (d.open) return;
    opener = document.activeElement;
    document.documentElement.classList.add('dlg-open');
    d.showModal();
  }

  // ---------- the palette ----------

  const pal = dialog('palette', 'Search or jump to');
  const listId = 'pal-list';
  const input = h('input', { type: 'text', class: 'pal-input', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': listId,
    'aria-autocomplete': 'list', 'aria-label': 'Search pages, agents and tags', placeholder: 'Search pages, agents, tags, pids…', autocomplete: 'off', spellcheck: 'false' });
  const list = h('ul', { class: 'pal-list', id: listId, role: 'listbox', 'aria-label': 'Results' });
  const status = h('p', { class: 'sr-only', role: 'status', 'aria-live': 'polite' });
  const foot = h('div', { class: 'pal-foot', 'aria-hidden': 'true' },
    h('span', {}, h('kbd', { text: '↑' }), h('kbd', { text: '↓' }), ' to move'),
    h('span', {}, h('kbd', { text: 'Enter' }), ' to open'),
    h('span', {}, h('kbd', { text: 'Esc' }), ' to close'));
  pal.append(h('div', { class: 'pal-head' }, h('span', { class: 'pal-icon' }, icon('search', 18)), input, h('kbd', { class: 'pal-esc', text: 'Esc' })),
    list, foot, status);

  let items = [];       // [{el, run}]
  let active = -1;
  let scan = null;
  let tags = null;

  async function refreshData() {
    const [s, t] = await Promise.all([api('/api/scan').catch(() => null), api('/api/tags').catch(() => null)]);
    if (s) scan = s;
    if (t) tags = t;
    if (pal.open) render();
  }

  function agentText(a) {
    const acc = a.account ? a.account.name || a.account.id || '' : '';
    return [a.name, a.pid, a.tag_id, a.owner, a.agent, a.kind, a.purpose, a.reason, a.catalog_agent, acc, CAT[catOf(a)].label].join(' ').toLowerCase();
  }

  function matcher(q) {
    const terms = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return (text) => terms.every((t) => text.includes(t));
  }

  function actions() {
    return [
      { label: app.live ? 'Pause live updates' : 'Resume live updates', icon: 'pause', sub: 'The data refreshes every 5 seconds while live', keys: ['p'],
        run: () => document.getElementById('live').click() },
      { label: 'Keyboard shortcuts', icon: 'keyboard', sub: 'Every key this page answers to', keys: ['?'], run: () => setTimeout(openHelp, 0) },
    ];
  }

  function render() {
    const q = input.value;
    const match = matcher(q);
    const groups = [];
    const pages = PAGES.filter((p) => match((p.label + ' ' + p.sub + ' ' + p.route).toLowerCase()));
    if (pages.length) groups.push(['Pages', pages.map((p) => ({ label: p.label, sub: p.sub, icon: p.icon, keys: [p.key], run: () => go('#/' + p.route) }))]);
    if (scan && scan.agents) {
      let as = scan.agents;
      if (q.trim()) as = as.filter((a) => match(agentText(a)));
      else as = as.filter((a) => ['claim-invalid', 'untagged'].includes(catOf(a)));
      as = as.slice().sort((a, b) => CAT[catOf(a)].rank - CAT[catOf(b)].rank || a.pid - b.pid);
      const n = as.length;
      if (n) {
        groups.push([q.trim() ? 'Agents' : 'Agents that need a look', as.slice(0, 7).map((a) => ({
          label: (a.name || 'agent') + ' · pid ' + a.pid,
          sub: [a.catalog_agent, a.owner, a.agent, a.tag_id ? shortId(a.tag_id) : 'no tag'].filter(Boolean).join(' · '),
          icon: 'agents', badge: badge(catOf(a)),
          run: () => go('#/agent?k=' + encodeURIComponent(AT.agentKey(a))),
        })).concat(n > 7 ? [{ label: 'Show all ' + n + ' in Agents', icon: 'forward', sub: q.trim() ? 'Search “' + q.trim() + '”' : 'Untagged and invalid claims',
          run: () => go('#/agents' + (q.trim() ? '?q=' + encodeURIComponent(q.trim()) : '')) }] : [])]);
      }
    }
    if (tags && q.trim()) {
      const ts = tags.filter((t) => match([t.agent, t.owner, t.id, t.kind, t.purpose, t.status].join(' ').toLowerCase()));
      if (ts.length) {
        groups.push(['Tags', ts.slice(0, 5).map((t) => ({
          label: (t.agent || 'tag') + ' · ' + (t.owner || 'no owner'), sub: shortId(t.id) + (t.purpose ? ' · ' + t.purpose : ''), icon: 'tag',
          badge: tone(t.status === 'valid' ? 'good' : t.status === 'revoked' ? 'bad' : 'neutral', t.status),
          run: () => go('#/tags?id=' + encodeURIComponent(t.id)),
        }))]);
      }
    }
    const acts = actions().filter((a) => match(a.label.toLowerCase()));
    if (acts.length) groups.push(['Actions', acts]);

    items = [];
    const kids = [];
    let gi = 0;
    for (const [title, rows] of groups) {
      const gid = 'pal-g' + gi++;
      kids.push(h('li', { class: 'pal-group', role: 'presentation', id: gid, text: title }));
      for (const r of rows) {
        const id = 'pal-o' + items.length;
        const el = h('li', { class: 'pal-item', role: 'option', id, 'aria-selected': 'false' },
          h('span', { class: 'pal-item-icon' }, icon(r.icon || 'chevron', 16)),
          h('span', { class: 'pal-item-text' }, h('span', { class: 'pal-item-label', text: r.label }), r.sub ? h('span', { class: 'pal-item-sub', text: r.sub }) : null),
          r.badge || null,
          r.keys ? h('span', { class: 'pal-item-keys', 'aria-hidden': 'true' }, r.keys.map((k) => h('kbd', { text: k }))) : null);
        const idx = items.length;
        el.addEventListener('click', () => choose(idx));
        el.addEventListener('mousemove', () => { if (active !== idx) select(idx, false); });
        items.push({ el, run: r.run });
        kids.push(el);
      }
    }
    if (!items.length) {
      kids.push(h('li', { class: 'pal-empty', role: 'presentation' },
        h('strong', { text: 'Nothing matches “' + q.trim() + '”.' }),
        h('span', { text: ' Agents match by name, pid, tag, owner, product or verdict; tags by agent, owner or id.' })));
    }
    list.replaceChildren(...kids);
    status.textContent = items.length ? plural(items.length, 'result') : 'No results';
    select(items.length ? 0 : -1, false);
  }

  function select(i, scroll) {
    if (active >= 0 && items[active]) items[active].el.setAttribute('aria-selected', 'false');
    active = i;
    if (i < 0) { input.removeAttribute('aria-activedescendant'); return; }
    const it = items[i];
    it.el.setAttribute('aria-selected', 'true');
    input.setAttribute('aria-activedescendant', it.el.id);
    if (scroll !== false) it.el.scrollIntoView({ block: 'nearest' });
  }

  function choose(i) {
    const it = items[i];
    if (!it) return;
    opener = null;   // the page we go to takes the focus
    pal.close();
    it.run();
  }

  input.addEventListener('input', render);
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!items.length) return;
      const step = e.key === 'ArrowDown' ? 1 : -1;
      select((active + step + items.length) % items.length);
    } else if (e.key === 'Home' && e.ctrlKey) { e.preventDefault(); select(0); }
    else if (e.key === 'End' && e.ctrlKey) { e.preventDefault(); select(items.length - 1); }
    else if (e.key === 'Enter') { e.preventDefault(); choose(active); }
  });

  function openPalette() {
    input.value = '';
    render();
    openDialog(pal);
    input.focus();
    refreshData();
  }

  // ---------- the keyboard help ----------

  const help = dialog('keys-dlg', 'Keyboard shortcuts');
  const helpBody = h('div', { class: 'keys-body' });
  const closeBtn = h('button', { type: 'button', class: 'dlg-close', 'aria-label': 'Close' }, icon('x', 16));
  closeBtn.addEventListener('click', () => help.close());
  help.append(h('div', { class: 'dlg-head' }, h('h2', { text: 'Keyboard shortcuts' }), closeBtn), helpBody);

  function keyList(rows) {
    return h('dl', { class: 'keys-list' }, rows.map(([keys, what]) => [
      h('dt', {}, keys.flatMap((k, i) => [i ? h('span', { class: 'or', text: 'or' }) : null, h('kbd', { text: k })])),
      h('dd', { text: what })]));
  }

  function openHelp() {
    const global = [
      [[MOD + ' K'], 'Search pages, agents and tags'],
      [['/'], 'Search this page (or open the palette)'],
      [['1 – 9'], 'Go to a page, in the order of the navigation'],
      [['p'], 'Pause or resume live updates'],
      [['?'], 'Show this list'],
      [['Esc'], 'Close a dialog, clear a search'],
    ];
    const page = AT.pageKeys || [];
    const name = (AT.routes[AT.route().name] || {}).title || 'This page';
    helpBody.replaceChildren(...[
      h('section', {}, h('h3', { text: 'Everywhere' }), keyList(global)),
      page.length ? h('section', {}, h('h3', { text: name }), keyList(page)) : null,
      h('p', { class: 'keys-note muted', text: 'Shortcuts stay quiet while you type in a search box.' })].filter(Boolean));
    openDialog(help);
    closeBtn.focus();
  }

  // ---------- wiring ----------

  document.getElementById('find').addEventListener('click', openPalette);
  document.getElementById('keys-btn').addEventListener('click', openHelp);

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (pal.open) pal.close(); else openPalette();
      return;
    }
    if (e.ctrlKey || e.metaKey || e.altKey || e.defaultPrevented) return;
    if (document.querySelector('dialog.dlg[open]') || typing(e.target)) return;
    const page = PAGES.find((p) => p.key === e.key);
    if (page) { e.preventDefault(); app.focusAfterNav = true; go('#/' + page.route); return; }
    if (e.key === '?') { e.preventDefault(); openHelp(); return; }
    if (e.key === 'p') { e.preventDefault(); document.getElementById('live').click(); return; }
    if (e.key === '/') {
      e.preventDefault();
      const box = document.querySelector('main input[type="search"]');
      if (box && box.offsetParent) { box.focus(); box.select(); } else openPalette();
    }
  });

  AT.openPalette = openPalette;
  AT.openHelp = openHelp;
})();
