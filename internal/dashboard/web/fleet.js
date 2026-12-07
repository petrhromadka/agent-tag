// agent-tag dashboard: the Fleet page and the Changes page, and what the Hosts page shares with them
// (verdict mix bars, staleness chips, the day-by-day chart).
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// The data is a directory of reports that hosts drop (agent-tag dashboard --fleet <dir>); the server
// reads it, tells hosts apart by their stable device id, and answers /api/fleet, /api/fleet/hosts,
// /api/fleet/host and /api/fleet/changes. Nothing here changes anything.
'use strict';

(() => {
  const AT = window.AT;
  const { h, icon, CAT, badge, tone, ago, clock, shortId, plural, api, root, route, pageHead, emptyState, button } = AT;
  const SVG = 'http://www.w3.org/2000/svg';

  // The verdicts of a tally, worst first, with the member of the payload and the dashboard category.
  const CLASSES = [
    { member: 'invalid', cat: 'claim-invalid', word: 'claim invalid' },
    { member: 'untagged', cat: 'untagged', word: 'untagged' },
    { member: 'other', cat: 'other-owner', word: 'other owner' },
    { member: 'verified', cat: 'verified', word: 'verified' },
    { member: 'mine', cat: 'mine', word: 'mine' },
  ];

  const nf = new Intl.NumberFormat();
  const num = (n) => nf.format(n || 0);
  const dayShort = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
  const dayLong = new Intl.DateTimeFormat(undefined, { weekday: 'short', month: 'short', day: 'numeric', timeZone: 'UTC' });

  function dayDate(day) { return new Date(day + 'T12:00:00Z'); }
  function fmtDay(day) { return dayShort.format(dayDate(day)); }

  // hostIcon is a small monitor: the icon set of the dashboard has none for a machine.
  function hostIcon(size) {
    const svg = document.createElementNS(SVG, 'svg');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('width', size || 14);
    svg.setAttribute('height', size || 14);
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    const p = document.createElementNS(SVG, 'path');
    p.setAttribute('d', 'M2.5 3h11v7.5h-11zM6 13.5h4M8 10.5v3');
    for (const [k, v] of [['fill', 'none'], ['stroke', 'currentColor'], ['stroke-width', '1.8'], ['stroke-linecap', 'round'], ['stroke-linejoin', 'round']]) p.setAttribute(k, v);
    svg.append(p);
    return svg;
  }

  function hostHref(key) { return '#/hosts?host=' + encodeURIComponent(key); }
  function hostLink(key, name) { return h('a', { class: 'fl-hostlink', href: hostHref(key), text: name }); }

  function attention(t) { return (t.invalid || 0) + (t.untagged || 0) + (t.other || 0); }

  // mix draws the verdicts of a tally as one bar: a segment per verdict, wide as its count. The bar is a
  // picture; the label says the numbers in words, and the lists next to it say them in text.
  function mix(t, large) {
    const parts = CLASSES.filter((c) => t[c.member] > 0);
    const total = parts.reduce((s, c) => s + t[c.member], 0);
    const bar = h('span', { class: 'fl-mix' + (large ? ' fl-mix-lg' : ''), role: 'img' });
    if (!total) {
      bar.dataset.empty = '1';
      bar.setAttribute('aria-label', 'No agents');
      return bar;
    }
    bar.setAttribute('aria-label', plural(total, 'agent') + ': ' + parts.map((c) => t[c.member] + ' ' + c.word).join(', '));
    for (const c of parts) {
      const seg = h('span', { class: 'fl-seg', 'data-cat': c.cat });
      seg.style.flexGrow = t[c.member];
      bar.append(seg);
    }
    return bar;
  }

  // counts says the needing-attention numbers of a tally in words ("2 claim invalid, 1 untagged").
  function counts(t) {
    const parts = CLASSES.slice(0, 3).filter((c) => t[c.member] > 0);
    if (!parts.length) return h('div', { class: 'fl-counts', text: t.total ? 'nothing needs a look' : 'no agents' });
    return h('div', { class: 'fl-counts' }, parts.map((c) => h('span', {}, h('b', { text: t[c.member] }), ' ' + c.word)));
  }

  function staleChip(stale) {
    if (stale === 'current') return tone('good', 'Current', 'Reported within half the silent-after window');
    if (stale === 'late') return tone('warn', 'Late', 'Reported within the silent-after window, but not recently');
    return tone('bad', 'Silent', 'Has not reported within the silent-after window');
  }

  const SETUP = 'agent-tag snapshot --out /srv/fleet/        # on every host, from cron or a timer\nagent-tag dashboard --fleet /srv/fleet/';

  function notConfigured(head, slot) {
    head.sub.textContent = 'The reports of many hosts, with history.';
    slot.replaceChildren(emptyState('No fleet directory given',
      'Hosts write a snapshot of their agents into one directory (a file share, rsync, a CI artifact), and the dashboard reads it. Run the first command on each host, then start the dashboard on the directory:',
      SETUP, { icon: 'inbox' }));
  }

  function noReports(over) {
    // One empty state for the region, with its freshness: when the directory was last looked at.
    const checked = over.now && !AT.unset(over.now) ? ' Looked ' + clock(over.now) + '.' : '';
    return emptyState('The directory holds no reports yet', over.dir + ' has no scan, reconcile or snapshot file.' + checked + ' A host writes one with:',
      'agent-tag snapshot --out ' + over.dir, { icon: 'inbox' });
  }

  function card(id, title, sub, actions, ...body) {
    return h('section', { class: 'card', 'aria-labelledby': id },
      h('div', { class: 'card-head' }, h('div', {}, h('h2', { id, tabindex: '-1', text: title }), sub ? h('p', { class: 'fl-sub', text: sub }) : null), actions || null),
      ...body);
  }

  function windowText(seconds) {
    const hrs = Math.round(seconds / 3600);
    return hrs % 24 === 0 && hrs >= 48 ? hrs / 24 + ' days' : hrs + ' hours';
  }

  // ---------- the day-by-day chart ----------

  let chartSeq = 0;

  // stackChart draws one stacked column per day. series are drawn bottom to top; each has a key, the
  // dashboard category its colour comes from, a word for the legend, and get(day) for its height. A series
  // marked hatch is also hatched, so it never depends on colour alone. The chart is drawn at the width it
  // has (and again when that changes), so its text is never scaled down; it reads out the day under the
  // pointer, or the day the arrow keys moved to.
  function stackChart(o) {
    const id = 'flc' + ++chartSeq;
    const box = h('div', { class: 'fl-chart', tabindex: '0', role: 'group', 'aria-label': o.label + ' Use the left and right arrow keys to read each day.' });
    const readout = h('p', { class: 'fl-readout', 'aria-live': 'polite' });
    let days = o.days;
    let sel = days.length - 1;
    let series = o.series;
    let width = 0;

    function niceMax(v) {
      if (v <= 4) return 4;
      const p = Math.pow(10, Math.floor(Math.log10(v)));
      for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
      return 10 * p;
    }
    const total = (d) => series.reduce((s, x) => s + x.get(d), 0);

    function say() {
      const d = days[sel];
      if (!d) { readout.textContent = ''; return; }
      readout.replaceChildren(h('strong', { text: fmtDay(d.day) + ': ' }), o.readout(d));
    }

    function draw() {
      const w = Math.max(260, Math.floor(box.clientWidth));
      const narrow = w < 480;
      const hgt = narrow ? 170 : 190;
      const m = { l: 44, r: 6, t: 10, b: 26 };
      const pw = w - m.l - m.r, ph = hgt - m.t - m.b;
      const svg = document.createElementNS(SVG, 'svg');
      svg.setAttribute('viewBox', '0 0 ' + w + ' ' + hgt);
      svg.setAttribute('width', w);
      svg.setAttribute('height', hgt);
      svg.setAttribute('aria-hidden', 'true');
      svg.setAttribute('focusable', 'false');
      const el = (name, attrs, parent) => {
        const n = document.createElementNS(SVG, name);
        for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
        (parent || svg).append(n);
        return n;
      };
      const defs = el('defs');
      const pat = el('pattern', { id: id + '-hatch', width: 6, height: 6, patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)' }, defs);
      el('line', { x1: 0, y1: 0, x2: 0, y2: 6, class: 'fl-hatch-line' }, pat);

      const peak = niceMax(Math.max(1, ...days.map(total)));
      const y = (v) => m.t + ph - (v / peak) * ph;
      const n = Math.max(1, days.length);
      const step = pw / n;
      const bw = Math.max(2, Math.min(40, step - (step > 8 ? 2 : 1)));

      for (const t of [0, peak / 2, peak]) {
        el('line', { x1: m.l, x2: w - m.r, y1: y(t), y2: y(t), class: t === 0 ? 'fl-axis' : 'fl-grid-l' });
        const lab = el('text', { x: m.l - 8, y: y(t) + 4, 'text-anchor': 'end' });
        lab.textContent = num(Math.round(t));
      }
      if (days[sel]) el('rect', { x: m.l + sel * step, y: m.t, width: step, height: ph, class: 'fl-sel' });
      days.forEach((d, i) => {
        let acc = 0;
        const x = m.l + i * step + (step - bw) / 2;
        for (const s of series) {
          const v = s.get(d);
          if (!v) continue;
          const top = y(acc + v), bottom = y(acc);
          el('rect', { x, y: top, width: bw, height: Math.max(1, bottom - top), 'data-cat': s.cat });
          if (s.hatch) el('rect', { x, y: top, width: bw, height: Math.max(1, bottom - top), fill: 'url(#' + id + '-hatch)' });
          acc += v;
        }
      });
      if (days[sel]) el('line', { x1: m.l + sel * step + step / 2, x2: m.l + sel * step + step / 2, y1: m.t, y2: m.t + ph, class: 'fl-cursor' });
      // Day labels: as many as fit, always the first and the last.
      const every = Math.max(1, Math.ceil(days.length / Math.max(2, Math.floor(pw / 64))));
      days.forEach((d, i) => {
        if (i % every !== 0 && i !== days.length - 1) return;
        if (i !== days.length - 1 && days.length - 1 - i < every) return;
        const t = el('text', { x: m.l + i * step + step / 2, y: hgt - 7, 'text-anchor': i === 0 ? 'start' : i === days.length - 1 ? 'end' : 'middle' });
        t.textContent = fmtDay(d.day);
      });
      box.replaceChildren(svg);
      width = w;
    }

    function pick(i) {
      sel = Math.max(0, Math.min(days.length - 1, i));
      draw();
      say();
    }
    function at(e) {
      const r = box.getBoundingClientRect();
      const m = { l: 44, r: 6 };
      const step = (r.width - m.l - m.r) / Math.max(1, days.length);
      return Math.floor((e.clientX - r.left - m.l) / step);
    }
    box.addEventListener('pointermove', (e) => { const i = at(e); if (i >= 0 && i < days.length && i !== sel) pick(i); });
    box.addEventListener('pointerdown', (e) => { const i = at(e); if (i >= 0 && i < days.length) pick(i); });
    box.addEventListener('keydown', (e) => {
      const k = { ArrowLeft: sel - 1, ArrowRight: sel + 1, Home: 0, End: days.length - 1 }[e.key];
      if (k === undefined) return;
      e.preventDefault();
      pick(k);
    });
    if (window.ResizeObserver) {
      let raf = 0;
      new ResizeObserver(() => {
        if (!box.isConnected || Math.floor(box.clientWidth) === width) return;
        cancelAnimationFrame(raf);
        raf = requestAnimationFrame(draw);
      }).observe(box);
    }

    return {
      box,
      readout,
      set(newDays, newSeries) {
        const keep = days[sel] && days[sel].day;
        days = newDays;
        if (newSeries) series = newSeries;
        const j = days.findIndex((d) => d.day === keep);
        sel = j >= 0 && j !== days.length - 1 ? j : days.length - 1;
        draw();
        say();
      },
      draw() { draw(); say(); },
    };
  }

  // segmented is a row of buttons of which one is pressed: a choice that changes what the page shows.
  function segmented(label, items, current, onPick) {
    const group = h('div', { class: 'chips', role: 'group', 'aria-label': label });
    const buttons = items.map((it) => {
      const b = h('button', { type: 'button', class: 'chip', 'aria-pressed': String(it.key === current), text: it.label });
      b.addEventListener('click', () => onPick(it.key));
      b._key = it.key;
      group.append(b);
      return b;
    });
    return { el: group, set(key) { for (const b of buttons) b.setAttribute('aria-pressed', String(b._key === key)); } };
  }

  function legend(items) {
    return h('ul', { class: 'fl-legend' }, items.map(([cat, word]) => h('li', {}, h('span', { class: 'fl-key', 'data-cat': cat }), word)));
  }

  // ---------- the Fleet page ----------

  let trendDays = 30;

  function previousDay(nowIso) {
    const t = new Date(nowIso);
    t.setUTCDate(t.getUTCDate() - 1);
    return t.toISOString().slice(0, 10);
  }

  async function loadFleet() {
    const over = await api('/api/fleet?days=' + trendDays);
    let recent = null;
    if (over.hosts.total > 0 && over.days.length > 1) {
      recent = await api('/api/fleet/changes?from=' + previousDay(over.now) + '&to=latest').catch(() => null);
    }
    return { over, recent };
  }

  function bannerModel(over) {
    const t = over.totals, hs = over.hosts;
    const reporting = hs.current + hs.late;
    const bits = [];
    if (t.invalid) bits.push(t.invalid + ' claim invalid');
    if (t.untagged) bits.push(t.untagged + ' untagged');
    if (t.other) bits.push(t.other + ' of other owners');
    const quiet = hs.silent ? plural(hs.silent, 'host') + ' went silent' : '';
    if (!over.hosts.total) return { tone: 'idle', icon: 'inbox', title: 'No reports yet', sub: 'The directory has no host report.', segs: [] };
    const segs = CLASSES.filter((c) => t[c.member] > 0).map((c) => [c.cat, t[c.member]]);
    if (!hs.attention && !hs.silent) {
      return { tone: 'good', icon: 'check', title: 'All ' + num(t.total) + ' agents on ' + plural(reporting, 'host') + ' are accounted for',
        sub: 'Every report shows only verified agents.', segs };
    }
    const title = hs.attention
      ? num(hs.attention) + ' of ' + plural(reporting, 'reporting host') + ' ' + (hs.attention === 1 ? 'has' : 'have') + ' agents that need a look'
      : plural(hs.silent, 'host') + ' went silent';
    return {
      tone: t.invalid ? 'bad' : 'warn', icon: t.invalid ? 'x' : 'bang', title,
      sub: [bits.length ? bits.join(', ') + ' across the fleet.' : '', quiet ? quiet + '.' : ''].filter(Boolean).join(' '),
      segs, action: { href: '#/hosts?v=attention', text: 'Hosts to look at' },
    };
  }

  function mountFleet() {
    const head = pageHead('Fleet', '');
    const slot = h('div', { class: 'fl-page' });
    root.append(head.el, slot);
    let data = null;
    let chart = null;
    let mode = 'attention';
    let table = false;

    const seriesFor = (m) => {
      const s = m === 'all'
        ? [['claim-invalid', 'Claim invalid'], ['untagged', 'Untagged'], ['other-owner', 'Other owner'], ['verified', 'Verified'], ['mine', 'Mine']]
        : [['claim-invalid', 'Claim invalid'], ['untagged', 'Untagged'], ['other-owner', 'Other owner']];
      const member = { mine: 'mine', verified: 'verified', 'other-owner': 'other', untagged: 'untagged', 'claim-invalid': 'invalid' };
      return s.map(([cat, word]) => ({ key: cat, cat, word, get: (d) => d[member[cat]] || 0 }));
    };

    function bannerEl(over) {
      const bm = bannerModel(over);
      // The posture card of the Overview (overview.css), for the fleet: the sentence, the action, the
      // agents of the fleet as one stacked bar, and where the numbers come from.
      const box = h('section', { class: 'card ov-posture fl-posture', 'data-tone': bm.tone, role: 'status' },
        h('div', { class: 'ov-p-main' },
          h('span', { class: 'ov-p-icon', 'aria-hidden': 'true' }, icon(bm.icon, 22)),
          h('div', { class: 'ov-p-text' }, h('h2', { class: 'ov-p-title', text: bm.title }), h('p', { class: 'ov-p-sub', text: bm.sub })),
          bm.action ? h('div', { class: 'ov-p-act' }, h('a', { class: 'btn btn-primary ov-p-btn', href: bm.action.href }, bm.action.text, icon('forward', 15))) : null));
      const body = h('div', { class: 'fl-p-body' });
      if (bm.segs.length) {
        const bar = h('div', { class: 'fl-pbar', role: 'img', 'aria-label': bm.segs.map(([c, n]) => n + ' ' + CAT[c].label.toLowerCase()).join(', ') });
        for (const [c, n] of bm.segs) {
          const seg = h('span', { class: 'fl-pseg', 'data-cat': c });
          seg.style.flexGrow = n;
          bar.append(seg);
        }
        body.append(bar);
      }
      const when = over.last && !AT.unset(over.last) ? 'Newest report ' + ago(over.last) + ' (' + clock(over.last) + ')' : '';
      body.append(h('p', { class: 'fl-p-foot muted', title: window.ATTime.note(), text: [num(over.reports) + (over.reports === 1 ? ' report' : ' reports'), plural(over.hosts.total, 'host'), when].filter(Boolean).join(' · ') + '. Silent after ' + windowText(over.window) + '.' }));
      box.append(body);
      return box;
    }

    function tilesEl(over) {
      const hs = over.hosts, t = over.totals, w = over.hosts_with;
      const mk = (cat, label, n, sub, href, ic) => {
        const a = h(href ? 'a' : 'div', { class: 'fl-tile' + (n === 0 ? ' is-zero' : ''), 'data-cat': cat || null, href: href || null },
          h('div', { class: 'fl-tile-n', text: num(n) }),
          h('div', { class: 'fl-tile-l' }, ic === 'host' ? hostIcon(14) : ic ? icon(ic, 14) : null, label),
          sub ? h('div', { class: 'fl-tile-s', text: sub }) : null);
        if (!n && cat) a.dataset.zero = '1';
        return a;
      };
      const tiles = [mk('', 'Hosts', hs.total, hs.current + ' current · ' + hs.late + ' late · ' + hs.silent + ' silent', '#/hosts', 'host')];
      const on = (n) => (n === 1 ? 'on 1 host' : 'on ' + num(n) + ' hosts');
      const link = { invalid: '#/hosts?v=invalid', untagged: '#/hosts?v=untagged', other: '#/hosts?v=other' };
      for (const c of CLASSES) tiles.push(mk(c.cat, CAT[c.cat].label, t[c.member], t[c.member] ? on(w[c.member]) : '', link[c.member], CAT[c.cat].icon));
      return h('div', { class: 'fl-tiles' }, tiles);
    }

    function trendCard(over) {
      const days = over.trend;
      const chips = segmented('Days shown', [{ key: '14', label: '14 days' }, { key: '30', label: '30 days' }, { key: '90', label: '90 days' }], String(trendDays), async (k) => {
        trendDays = Number(k);
        chips.set(k);
        try {
          const fresh = await api('/api/fleet?days=' + trendDays);
          data.over.trend = fresh.trend;
          data.over.gateway = fresh.gateway;
          render();
        } catch (e) { /* the page keeps what it shows; the next refresh reports the error */ }
      });
      const modes = segmented('Chart', [{ key: 'attention', label: 'Needing a look' }, { key: 'all', label: 'All agents' }], mode, (k) => {
        mode = k;
        modes.set(k);
        chart.set(chart.box._days, seriesFor(mode));
        legendBox.replaceChildren(legendFor());
      });

      chart = stackChart({
        days, series: seriesFor(mode),
        label: 'Agents per verdict at the end of each day.',
        readout: (d) => h('span', {}, plural(d.hosts, 'host') + ' reporting' + (d.quiet ? ' (' + d.quiet + ' quiet)' : '') + ' · ' + plural(d.total, 'agent') + ': '
          + CLASSES.map((c) => d[c.member] + ' ' + c.word).join(', ')),
      });
      chart.box._days = days;
      const legendBox = h('div');
      const legendFor = () => legend(seriesFor(mode).map((s) => [s.cat, s.word]));
      legendBox.append(legendFor());

      const tbl = h('div', { class: 'fl-tabletbl', hidden: !table },
        h('table', { class: 'dense' }, h('caption', { class: 'sr-only', text: 'The fleet at the end of each day' }),
          h('thead', {}, h('tr', {}, ['Day', 'Hosts', 'Quiet', 'Reports', 'Claim invalid', 'Untagged', 'Other owner', 'Verified', 'Mine'].map((c, i) => h('th', { scope: 'col', class: i ? 'ta-r' : null, text: c })))),
          h('tbody', {}, days.slice().reverse().map((d) => h('tr', {}, h('th', { scope: 'row', text: fmtDay(d.day) }),
            [d.hosts, d.quiet, d.reports, d.invalid, d.untagged, d.other, d.verified, d.mine].map((v) => h('td', { class: 'ta-r', text: num(v) })))))));
      const toggle = button(table ? 'Hide the table' : 'Show as a table', () => {
        table = !table;
        tbl.hidden = !table;
        toggle.textContent = table ? 'Hide the table' : 'Show as a table';
        toggle.setAttribute('aria-expanded', String(table));
      }, { ghost: true });
      toggle.setAttribute('aria-expanded', String(table));

      const el = card('h-trend', 'Verdicts over time', 'The fleet at the end of each day: the newest report of each host that reported within ' + windowText(over.window) + '.', null,
        h('div', { class: 'fl-chartbar' }, modes.el, chips.el),
        h('div', { class: 'fl-chartbox' }, chart.box), chart.readout,
        h('div', { class: 'fl-chartfoot' }, legendBox, toggle), tbl);
      // The chart needs its width: draw once it is in the page.
      requestAnimationFrame(() => chart.draw());
      return el;
    }

    function gatewayCard(over) {
      const g = over.gateway;
      if (!g || !g.days.length) return null;
      const days = g.days;
      const series = [
        { key: 'ok', cat: 'through', word: 'Let through', get: (d) => d.forwarded + d.errors },
        { key: 'refused', cat: 'refused', word: 'Refused', hatch: true, get: (d) => d.rejected },
      ];
      const c = stackChart({
        days, series, label: 'Gateway requests per day.',
        readout: (d) => h('span', { text: plural(d.requests, 'request') + ': ' + d.forwarded + ' let through, ' + d.rejected + ' refused' + (d.errors ? ', ' + d.errors + ' errors' : '') }),
      });
      requestAnimationFrame(() => c.draw());
      return card('h-gw', 'Model API traffic', num(g.requests) + ' requests in the gateway logs of the directory, ' + num(g.rejected) + ' refused.', null,
        h('div', { class: 'fl-chartbox' }, c.box), c.readout,
        h('div', { class: 'fl-chartfoot' }, legend([['through', 'Let through'], ['refused', 'Refused (hatched)']])));
    }

    // The cloud agents belong to no host: their sessions come from the audit log of a GitHub organisation and
    // from commits, so they get a card of their own with the verdicts of the sessions.
    function cloudCard(over) {
      const c = over.cloud;
      if (!c) return null;
      const tally = { total: c.sessions, invalid: c.claim_invalid, untagged: c.untagged, other: c.other_owner, verified: c.verified - c.mine, mine: c.mine };
      const sessionRows = c.rows.map((r) => h('li', {}, h('div', { class: 'fl-row fl-cloud-row' },
        h('span', { class: 'fl-row-t' }, r.agent || 'unknown agent'),
        h('span', { class: 'fl-row-n fl-cloud-v' }, badge(r.verdict === 'verified' && r.mine ? 'mine' : r.verdict)),
        h('span', { class: 'fl-row-s', text: [r.repos || 'no repository named', r.requester ? 'asked by ' + r.requester : '', r.reason ? AT.reasonTitle(r.reason) : '', r.owner ? 'tag of ' + r.owner : ''].filter(Boolean).join(' · ') }))));
      const repoRows = c.repo_rows.map((r) => h('li', {}, h('div', { class: 'fl-row' },
        h('span', { class: 'fl-row-t', text: r.repo }),
        h('span', { class: 'fl-row-n' }, num(r.sessions), h('small', { text: r.sessions === 1 ? 'session' : 'sessions' })),
        h('span', { class: 'fl-row-s', text: r.attention ? r.attention + ' need a look' : 'nothing needs a look' }))));
      const more = c.more ? h('p', { class: 'fl-hint', text: 'and ' + plural(c.more, 'more session') + ': the report lists them all.' }) : null;
      const none = c.no_identity.length ? h('p', { class: 'fl-hint', text: 'No identity documented by their vendors, so no tag can bind them: ' + c.no_identity.join(', ') + '.' }) : null;
      return card('h-cloud', 'Cloud agents', plural(c.sessions, 'session') + ' in ' + plural(c.repos, 'repository', 'repositories') + (c.commits ? ' and ' + plural(c.commits, 'commit') : '')
        + ', from the audit log and the commits that the reports were built from. They run on no host.', null,
        h('div', { class: 'fl-cloud-mix' }, mix(tally, true), counts(tally)),
        h('div', { class: 'fl-grid fl-cloud-grid' },
          h('div', {}, sessionRows.length ? h('ul', { class: 'fl-rows' }, sessionRows) : h('p', { class: 'fl-empty', text: 'No session.' }), more),
          h('div', {}, repoRows.length ? h('ul', { class: 'fl-rows' }, repoRows) : h('p', { class: 'fl-empty', text: 'No repository.' }))),
        none);
    }

    function worstCard(over) {
      const rows = over.worst.map((r) => h('li', {}, h('a', { class: 'fl-row', href: hostHref(r.key) },
        h('span', { class: 'fl-row-t', text: r.name }), mix(r), h('span', { class: 'fl-row-s' }, counts(r)))));
      return card('h-worst', 'Hosts to look at first', 'Invalid claims first, then untagged and other owners.',
        h('a', { class: 'go', href: '#/hosts?v=attention', text: 'All ' + num(over.hosts.attention) + ' →' }),
        rows.length ? h('ul', { class: 'fl-rows' }, rows) : h('p', { class: 'fl-empty', text: 'No reporting host has an agent that needs a look.' }));
    }

    function spreadCard(id, title, sub, list, none, unit) {
      const rows = list.map((s) => h('li', {}, h('div', { class: 'fl-row' },
        h('span', { class: 'fl-row-t', text: s.name }),
        h('span', { class: 'fl-row-n' }, num(s.hosts), h('small', { text: s.hosts === 1 ? 'host' : 'hosts' })),
        h('span', { class: 'fl-row-s', text: (s.sample.length ? 'e.g. ' + s.sample.join(', ') : '') + (s.agents > s.hosts ? ' · ' + (unit === 'process' ? plural(s.agents, 'process', 'processes') : plural(s.agents, unit)) : '') }))));
      return card(id, title, sub, null, rows.length ? h('ul', { class: 'fl-rows' }, rows) : h('p', { class: 'fl-empty', text: none }));
    }

    function silentCard(over) {
      const hs = over.hosts;
      const rows = over.silent.map((r) => h('li', {}, h('a', { class: 'fl-row', href: hostHref(r.key) },
        h('span', { class: 'fl-row-t', text: r.name }), h('span', { class: 'fl-row-n' }, staleChip('silent')),
        h('span', { class: 'fl-row-s', text: 'last report ' + ago(r.last_seen) + ' · ' + plural(r.total, 'agent') + (attention(r) ? ', ' + attention(r) + ' needed a look' : '') }))));
      return card('h-silent', 'Gone quiet', 'Hosts with no report within ' + windowText(over.window) + ', longest first.',
        hs.silent > over.silent.length ? h('a', { class: 'go', href: '#/hosts?stale=silent', text: 'All ' + num(hs.silent) + ' →' }) : null,
        rows.length ? h('ul', { class: 'fl-rows' }, rows) : h('p', { class: 'fl-empty', text: 'Every host has reported within ' + windowText(over.window) + '.' }));
    }

    function recentCard(recent, over) {
      if (!recent) return null;
      const d = recent;
      const n = (list) => list.reduce((s, c) => s + (c.count || 1), 0);
      const bits = [
        [n(d.now_failing), 'tag' + (n(d.now_failing) === 1 ? '' : 's') + ' started failing', 'claim-invalid'],
        [n(d.new_untagged), 'new untagged agent' + (n(d.new_untagged) === 1 ? '' : 's'), 'untagged'],
        [n(d.new_foreign), 'new foreign tag' + (n(d.new_foreign) === 1 ? '' : 's'), 'other-owner'],
        [d.went_silent.length, 'host' + (d.went_silent.length === 1 ? '' : 's') + ' went silent', 'claim-invalid'],
        [d.added_hosts.length, 'new host' + (d.added_hosts.length === 1 ? '' : 's'), 'verified'],
      ].filter((b) => b[0] > 0);
      const from = previousDay(over.now);
      const body = bits.length
        ? h('ul', { class: 'fl-rows' }, bits.map(([k, word, cat]) => h('li', {}, h('a', { class: 'fl-row', href: '#/changes?from=' + from + '&to=latest' },
          h('span', { class: 'fl-row-t' }, badge(cat, word)), h('span', { class: 'fl-row-n', text: num(k) })))))
        : h('p', { class: 'fl-empty', text: 'Nothing changed since the end of ' + fmtDay(from) + '.' });
      const restarted = n(d.restarted_untagged || []);
      const note = restarted ? h('p', { class: 'fl-hint', text: plural(restarted, 'untagged agent') + ' restarted (not counted as new).' }) : null;
      return card('h-recent', 'Since yesterday', 'What changed since the end of ' + fmtDay(from) + ' (UTC).', h('a', { class: 'go', href: '#/changes', text: 'Compare any two days →' }), body, note);
    }

    function problemsCard(over) {
      if (!over.problems.length) return null;
      return card('h-prob', 'Problems', plural(over.skipped, 'file') + ' could not be used, and some reports list problems of their own. The verdicts do not cover what was skipped.', null,
        h('ul', { class: 'fl-problems' }, over.problems.map((p) => h('li', { text: p }))));
    }

    function render() {
      const over = data.over;
      head.sub.textContent = over.dir + ' · ' + num(over.reports) + (over.reports === 1 ? ' report' : ' reports') + ' from ' + plural(over.hosts.total, 'host');
      if (!over.hosts.total && over.cloud) {
        slot.replaceChildren(cloudCard(over), problemsCard(over) || '');
        return;
      }
      if (!over.hosts.total) {
        // The posture card and the empty state said the same twice: the empty state alone is the page.
        slot.replaceChildren(noReports(over), problemsCard(over) || '');
        return;
      }
      const parts = [
        bannerEl(over), tilesEl(over), trendCard(over),
        h('div', { class: 'fl-grid' }, worstCard(over), h('div', { class: 'fl-stack' }, recentCard(data.recent, over), silentCard(over))),
        h('div', { class: 'fl-grid' },
          spreadCard('h-untagged', 'Untagged on many hosts', 'Known agents that run without a tag, by how many hosts have them.', over.untagged, 'No reporting host runs an untagged agent.', 'process'),
          spreadCard('h-foreign', 'Tags of other owners', 'Valid tags of owners you trust that are not you.', over.foreign, 'No agent of another owner.', 'agent')),
        cloudCard(over), gatewayCard(over), problemsCard(over),
      ];
      slot.replaceChildren(...parts.filter(Boolean));
    }

    return (d) => {
      if (d && d.unconfigured) { data = null; notConfigured(head, slot); return; }
      data = d;
      render();
    };
  }

  // ---------- the Changes page ----------

  function utcDay(iso) { return String(iso).slice(0, 10); }

  function addDays(day, n) {
    const t = dayDate(day);
    t.setUTCDate(t.getUTCDate() + n);
    return t.toISOString().slice(0, 10);
  }

  async function loadChanges() {
    const over = await api('/api/fleet?days=14');
    if (!over.hosts.total) return { over, diff: null };
    const p = route().params;
    const to = p.get('to') || 'latest';
    const days = over.days;
    const today = utcDay(over.now);
    let from = p.get('from');
    if (!from) {
      const want = addDays(to === 'latest' ? today : to, -7);
      const oldest = days[days.length - 1];
      from = want < oldest ? oldest : want;
    }
    const diff = await api('/api/fleet/changes?from=' + encodeURIComponent(from) + '&to=' + encodeURIComponent(to));
    return { over, diff, from, to };
  }

  const FIRST_N = 60;

  function mountChanges() {
    const head = pageHead('What changed', '');
    const slot = h('div', { class: 'fl-page' });
    root.append(head.el, slot);
    const shown = {};

    function go(from, to) { location.hash = '#/changes?from=' + encodeURIComponent(from) + '&to=' + encodeURIComponent(to); }

    function picker(d) {
      const days = d.over.days;
      const today = utcDay(d.over.now);
      const fromSel = h('select', { id: 'chg-from', 'aria-label': 'Compare from' });
      const toSel = h('select', { id: 'chg-to', 'aria-label': 'Compare to' });
      const label = (day) => dayLong.format(dayDate(day));
      for (const day of days.slice().reverse()) fromSel.append(h('option', { value: day, text: label(day), selected: day === d.from }));
      toSel.append(h('option', { value: 'latest', text: 'Now', selected: d.to === 'latest' }));
      for (const day of days) if (day !== today || d.to !== 'latest') toSel.append(h('option', { value: day, text: label(day), selected: day === d.to }));
      fromSel.addEventListener('change', () => go(fromSel.value, toSel.value));
      toSel.addEventListener('change', () => go(fromSel.value, toSel.value));
      const oldest = days[days.length - 1];
      const preset = (n) => (addDays(today, -n) < oldest ? oldest : addDays(today, -n));
      const presets = [['Since yesterday', 1], ['Last 7 days', 7], ['Last 30 days', 30]];
      const chips = h('div', { class: 'chips', role: 'group', 'aria-label': 'Quick choices' }, presets.map(([word, n]) => {
        const from = preset(n);
        return h('button', { type: 'button', class: 'chip', 'aria-pressed': String(d.to === 'latest' && d.from === from), text: word, onclick: () => go(from, 'latest') });
      }));
      return h('section', { class: 'card', 'aria-label': 'Choose the two moments' },
        h('div', { class: 'fl-pick' },
          h('div', {}, h('label', { for: 'chg-from', text: 'From' }), fromSel),
          h('div', {}, h('label', { for: 'chg-to', text: 'To' }), toSel), chips),
        h('p', { class: 'fl-hint', text: 'A day means the end of that day (UTC): each host as of its newest report by then.' }));
    }

    function summary(diff) {
      const n = (list) => list.reduce((s, c) => s + (c.count || 1), 0);
      const items = [
        ['claim-invalid', 'Tags failing now', n(diff.now_failing), 'x'],
        ['untagged', 'New untagged', n(diff.new_untagged), 'bang'],
        ['other-owner', 'New foreign tags', n(diff.new_foreign), 'diamond'],
        ['claim-invalid', 'Hosts gone silent', diff.went_silent.length, 'offline'],
        ['verified', 'New hosts', diff.added_hosts.length + diff.returned.length, 'host'],
        ['mine', 'Resolved', n(diff.resolved_untagged) + n(diff.stopped_failing), 'check'],
      ];
      return h('div', { class: 'fl-tiles' }, items.map(([cat, label, v, ic]) => {
        const t = h('div', { class: 'fl-tile', 'data-cat': cat }, h('div', { class: 'fl-tile-n', text: num(v) }), h('div', { class: 'fl-tile-l' }, ic === 'host' ? hostIcon(14) : icon(ic, 14), label));
        if (!v) t.dataset.zero = '1';
        return t;
      }));
    }

    function deltaLine(diff) {
      const a = diff.old, b = diff.new;
      const pair = (x, y) => h('span', {}, h('b', { text: num(x) }), ' → ', h('b', { text: num(y) }));
      return h('div', { class: 'fl-delta' },
        h('span', {}, 'Hosts reporting ', pair(diff.old_hosts, diff.new_hosts)),
        h('span', {}, 'Agents ', pair(a.total, b.total)),
        h('span', {}, 'Needing a look ', pair(attention(a), attention(b))));
    }

    // restartedNote says which untagged agents only restarted: same host, product and account at both
    // moments, another process. They are in neither "new" nor "resolved", so the page says where they went.
    function restartedNote(diff) {
      const items = diff.restarted_untagged || [];
      const total = items.reduce((s, c) => s + (c.count || 1), 0) + ((diff.more || {}).restarted_untagged || 0);
      if (!total) return null;
      const names = items.slice(0, 8).map((c) => c.host + ' / ' + c.agent + (c.count > 1 ? ' (' + c.count + ')' : ''));
      return h('p', { class: 'fl-restarted fl-hint', 'data-testid': 'restarted' }, icon('clock', 14), ' ',
        h('strong', { text: plural(total, 'untagged agent') + ' restarted. ' }),
        'The same product ran for the same account on the same host at both moments, with another process id or start time, so it counts as neither new nor resolved' + (names.length ? ': ' + names.join(', ') + (items.length > names.length ? ', and more' : '') : '') + '.');
    }

    // list makes a card of rows; row(c) returns the three cells of one.
    function list(key, title, sub, tn, items, more, row) {
      const total = items.length + (more || 0);
      const limit = shown[key] || FIRST_N;
      const rows = items.slice(0, limit).map((c) => h('li', { class: 'fl-chg' }, row(c)));
      const foot = [];
      if (items.length > limit) {
        foot.push(h('div', { class: 'fl-more' }, button('Show ' + Math.min(FIRST_N * 2, items.length - limit) + ' more of ' + num(items.length - limit), () => {
          shown[key] = limit + FIRST_N * 2;
          renderBody();
        }, { primary: false })));
      }
      if (more) foot.push(h('p', { class: 'fl-hint', text: '... and ' + num(more) + ' more that this page does not list.' }));
      return h('section', { class: 'card fl-change', 'aria-labelledby': 'c-' + key },
        h('div', { class: 'card-head' }, h('div', {}, h('h2', { id: 'c-' + key, tabindex: '-1' }, tone(tn, title), h('span', { class: 'fl-n', text: num(total) })), h('p', { class: 'fl-sub', text: sub }))),
        h('ul', { class: 'fl-rows' }, rows), ...foot);
    }

    function hostCell(c) {
      return h('div', {}, hostLink(c.host_key, c.host), c.on_new_host ? h('div', { class: 'fl-chg-s', text: 'new host' }) : null);
    }
    function agentCell(c) {
      return h('div', {}, h('div', { text: c.agent + (c.count > 1 ? ' (' + c.count + ' processes)' : '') }),
        h('div', { class: 'fl-chg-s mono', text: [c.process && c.process !== c.agent ? c.process : '', c.tag_id ? shortId(c.tag_id) : ''].filter(Boolean).join(' · ') }));
    }
    const word = (b) => (AT.CAT[b] ? AT.CAT[b].label.toLowerCase() : b.replace(/-/g, ' '));
    const was = (b) => (b ? 'was ' + word(b) : 'was not there');
    function hostRowCells(c) {
      return [h('div', {}, hostLink(c.key, c.name)),
        h('div', { class: 'fl-chg-s', text: 'last report ' + clock(c.last_seen) + ' (' + ago(c.last_seen) + ')' }),
        h('div', { class: 'fl-chg-s', text: plural(c.total, 'agent') + (c.attention ? ', ' + c.attention + ' needing a look' : '') })];
    }

    function sections(diff) {
      const m = diff.more || {};
      return [
        diff.now_failing.length ? list('failing', 'Tags that started failing', 'A claim that held before and fails now, or a new claim that fails.', 'bad', diff.now_failing, m.now_failing,
          (c) => [hostCell(c), agentCell(c), h('div', {}, c.reason ? tone('bad', AT.reasonTitle(c.reason), c.reason) : null, h('div', { class: 'fl-chg-s', text: was(c.before) }))]) : null,
        diff.new_untagged.length ? list('untagged', 'New untagged agents', 'Known agents that run with no tag and were not there before.', 'warn', diff.new_untagged, m.new_untagged,
          (c) => [hostCell(c), agentCell(c), h('div', { class: 'fl-chg-s', text: was(c.before) })]) : null,
        diff.new_foreign.length ? list('foreign', 'New foreign tags', 'Valid tags of another owner that the host did not show before.', 'other', diff.new_foreign, m.new_foreign,
          (c) => [hostCell(c), agentCell(c), h('div', {}, badge('other-owner', c.owner || 'unknown owner'), c.new_owner ? h('div', { class: 'fl-chg-s', text: 'an owner not seen before' }) : null)]) : null,
        diff.went_silent.length ? list('silent', 'Hosts that went silent', 'Hosts that reported at the first moment and have not for the silent-after window at the second.', 'bad', diff.went_silent, m.went_silent, hostRowCells) : null,
        diff.added_hosts.length ? list('added', 'New hosts', 'Hosts that had never reported at the first moment.', 'info', diff.added_hosts, m.added_hosts, hostRowCells) : null,
        diff.returned.length ? list('returned', 'Hosts that came back', 'Hosts that had gone silent at the first moment and report again.', 'info', diff.returned, m.returned, hostRowCells) : null,
        diff.resolved_untagged.length ? list('fixed', 'Untagged agents that are gone or tagged now', 'Untagged at the first moment, not any more.', 'good', diff.resolved_untagged, m.resolved_untagged,
          (c) => [hostCell(c), agentCell(c), h('div', { class: 'fl-chg-s', text: c.before ? 'now ' + word(c.before) : 'no longer running' })]) : null,
        diff.stopped_failing.length ? list('stopped', 'Tags that stopped failing', 'Claims that failed at the first moment and hold, or are gone, at the second.', 'good', diff.stopped_failing, m.stopped_failing,
          (c) => [hostCell(c), agentCell(c), h('div', { class: 'fl-chg-s', text: c.reason ? AT.reasonTitle(c.reason) : '' })]) : null,
      ].filter(Boolean);
    }

    let last = null;
    function renderBody() {
      if (!last) return;
      const d = last;
      const diff = d.diff;
      const parts = [picker(d)];
      head.sub.textContent = 'From the end of ' + fmtDay(d.from) + ' to ' + (d.to === 'latest' ? 'now' : 'the end of ' + fmtDay(d.to)) + ' (UTC). The fleet is each host as of its newest report then.';
      parts.push(summary(diff), deltaLine(diff));
      const restarted = restartedNote(diff);
      if (restarted) parts.push(restarted);
      const secs = sections(diff);
      if (!secs.length) {
        parts.push(h('section', { class: 'card' }, h('div', { class: 'fl-clear' }, icon('check', 20), h('div', {}, h('strong', { text: 'Nothing changed. ' }), 'No new untagged agent, foreign tag or failing tag, and no host went silent between these two moments.'))));
      }
      parts.push(...secs);
      const focus = document.activeElement && document.activeElement.id;
      slot.replaceChildren(...parts);
      if (focus) { const again = document.getElementById(focus); if (again) again.focus({ preventScroll: true }); }
    }

    return (d) => {
      if (d && d.unconfigured) { last = null; notConfigured(head, slot); return; }
      if (!d.over.hosts.total) { head.sub.textContent = ''; slot.replaceChildren(noReports(d.over)); return; }
      last = d;
      renderBody();
    };
  }

  AT.fleet = { mix, counts, segmented, hostIcon, staleChip, hostHref, hostLink, num, fmtDay, attention, notConfigured, noReports, card, windowText, CLASSES };
  AT.routes.fleet = { title: 'Fleet', load: loadFleet, refreshMs: 30000, mount: mountFleet };
  AT.routes.changes = { title: 'What changed', load: loadChanges, refreshMs: 30000, mount: mountChanges };
})();
