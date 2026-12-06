// agent-tag dashboard: Overview page.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// The page answers one question: is every agent on this machine accounted for? It has a status
// banner, the five verdict tiles (links into the Agents page), a short "needs attention" list,
// tag health and the latest launch activity. Refreshes arrive every few seconds, so each region
// keeps a signature of what it shows and is rebuilt only when that changes; relative times are
// refreshed in place.
'use strict';

(() => {
  const AT = window.AT;
  const { h, icon, CATS, CAT, catOf, badge, tone, enforceInfo, parse, ago, timeEl, shortId, plural, basename, api, root, pageHead, notes } = AT;

  const HOUR = 3600 * 1000;
  const DAY = 24 * HOUR;
  const SOON_DAYS = 14; // a tag that expires within this many days is flagged
  const ATTN_MAX = 8;
  const RECENT_MAX = 8;
  const ACCOUNTED = ['mine', 'verified', 'other-owner'];

  const REASONS = {
    'launcher-not-genuine': 'The launcher is not a genuine agent-tag build',
    'unknown-tag': 'The tag is not known to this machine',
    'bad-signature': 'The tag signature does not verify',
    expired: 'The tag has expired',
    revoked: 'The tag is revoked',
    'not-yet-valid': 'The tag is not valid yet',
  };
  const BOUND_TO = { host: 'another host', user: 'another account', exe: 'another program', launch: 'another way of launching' };

  function reasonText(r) {
    if (!r) return '';
    if (REASONS[r]) return REASONS[r];
    if (r.startsWith('binding-mismatch:')) {
      const kind = r.slice('binding-mismatch:'.length);
      return 'The tag is bound to ' + (BOUND_TO[kind] || 'something else');
    }
    return r;
  }

  async function loadOverview() {
    const [scan, launches, tags, revoked] = await Promise.all([
      api('/api/scan'),
      api('/api/launches?limit=40').catch(() => null),
      api('/api/tags').catch(() => null),
      api('/api/revoked').catch(() => null),
    ]);
    return { scan, launches, tags, revoked };
  }

  // ---------- the model: plain data computed from the payloads ----------

  function agentLabel(a) { return a.catalog_agent || a.name || 'agent'; }

  function summarize(scan) {
    const agents = scan.agents || [];
    const counts = Object.fromEntries(CATS.map((c) => [c.key, 0]));
    for (const a of agents) counts[catOf(a)]++;
    const total = agents.length;
    // An agent whose tag lapsed since the launch is no longer accounted for, whatever it was.
    const lapsed = agents.filter((a) => a.enforce).sort((a, b) => a.pid - b.pid);
    const accounted = ACCOUNTED.reduce((n, k) => n + counts[k], 0) - lapsed.filter((a) => ACCOUNTED.includes(catOf(a))).length;
    return { agents, counts, total, accounted, lapsed, problems: scan.problems || [], notes: scan.notes || [] };
  }

  function daysLeft(iso, now) {
    const t = parse(iso);
    return t ? (t - now) / DAY : null;
  }

  function expiresIn(iso, now) {
    const ms = parse(iso) - now;
    if (ms < DAY) return 'in ' + plural(Math.max(1, Math.ceil(ms / HOUR)), 'hour');
    return 'in ' + plural(Math.ceil(ms / DAY), 'day');
  }

  function tagHealth(tags, revoked, now) {
    const t = { valid: 0, soon: [], expired: 0, revoked: 0, other: 0, total: tags.length, keys: 0, owners: [], revokedIds: (revoked || []).length };
    const kids = new Set();
    const owners = new Set();
    for (const g of tags) {
      kids.add(g.kid);
      if (g.owner) owners.add(g.owner);
      if (g.status === 'valid') {
        const left = daysLeft(g.expires, now);
        if (left != null && left <= SOON_DAYS) t.soon.push({ id: g.id, agent: g.agent, owner: g.owner, left: expiresIn(g.expires, now), at: parse(g.expires).getTime() });
        else t.valid++;
      } else if (g.status === 'expired') t.expired++;
      else if (g.status === 'revoked') t.revoked++;
      else t.other++;
    }
    t.soon.sort((a, b) => a.at - b.at);
    t.keys = kids.size;
    t.owners = [...owners].sort();
    return t;
  }

  function bannerModel(s, th) {
    const bad = s.counts['claim-invalid'];
    const untagged = s.counts.untagged;
    const segs = CATS.filter((c) => s.counts[c.key]).map((c) => [c.key, s.counts[c.key]]);
    const out = { segs, total: s.total };
    if (!s.total) {
      return { ...out, tone: 'idle', icon: 'ring', title: 'No agents are running', sub: 'There is nothing to account for right now. A new agent shows up here within a few seconds.' };
    }
    const tally = s.accounted + ' of ' + plural(s.total, 'agent') + ' accounted for';
    if (s.lapsed.length) {
      const n = s.lapsed.length;
      const idle = s.lapsed.some((x) => !x.enforce.outcome);
      return { ...out, tone: 'bad', icon: 'x', title: plural(n, 'agent') + (n === 1 ? ' runs' : ' run') + ' on a tag that no longer holds',
        sub: tally + '.' + (idle ? ' No "agent-tag watch --enforce" is acting on ' + (n === 1 ? 'it' : 'them') + '.' : ''),
        action: { text: 'Review the agents', href: '#/agents?q=enforce' } };
    }
    if (bad) {
      return { ...out, tone: 'bad', icon: 'x', title: plural(bad, 'tag claim') + (bad === 1 ? ' does' : ' do') + ' not hold',
        sub: tally + (untagged ? ', ' + untagged + ' untagged' : '') + '.',
        action: { text: 'Review invalid claims', href: '#/agents?cat=claim-invalid' } };
    }
    if (untagged) {
      return { ...out, tone: 'warn', icon: 'bang', title: plural(untagged, 'agent') + (untagged === 1 ? ' has' : ' have') + ' no tag',
        sub: tally + '.', action: { text: 'Review untagged agents', href: '#/agents?cat=untagged' } };
    }
    if (s.problems.length) {
      return { ...out, tone: 'warn', icon: 'bang', title: 'Verification is incomplete', sub: s.problems[0] + (s.problems.length > 1 ? ' (and ' + (s.problems.length - 1) + ' more)' : '') };
    }
    return { ...out, tone: 'good', icon: 'check', title: s.total === 1 ? 'The running agent is accounted for' : 'All ' + s.total + ' agents accounted for',
      sub: s.total === 1 ? 'It carries a valid tag.' : 'Every running agent carries a valid tag.' };
  }

  // attention lists what to look at, worst first. Untagged agents are grouped by product so that
  // twenty shells of one tool are one row.
  function attentionModel(s, th) {
    const items = [];
    for (const p of s.problems) items.push({ kind: 'tone', tone: 'bad', label: 'Problem', title: 'Verification problem', sub: p });
    for (const a of s.lapsed) {
      const e = enforceInfo(a);
      items.push({ kind: 'tone', tone: e.tone || 'warn', label: 'Enforcement', title: (a.name || 'agent') + ' (pid ' + a.pid + ')',
        sub: e.label, detail: e.text, href: '#/agents?q=' + a.pid });
    }
    const invalid = s.agents.filter((a) => catOf(a) === 'claim-invalid' && !a.enforce).sort((a, b) => a.pid - b.pid);
    for (const a of invalid) {
      items.push({ kind: 'cat', cat: 'claim-invalid', title: (a.name || 'agent') + ' (pid ' + a.pid + ')',
        sub: reasonText(a.reason), detail: a.detail,
        href: '#/agents?cat=claim-invalid&q=' + a.pid });
    }
    const groups = new Map();
    for (const a of s.agents) {
      if (catOf(a) !== 'untagged') continue;
      const key = a.name || '';
      if (!groups.has(key)) groups.set(key, { name: a.name, label: agentLabel(a), pids: [] });
      groups.get(key).pids.push(a.pid);
    }
    const ordered = [...groups.values()].sort((a, b) => b.pids.length - a.pids.length || a.label.localeCompare(b.label));
    for (const g of ordered) {
      const one = g.pids.length === 1;
      items.push({ kind: 'cat', cat: 'untagged', title: g.label + (one ? ' (pid ' + g.pids[0] + ')' : ''),
        sub: one ? 'Running with no tag' : g.pids.length + ' running with no tag',
        href: '#/agents?cat=untagged&q=' + encodeURIComponent(one ? g.pids[0] : g.name || g.label) });
    }
    for (const t of th ? th.soon : []) {
      items.push({ kind: 'tone', tone: 'warn', label: 'Expires soon', title: t.agent + ' tag expires ' + t.left,
        sub: [t.owner, shortId(t.id)].filter(Boolean).join(' · '), href: '#/tags' });
    }
    return { items, untagged: s.counts.untagged };
  }

  const EVENT_TONE = { start: 'info', stop: '', refused: 'bad', attach: 'other', 'agent-start': 'good', 'agent-change': 'warn', 'agent-stop': '', enforced: 'bad' };

  // A stop record names no agent: its name comes from the start record of the same launch, or from the tag.
  function activityModel(launches, tags) {
    if (!launches) return null;
    const byLaunch = new Map();
    for (const r of launches.records) if (r.agent && r.launch_id && !byLaunch.has(r.launch_id)) byLaunch.set(r.launch_id, r.agent);
    const byTag = new Map((tags || []).map((t) => [t.id, t.agent]));
    return launches.records.slice(0, RECENT_MAX).map((r) => {
      const who = r.agent || byLaunch.get(r.launch_id) || byTag.get(r.tag_id) || r.catalog_agent || basename(r.exe_path) || basename((r.command || '').split(' ')[0]) || 'an agent';
      const sub = [];
      if (r.event === 'refused') sub.push(reasonText(r.reason) || 'Refused to start');
      else if (r.event === 'stop') sub.push(r.exit_code != null ? 'exit code ' + r.exit_code : 'stopped');
      else if (r.event === 'enforced') sub.push(reasonText(r.reason), r.outcome + (r.action ? ' (' + r.action + ')' : ''));
      else if (r.event.startsWith('agent-')) sub.push(r.verdict ? r.verdict + (r.reason ? ': ' + reasonText(r.reason) : '') : '');
      else sub.push(r.tag_id ? shortId(r.tag_id) : '', r.launch && r.launch !== 'run' ? r.launch : '');
      return { event: r.event, time: r.time, title: who, sub: [r.owner, ...sub].filter(Boolean).join(' · ') };
    });
  }

  // ---------- small DOM pieces ----------

  function skeleton(...widths) {
    return h('span', { class: 'ov-skel', 'aria-hidden': 'true' }, widths.map((w) => {
      const line = h('span', { class: 'skel skel-line' });
      line.style.width = w + '%';
      return line;
    }));
  }

  function rel(iso) {
    const el = timeEl(iso, ago(iso));
    el.classList.add('rel');
    return el;
  }

  function region(el) {
    let sig = null;
    return {
      el,
      // set rebuilds the region only when what it shows has changed.
      set(next, build) {
        const s = JSON.stringify(next);
        if (s === sig) return false;
        sig = s;
        build();
        return true;
      },
    };
  }

  // syncList makes the children of ul match items, keeping the element of every item whose data has not
  // changed, so that focus, hover and selection survive a refresh.
  function syncList(ul, items, key, build) {
    const old = ul._rows || new Map();
    const next = new Map();
    items.forEach((it) => {
      const k = key(it);
      const sig = JSON.stringify(it);
      const prev = old.get(k);
      next.set(k, prev && prev.sig === sig ? prev : { sig, el: build(it) });
    });
    let i = 0;
    for (const { el } of next.values()) {
      if (ul.children[i] !== el) ul.insertBefore(el, ul.children[i] || null);
      i++;
    }
    while (ul.children.length > i) ul.lastElementChild.remove();
    ul._rows = next;
  }

  function card(id, title, link) {
    const head = h('div', { class: 'card-head' }, h('h2', { id, text: title }), link ? h('a', { href: link.href, text: link.text }) : null);
    const body = h('div', { class: 'ov-body-slot' });
    const el = h('section', { class: 'card ov-card', 'aria-labelledby': id }, head, body);
    return { el, head, body };
  }

  function command(text, what) {
    return h('div', { class: 'ov-cmd' }, h('code', { text }), AT.copyButton ? AT.copyButton(text, what) : null);
  }

  // ---------- the page ----------

  function mountOverview() {
    const head = pageHead('Overview');

    // status banner
    const bannerIcon = h('span', { class: 'ov-b-icon' });
    const bannerTitle = h('h2', { id: 'ov-status', class: 'ov-b-title' });
    const bannerSub = h('p', { class: 'ov-b-sub' });
    const bannerAct = h('div', { class: 'ov-b-act' });
    const bar = h('div', { class: 'ov-bar', role: 'img' });
    const checked = h('time', { class: 'rel' });
    const banner = h('section', { class: 'ov-banner', 'data-tone': 'idle', 'aria-labelledby': 'ov-status' },
      h('div', { class: 'ov-b-main' }, bannerIcon, h('div', { class: 'ov-b-text' }, bannerTitle, bannerSub), bannerAct),
      bar,
      h('p', { class: 'ov-b-foot' }, 'Checked ', checked));
    bannerTitle.append(h('span', { class: 'skel skel-line ov-skel-title', 'aria-hidden': 'true' }));
    bannerSub.append(skeleton(55));
    const bannerR = region(banner);

    // verdict tiles
    const tiles = h('nav', { class: 'ov-tiles', 'aria-label': 'Agents by verdict' }, CATS.map((c) => {
      const n = h('span', { class: 'ov-tile-n', text: '-' });
      const a = h('a', { class: 'ov-tile', 'data-cat': c.key, href: '#/agents?cat=' + c.key, title: c.help },
        h('span', { class: 'ov-tile-l' }, icon(c.icon, 14), c.label), n);
      a._n = n;
      return a;
    }));

    // what needs attention
    const attn = card('ov-h-attn', 'Needs attention', { href: '#/agents', text: 'All agents' });
    attn.el.classList.add('ov-attn');
    const attnSkel = skeleton(70, 45, 60);
    const attnList = h('ul', { class: 'ov-list' });
    const attnMoreLink = h('a', { href: '#/agents' });
    const attnMore = h('div', { class: 'ov-more', hidden: true }, attnMoreLink);
    const attnHint = h('p', { class: 'ov-hint', hidden: true }, 'To bring an agent under a tag, start it with ', h('code', { text: 'agent-tag run --tag <tag id> -- <command>' }), '.');
    attn.body.append(attnSkel, attnList, attnMore, attnHint);

    // tags
    const tagsCard = card('ov-h-tags', 'Tags', { href: '#/tags', text: 'Tags and revocations' });
    tagsCard.el.classList.add('ov-tags');
    tagsCard.body.append(skeleton(80, 50));
    const tagsR = region(tagsCard.body);

    // recent activity
    const act = card('ov-h-act', 'Recent activity', { href: '#/launches', text: 'Launch log' });
    act.el.classList.add('ov-act');
    const actSkel = skeleton(65, 40, 55);
    const actList = h('ul', { class: 'ov-list ov-feed' });
    const actMsg = h('div', { class: 'ov-empty' });
    act.body.append(actSkel, actList, actMsg);

    const notesSlot = h('div', { class: 'ov-notes' });
    const notesR = region(notesSlot);

    const grid = h('div', { class: 'ov-grid' }, attn.el, act.el, tagsCard.el);
    const page = h('div', { class: 'ov-page', 'aria-busy': 'true' }, banner, tiles, grid, notesSlot);
    root.append(head.el, page);

    // Relative times are refreshed in place, also while updates are paused.
    const tickId = setInterval(() => {
      if (!page.isConnected) { clearInterval(tickId); return; }
      tick();
    }, 15000);
    function tick() {
      for (const t of page.querySelectorAll('time.rel[datetime]')) {
        const v = ago(t.getAttribute('datetime'));
        if (t.textContent !== v) t.textContent = v;
      }
    }

    return (d) => {
      const now = Date.now();
      const s = summarize(d.scan);
      const th = d.tags ? tagHealth(d.tags, d.revoked, now) : null;

      // banner
      const bm = bannerModel(s, th);
      bannerR.set(bm, () => {
        banner.dataset.tone = bm.tone;
        bannerIcon.replaceChildren(icon(bm.icon, 24));
        bannerTitle.textContent = bm.title;
        bannerSub.textContent = bm.sub;
        bannerAct.replaceChildren(bm.action ? h('a', { class: 'ov-btn', href: bm.action.href }, bm.action.text, icon('chevron', 14)) : '');
        bar.replaceChildren(...bm.segs.map(([key, n]) => {
          const seg = h('span', { class: 'ov-seg', 'data-cat': key });
          seg.style.flexGrow = n;
          return seg;
        }));
        bar.hidden = !bm.segs.length;
        bar.setAttribute('aria-label', bm.segs.length ? CATS.filter((c) => s.counts[c.key]).map((c) => s.counts[c.key] + ' ' + c.label.toLowerCase()).join(', ') : 'No agents');
      });
      checked.setAttribute('datetime', d.scan.time);
      checked.title = d.scan.time;
      checked.textContent = ago(d.scan.time);

      // tiles
      tiles.hidden = !s.total;
      for (const a of tiles.children) {
        const n = s.counts[a.dataset.cat];
        a._n.textContent = n;
        a.dataset.zero = n ? '0' : '1';
        a.setAttribute('aria-label', CAT[a.dataset.cat].label + ': ' + plural(n, 'agent') + '. Show in Agents.');
      }

      // needs attention
      const am = attentionModel(s, th);
      const hasAttn = am.items.length > 0;
      attn.el.hidden = !hasAttn;
      attnSkel.hidden = true;
      const shown = am.items.slice(0, ATTN_MAX);
      const more = am.items.length - shown.length;
      syncList(attnList, shown, (it) => it.title + '|' + (it.href || ''), (it) => h('li', {}, attnRow(it)));
      attnMore.hidden = more <= 0;
      const moreText = plural(more, 'more row') + ' in Agents';
      if (attnMoreLink.textContent !== moreText) attnMoreLink.textContent = moreText;
      attnHint.hidden = !am.untagged;

      // activity
      const recent = activityModel(d.launches, d.tags);
      const setup = d.tags && !d.tags.length && !(d.revoked && d.revoked.length);
      const hideAct = setup && recent && !recent.length;
      act.el.hidden = hideAct;
      actSkel.hidden = true;
      const items = recent && recent.length ? recent : [];
      syncList(actList, items, (r) => r.event + '|' + r.time + '|' + r.title, (r) => h('li', { class: 'ov-ev' },
        h('span', { class: 'ov-row-text' },
          h('span', { class: 'ov-ev-head' }, h('span', { class: 'ov-row-title', text: r.title }), tone(EVENT_TONE[r.event] || '', r.event)),
          r.sub ? h('span', { class: 'ov-row-sub', text: r.sub }) : null),
        h('span', { class: 'ov-ev-time' }, rel(r.time))));
      actList.hidden = !items.length;
      actMsg.hidden = !!items.length;
      if (!items.length) {
        const msg = !recent ? 'The launch log cannot be read.' : 'No launches recorded yet. Every agent-tag run and attach writes a record to ' + ((d.launches && d.launches.path) || 'the launch log') + '.';
        if (actMsg.textContent !== msg) actMsg.replaceChildren(h('p', { class: recent ? 'muted' : 'muted', text: msg }));
      }

      // tags
      tagsR.set({ th, setup }, () => {
        if (!th) tagsCard.body.replaceChildren(h('p', { class: 'ov-note muted', text: 'The tags cannot be read.' }));
        else if (setup) tagsCard.body.replaceChildren(setupGuide());
        else tagsCard.body.replaceChildren(tagStats(th));
      });
      tagsCard.head.querySelector('h2').textContent = setup ? 'Set up your first tag' : 'Tags';
      tagsCard.head.querySelector('a').hidden = !!setup;

      grid.dataset.attn = hasAttn ? '1' : '0';
      grid.dataset.act = hideAct ? '0' : '1';
      grid.dataset.setup = setup ? '1' : '0';

      // scan notes (for example "run as root to see other accounts")
      const ns = [...s.notes, ...(hasAttn ? [] : s.problems)];
      notesR.set(ns, () => notesSlot.replaceChildren(notes(ns) || ''));

      page.removeAttribute('aria-busy');
      tick();
    };
  }

  function attnRow(it) {
    const label = it.kind === 'cat' ? badge(it.cat) : tone(it.tone, it.label);
    const text = h('span', { class: 'ov-row-text' }, h('span', { class: 'ov-row-title', text: it.title }),
      it.sub ? h('span', { class: 'ov-row-sub', text: it.sub }) : null,
      it.detail ? h('span', { class: 'ov-row-sub ov-row-detail', title: it.detail, text: it.detail }) : null);
    const kids = [h('span', { class: 'ov-row-badge' }, label), text, it.href ? h('span', { class: 'ov-row-go' }, icon('chevron', 14)) : null];
    return it.href ? h('a', { class: 'ov-row', href: it.href }, kids) : h('div', { class: 'ov-row' }, kids);
  }

  function tagStats(th) {
    const cells = [
      ['good', 'Valid', th.valid],
      ['warn', 'Expiring soon', th.soon.length],
      ['neutral', 'Expired', th.expired],
      ['bad', 'Revoked', th.revoked],
    ];
    if (th.other) cells.push(['neutral', 'Other', th.other]);
    const lines = [];
    if (th.soon.length) {
      lines.push(h('p', { class: 'ov-warn' }, icon('bang', 14), h('span', {}, h('strong', { text: th.soon[0].agent }), ' expires ' + th.soon[0].left + (th.soon.length > 1 ? ', and ' + (th.soon.length - 1) + ' more soon' : '') + '.')));
    }
    const who = th.owners.length ? ' (' + th.owners.slice(0, 3).join(', ') + (th.owners.length > 3 ? ', ...' : '') + ')' : '';
    lines.push(h('p', { class: 'ov-trust' },
      'Tags come from ' + plural(th.keys, 'signing key') + who + '. ' + (th.revokedIds ? plural(th.revokedIds, 'revoked tag id') + ' on the lists this machine checks.' : 'No revoked tag ids.')));
    return h('div', {},
      h('div', { class: 'ov-stats' }, cells.map(([t, label, n]) => h('div', { class: 'ov-stat', 'data-tone': t, 'data-zero': n ? '0' : '1' },
        h('span', { class: 'ov-stat-n', text: n }), h('span', { class: 'ov-stat-l', text: label })))),
      lines);
  }

  // setupGuide teaches the three commands that take an untagged machine to a tagged one.
  function setupGuide() {
    const steps = [
      ['Create your signing key', 'agent-tag keygen'],
      ['Sign a tag for an agent', 'agent-tag issue --agent release-bot --owner "Platform team" --purpose "release automation"'],
      ['Start the agent under the tag', 'agent-tag run --tag <tag id> -- claude'],
    ];
    return h('div', { class: 'ov-setup' },
      h('p', { class: 'muted', text: 'No tags exist on this machine yet. Three commands take an agent from untagged to accounted for.' }),
      h('ol', { class: 'ov-steps' }, steps.map(([what, cmd]) => h('li', {}, h('span', { class: 'ov-step-t', text: what }), command(cmd, what.toLowerCase())))),
      h('p', { class: 'muted small', text: 'It appears under Mine on this page within a few seconds.' }));
  }

  AT.routes.overview = { title: 'Overview', load: loadOverview, mount: mountOverview };
})();
