// agent-tag dashboard: Overview page.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// The page answers one question: is every agent on this machine accounted for? From the top:
//  - the posture: one sentence and the next action, and the agent map, one square per running agent,
//    in the colour and shape of its verdict (a square opens the agent's page);
//  - five counts: tagged, untagged, foreign (another owner), invalid claims and revoked tags, each a
//    link to the list behind it;
//  - what needs attention, worst first, next to the launch activity of the last 24 hours;
//  - the last reconcile report and the gateway log (or the command that adds them) and the tags.
// Refreshes arrive every few seconds, so each region keeps a signature of what it shows and is rebuilt
// only when that changes; relative times are refreshed in place.
'use strict';

(() => {
  const AT = window.AT;
  const { h, icon, CATS, CAT, catOf, badge, tone, enforceInfo, parse, ago, timeEl, shortId, plural, basename, api, root, notes, bytes } = AT;
  const SVG = 'http://www.w3.org/2000/svg';
  const hourFmt = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });

  const HOUR = 3600 * 1000;
  const MIN = 60 * 1000;
  const DAY = 24 * HOUR;
  const SOON_DAYS = 14; // a tag that expires within this many days is flagged
  const ATTN_MAX = 7;
  const RECENT_MAX = 5;
  const APPR_MAX = 3;   // requests listed on the approvals card
  const MAP_MAX = 600;  // squares drawn on the agent map; the rest are counted
  const ACCOUNTED = ['mine', 'verified', 'other-owner'];

  // The words for a reason code are the one table of internal/ui/reasons.go.
  const reasonText = (r) => AT.reasonTitle(r);

  // The report and the gateway log are optional: a 404 means the dashboard was started without them.
  function optional(path) {
    return api(path).catch((e) => (e.status === 404 ? { unconfigured: true } : { failed: e.message }));
  }

  async function loadOverview() {
    const [scan, launches, tags, revoked, report, gateway, approvals] = await Promise.all([
      api('/api/scan'),
      api('/api/launches?limit=500').catch(() => null),
      api('/api/tags').catch(() => null),
      api('/api/revoked').catch(() => null),
      optional('/api/report'),
      // The overview needs the gateway's totals, not its newest thousand requests (180 KB and more, polled
      // every few seconds): the server answers the totals alone for ?summary=1.
      optional('/api/gateway?summary=1'),
      api('/api/approvals').catch(() => null),
    ]);
    return { scan, launches, tags, revoked, approvals, report: report && report.agents ? { ...report, agents: undefined, launchers: undefined } : report, gateway };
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

  function postureModel(s) {
    const bad = s.counts['claim-invalid'];
    const untagged = s.counts.untagged;
    const out = { total: s.total };
    if (!s.total) {
      return { ...out, tone: 'idle', icon: 'ring', title: 'No agents are running', sub: 'There is nothing to account for right now (nothing was running at the last scan). A new agent shows up here within a few seconds.' };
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

  // kpiModel: the five counts of the strip. Revoked counts the revoked tags, and says how many running
  // agents still use one (a revocation after the start is a note on the agent, not a failed claim).
  function kpiModel(s, th, revoked) {
    const revIds = new Set((revoked || []).map((r) => r.id));
    const onRevoked = s.agents.filter((a) => a.reason === 'revoked' || (a.tag_id && revIds.has(a.tag_id))).length;
    const products = new Set(s.agents.filter((a) => catOf(a) === 'untagged').map(agentLabel));
    const foreign = new Set(s.agents.filter((a) => catOf(a) === 'other-owner').map((a) => a.owner || 'unknown owner'));
    const poses = s.agents.filter((a) => catOf(a) === 'claim-invalid' && a.claims_my_key && !a.mine).length;
    const tagged = s.counts.mine + s.counts.verified;
    // With no agent running nothing was checked: "every agent has a tag" would be a claim about nobody.
    const idle = !s.total ? 'No agent running' : '';
    const rev = th ? th.revoked + Math.max(0, th.revokedIds - th.revoked) : revIds.size;
    return [
      { key: 'tagged', label: 'Tagged', icon: 'check', tone: 'good', n: tagged, href: '#/agents?cat=' + (s.counts.verified && !s.counts.mine ? 'verified' : 'mine'),
        sub: s.counts.verified ? s.counts.mine + ' mine · ' + s.counts.verified + ' trusted' : tagged ? 'all of your own key' : idle || 'No valid tag running', help: 'Running agents with a valid tag of your own key or a key you trust' },
      { key: 'untagged', label: 'Untagged', icon: 'bang', tone: 'warn', n: s.counts.untagged, href: '#/agents?cat=untagged',
        sub: s.counts.untagged ? 'in ' + plural(products.size, 'product') : idle || 'Every agent has a tag', help: 'Known agent products running with no tag' },
      { key: 'foreign', label: 'Other owner', icon: 'diamond', tone: 'other', n: s.counts['other-owner'], href: '#/agents?cat=other-owner',
        sub: foreign.size ? [...foreign].slice(0, 2).join(', ') + (foreign.size > 2 ? ', …' : '') : idle || 'No other owner', help: 'Valid tags of another owner you trust' },
      { key: 'invalid', label: 'Claim invalid', icon: 'x', tone: 'bad', n: s.counts['claim-invalid'], href: '#/agents?cat=claim-invalid',
        sub: poses ? poses + ' posing as yours' : s.counts['claim-invalid'] ? 'Claims that do not hold' : idle || 'No claim fails', help: 'Agents that claim a tag they have no right to' },
      { key: 'revoked', label: 'Revoked tags', icon: 'ban', tone: 'bad', n: rev, href: '#/tags?status=revoked',
        sub: onRevoked ? onRevoked + ' still running' : rev ? 'None in use' : 'Nothing revoked', help: 'Tag ids on the revocation lists this machine checks' },
    ];
  }

  // attention lists what to look at, worst first. Untagged agents are grouped by product so that
  // twenty shells of one tool are one row.
  function attentionModel(s, th, ap) {
    const items = [];
    for (const p of s.problems) items.push({ kind: 'tone', tone: 'bad', label: 'Problem', title: 'Verification problem', sub: p });
    for (const a of s.lapsed) {
      const e = enforceInfo(a);
      items.push({ kind: 'tone', tone: e.tone || 'warn', label: 'Enforcement', title: (a.name || 'agent') + ' (pid ' + a.pid + ')',
        sub: e.label, detail: e.text, href: '#/agent?k=' + encodeURIComponent(AT.agentKey(a)) });
    }
    if (ap && ap.pending) {
      items.push({ kind: 'tone', tone: 'warn', label: 'Approval', title: plural(ap.pending, 'request') + ' waiting for a person',
        sub: 'A rule holds the call until someone runs agent-tag approve', href: '#/approvals' });
    }
    const invalid = s.agents.filter((a) => catOf(a) === 'claim-invalid' && !a.enforce).sort((a, b) => a.pid - b.pid);
    for (const a of invalid) {
      items.push({ kind: 'cat', cat: 'claim-invalid', title: (a.name || 'agent') + ' (pid ' + a.pid + ')',
        sub: reasonText(a.reason) + (a.claims_my_key && !a.mine ? ', posing as your agent' : ''), detail: a.detail,
        href: '#/agent?k=' + encodeURIComponent(AT.agentKey(a)) });
    }
    const groups = new Map();
    for (const a of s.agents) {
      if (catOf(a) !== 'untagged') continue;
      const key = a.name || '';
      if (!groups.has(key)) groups.set(key, { name: a.name, label: agentLabel(a), list: [] });
      groups.get(key).list.push(a);
    }
    const ordered = [...groups.values()].sort((a, b) => b.list.length - a.list.length || a.label.localeCompare(b.label));
    for (const g of ordered) {
      const one = g.list.length === 1;
      items.push({ kind: 'cat', cat: 'untagged', title: g.label + (one ? ' (pid ' + g.list[0].pid + ')' : ''),
        sub: one ? 'Running with no tag' : g.list.length + ' running with no tag',
        href: one ? '#/agent?k=' + encodeURIComponent(AT.agentKey(g.list[0])) : '#/agents?cat=untagged&q=' + encodeURIComponent(g.name || g.label) });
    }
    for (const t of th ? th.soon : []) {
      items.push({ kind: 'tone', tone: 'warn', label: 'Expires soon', title: t.agent + ' tag expires ' + t.left,
        sub: [t.owner, shortId(t.id)].filter(Boolean).join(' · '), href: '#/tags?id=' + encodeURIComponent(t.id) });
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
    // Identical records in a row (the same agent started three times) are one line with a count.
    const out = [];
    for (const r of launches.records) {
      const e = itemOf(r);
      const prev = out[out.length - 1];
      if (prev && prev.event === e.event && prev.title === e.title && prev.sub === e.sub) { prev.n++; continue; }
      if (out.length === RECENT_MAX) break;
      out.push(e);
    }
    return out;

    function itemOf(r) {
      const who = r.agent || byLaunch.get(r.launch_id) || byTag.get(r.tag_id) || r.catalog_agent || basename(r.exe_path) || basename((r.command || '').split(' ')[0]) || 'an agent';
      const sub = [];
      if (r.event === 'refused') sub.push(reasonText(r.reason) || 'Refused to start');
      else if (r.event === 'stop') sub.push(r.exit_code != null ? 'exit code ' + r.exit_code : 'stopped');
      else if (r.event === 'enforced') sub.push(reasonText(r.reason), r.outcome + (r.action ? ' (' + r.action + ')' : ''));
      else if (r.event.startsWith('agent-')) sub.push(r.verdict ? (CAT[r.verdict] ? CAT[r.verdict].label : r.verdict) + (r.reason ? ': ' + reasonText(r.reason) : '') : '');
      else sub.push(r.owner || '', r.launch && r.launch !== 'run' ? r.launch : '');
      return { event: r.event, time: r.time, title: who, sub: sub.filter(Boolean).join(' · '), n: 1 };
    }
  }

  // trendModel buckets the launch log into the 24 hours before now: launches (start and attach) and
  // refusals per hour. partial says the records returned do not reach back a whole day.
  function trendModel(launches, now) {
    if (!launches) return null;
    // The window is the data's own span, up to 24 hours, and the bin is the smallest of these that draws at most 48
    // bars: two minutes of launches are not one block of an hour.
    let oldest = now;
    for (const r of launches.records) {
      const t = parse(r.time);
      if (t && t.getTime() < oldest) oldest = t.getTime();
    }
    const partial = launches.records.length < launches.total && oldest > now - DAY;
    const span = partial ? DAY : Math.min(DAY, Math.max(10 * MIN, now - oldest));
    const size = [MIN, 5 * MIN, 15 * MIN, 30 * MIN, HOUR].find((s) => span / s <= 48) || HOUR;
    const n = Math.max(12, Math.ceil(span / size));
    const from = now - n * size;
    const bins = Array.from({ length: n }, () => ({ starts: 0, refused: 0 }));
    let starts = 0, refused = 0;
    for (const r of launches.records) {
      const t = parse(r.time);
      if (!t) continue;
      const ms = t.getTime();
      if (ms < from || ms > now) continue;
      const i = Math.min(n - 1, Math.floor((ms - from) / size));
      if (r.event === 'start' || r.event === 'attach') { bins[i].starts++; starts++; }
      else if (r.event === 'refused') { bins[i].refused++; refused++; }
    }
    let peak = -1, peakN = 0;
    bins.forEach((b, i) => { if (b.starts + b.refused > peakN) { peakN = b.starts + b.refused; peak = i; } });
    return { hours: bins, n, size, starts, refused, peak, peakN, partial, from, oldest, records: launches.records.length };
  }

  // spanLabel names a stretch back from now on the axis: "24h ago", "90 min", "30 s".
  function spanLabel(ms, ago) {
    const t = ms < 90 * 1000 ? Math.round(ms / 1000) + ' s' : ms < 90 * MIN ? Math.round(ms / MIN) + ' min' : Math.round(ms / HOUR) + 'h';
    return ago ? t + ' ago' : t;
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

  function region() {
    let sig = null;
    return {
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

  function card(id, title, iconName, link) {
    const h2 = h('h2', { id }, h('span', { class: 'ov-card-icon' }, icon(iconName, 15)), h('span', { class: 'ov-card-title', text: title }));
    const a = link ? h('a', { class: 'ov-card-link', href: link.href }, link.text, icon('forward', 13)) : null;
    const head = h('div', { class: 'card-head' }, h2, a);
    const body = h('div', { class: 'ov-body' });
    const el = h('section', { class: 'card ov-card', 'aria-labelledby': id }, head, body);
    return { el, head, body, h2, link: a };
  }

  function setTitle(c, text) {
    const t = c.h2.querySelector('.ov-card-title');
    if (t.textContent !== text) t.textContent = text;
  }

  function command(text, what) {
    return AT.cmdBlock(text, what);
  }

  function svg(tag, attrs) {
    const el = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
    return el;
  }

  // ---------- the page ----------

  function mountOverview() {
    const head = AT.pageHead('Overview');

    // posture: the sentence, the action, and the agent map
    const pIcon = h('span', { class: 'ov-p-icon' });
    const pTitle = h('h2', { id: 'ov-status', class: 'ov-p-title' }, h('span', { class: 'skel skel-line ov-skel-title', 'aria-hidden': 'true' }));
    const pSub = h('p', { class: 'ov-p-sub' }, skeleton(55));
    const pAct = h('div', { class: 'ov-p-act' });
    const mapCells = h('div', { class: 'ov-map-cells', role: 'img' });
    const mapMore = h('span', { class: 'ov-map-more', hidden: true });
    const legend = h('ul', { class: 'ov-legend', 'aria-label': 'Agents by verdict' });
    const mapHead = h('div', { class: 'ov-map-head' }, h('h3', { class: 'ov-map-title', text: 'Agent map' }), h('span', { class: 'ov-map-note muted', text: 'One square per running agent' }));
    const map = h('div', { class: 'ov-map' }, mapHead, h('div', { class: 'ov-map-grid' }, mapCells, mapMore), legend);
    const posture = h('section', { class: 'card ov-posture', 'data-tone': 'idle', 'aria-labelledby': 'ov-status' },
      h('div', { class: 'ov-p-main' }, pIcon, h('div', { class: 'ov-p-text' }, pTitle, pSub), pAct), map);
    const postureR = region();
    const mapR = region();

    // the five counts
    const kpis = h('nav', { class: 'card ov-kpis', 'aria-label': 'Fleet counts' });
    const kpiR = region();

    // what needs attention
    const attn = card('ov-h-attn', 'Needs attention', 'bang', { href: '#/agents', text: 'All agents' });
    attn.el.classList.add('ov-attn');
    const attnSkel = skeleton(70, 45, 60);
    const attnList = h('ul', { class: 'ov-list' });
    const attnClearIcon = h('span', { class: 'ov-clear-icon' }, icon('check', 18));
    const attnClear = h('div', { class: 'ov-clear', hidden: true }, attnClearIcon,
      h('div', {}, h('strong', { text: 'Nothing needs attention' }), h('p', { class: 'muted', text: 'No claim fails, every agent has a tag and no tag expires within ' + SOON_DAYS + ' days.' })));
    const attnMoreLink = h('a', { href: '#/agents' });
    const attnMore = h('div', { class: 'ov-more', hidden: true }, attnMoreLink);
    const attnHint = h('p', { class: 'ov-hint', hidden: true }, 'Bring an agent under a tag by starting it with ', h('code', { text: 'agent-tag run --tag <tag id> -- <command>' }), '.');
    attn.body.append(attnSkel, attnList, attnClear, attnMore, attnHint);

    // launch activity: the 24 hour trend and the newest records
    const act = card('ov-h-act', 'Launches, last 24 hours', 'pulse', { href: '#/launches', text: 'Launch log' });
    act.el.classList.add('ov-act');
    const trendSum = h('div', { class: 'ov-trend-sum' }, skeleton(50));
    const chart = h('div', { class: 'ov-chart' });
    const axis = h('div', { class: 'ov-axis', 'aria-hidden': 'true' }, ['24h ago', '18h', '12h', '6h', 'now'].map((t) => h('span', { text: t })));
    const binName = (size) => (size >= HOUR ? 'hour' : size === MIN ? 'minute' : size / MIN + ' minutes');
    const trendNote = h('p', { class: 'ov-trend-note muted', hidden: true });
    const actList = h('ul', { class: 'ov-list ov-feed' });
    const actMsg = h('div', { class: 'ov-empty', hidden: true });
    act.body.append(trendSum, h('div', { class: 'ov-trend' }, chart, axis), trendNote, actList, actMsg);
    const trendR = region();

    // approvals: shown only while a request waits or an approval is in force
    const appr = card('ov-h-appr', 'Approvals', 'approval', { href: '#/approvals', text: 'All approvals' });
    appr.el.classList.add('ov-appr');
    appr.el.hidden = true;
    const apprList = h('ul', { class: 'ap-list' });
    const apprMore = h('div', { class: 'ov-more', hidden: true });
    appr.body.append(apprList, apprMore);
    const apprR = region();

    // reconcile, gateway, tags
    const rep = card('ov-h-rep', 'Last reconcile', 'shield', { href: '#/report', text: 'Report' });
    rep.el.classList.add('ov-src');
    rep.body.append(skeleton(70, 40));
    const repR = region();
    const gw = card('ov-h-gw', 'Gateway', 'gateway', { href: '#/gateway', text: 'Gateway log' });
    gw.el.classList.add('ov-src');
    gw.body.append(skeleton(70, 40));
    const gwR = region();
    const tagsCard = card('ov-h-tags', 'Tags', 'tag', { href: '#/tags', text: 'Tags and revocations' });
    tagsCard.el.classList.add('ov-src');
    tagsCard.body.append(skeleton(80, 50));
    const tagsR = region();

    const notesSlot = h('div', { class: 'ov-notes' });
    const notesR = region();

    const page = h('div', { class: 'ov-page', 'aria-busy': 'true' }, posture, kpis,
      h('div', { class: 'ov-band ov-band-main' }, attn.el, act.el),
      appr.el,
      h('div', { class: 'ov-band ov-band-src' }, rep.el, gw.el, tagsCard.el),
      notesSlot);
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

      head.sub.textContent = d.scan.device + ' · ' + plural(s.total, 'agent') + ' running · scanned ' + ago(d.scan.time) + ' in ' + d.scan.took_ms + ' ms';

      // posture
      const pm = postureModel(s);
      postureR.set(pm, () => {
        posture.dataset.tone = pm.tone;
        pIcon.replaceChildren(icon(pm.icon, 22));
        pTitle.textContent = pm.title;
        pSub.textContent = pm.sub;
        pAct.replaceChildren(pm.action ? h('a', { class: 'btn btn-primary ov-p-btn', href: pm.action.href }, pm.action.text, icon('forward', 15)) : '');
      });
      const cells = s.agents.slice().sort((a, b) => CAT[catOf(a)].rank - CAT[catOf(b)].rank || (a.name || '').localeCompare(b.name || '') || a.pid - b.pid);
      mapR.set(cells.map((a) => [AT.agentKey(a), catOf(a), a.name, a.enforce ? a.enforce.outcome || '-' : '']), () => {
        const size = cells.length <= 40 ? 'l' : cells.length <= 160 ? 'm' : 's';
        mapCells.dataset.size = size;
        mapCells.replaceChildren(...cells.slice(0, MAP_MAX).map((a) => {
          const c = catOf(a);
          // An agent on a tag that lapsed since the launch keeps its verdict colour, with a ring and a warning glyph.
          const enf = enforceInfo(a);
          const label = (a.name || 'agent') + ', pid ' + a.pid + ': ' + CAT[c].label + (enf ? ', ' + enf.label : '');
          return h('a', { class: 'ov-cell', 'data-cat': c, 'data-lapsed': enf ? '1' : null, href: '#/agent?k=' + encodeURIComponent(AT.agentKey(a)), title: label, tabindex: '-1', 'aria-hidden': 'true' },
            size === 'l' ? icon(enf ? 'bang' : CAT[c].icon, 13) : null);
        }));
        mapMore.hidden = cells.length <= MAP_MAX;
        mapMore.textContent = '+' + (cells.length - MAP_MAX).toLocaleString() + ' more';
        mapCells.setAttribute('aria-label', s.total ? 'Agent map of ' + plural(s.total, 'agent') + ': ' + CATS.filter((c) => s.counts[c.key]).map((c) => s.counts[c.key] + ' ' + c.label.toLowerCase()).join(', ') : 'No agents running');
        map.hidden = !s.total;
        // A verdict no agent has is not in the legend ("Verified 0" says nothing a person needs).
        legend.replaceChildren(...CATS.filter((c) => s.counts[c.key]).map((c) => h('li', {},
          h('a', { href: '#/agents?cat=' + c.key, 'aria-label': c.label + ': ' + plural(s.counts[c.key], 'agent') + '. Show in Agents.' },
            h('span', { class: 'ov-sw', 'data-cat': c.key, 'aria-hidden': 'true' }), c.label, h('span', { class: 'ov-legend-n', text: s.counts[c.key] })))),
          s.lapsed.length ? h('li', {}, h('a', { href: '#/agents?q=enforce', 'aria-label': plural(s.lapsed.length, 'agent') + ' on a tag that lapsed since the launch. Show in Agents.' },
            h('span', { class: 'ov-sw ov-sw-lapsed', 'aria-hidden': 'true' }), 'Tag lapsed', h('span', { class: 'ov-legend-n', text: s.lapsed.length }))) : '');
      });

      // the counts
      const km = kpiModel(s, th, d.revoked);
      kpiR.set(km, () => {
        kpis.replaceChildren(...km.map((k) => h('a', { class: 'ov-kpi', href: k.href, 'data-tone': k.tone, 'data-zero': k.n ? '0' : '1', title: k.help,
          'aria-label': k.label + ': ' + k.n + '. ' + k.sub + '.' },
          h('span', { class: 'ov-kpi-l' }, h('span', { class: 'ov-kpi-icon' }, icon(k.icon, 14)), k.label),
          h('span', { class: 'ov-kpi-n', text: k.n }),
          h('span', { class: 'ov-kpi-sub', text: k.sub }))));
      });

      // needs attention
      const am = attentionModel(s, th, d.approvals);
      const hasAttn = am.items.length > 0;
      attnSkel.hidden = true;
      attnClear.hidden = hasAttn || !s.total;
      const shown = am.items.slice(0, ATTN_MAX);
      const more = am.items.length - shown.length;
      syncList(attnList, shown, (it) => it.title + '|' + (it.href || ''), (it) => h('li', {}, attnRow(it)));
      attnList.hidden = !hasAttn;
      attnMore.hidden = more <= 0;
      const moreText = plural(more, 'more row') + ' in Agents';
      if (attnMoreLink.textContent !== moreText) attnMoreLink.textContent = moreText;
      attnHint.hidden = !am.untagged;
      setTitle(attn, hasAttn ? 'Needs attention (' + am.items.length + ')' : 'Needs attention');
      // A green check says something was checked and is fine. With no agent running nothing was checked, so
      // the card says there is nothing to look at yet, with a neutral mark and when the scan looked.
      const idle = !s.total && !hasAttn;
      if (attnClear.dataset.state !== (idle ? 'idle' : 'clear')) {
        attnClear.dataset.state = idle ? 'idle' : 'clear';
        attnClearIcon.replaceChildren(icon(idle ? 'inbox' : 'check', 18));
      }
      if (idle) {
        attnClear.hidden = false;
        attnClear.querySelector('strong').textContent = 'Nothing to look at yet';
        attnClear.querySelector('p').textContent = 'No agent was running at the scan ' + (d.scan.time ? 'of ' + AT.clock(d.scan.time) : '') + '. Start one under a tag with agent-tag run --tag <tag id> -- <command> and it appears here within seconds.';
      } else if (!hasAttn) {
        attnClear.querySelector('strong').textContent = 'Nothing needs attention';
        attnClear.querySelector('p').textContent = 'No claim fails, every agent has a tag and no tag expires within ' + SOON_DAYS + ' days.';
      }

      // activity
      const tm = trendModel(d.launches, now);
      trendR.set(tm && { ...tm, from: Math.floor(tm.from / tm.size) }, () => drawTrend(tm));
      const recent = activityModel(d.launches, d.tags);
      const items = recent && recent.length ? recent : [];
      syncList(actList, items, (r) => r.event + '|' + r.time + '|' + r.title, (r) => h('li', { class: 'ov-ev' },
        h('span', { class: 'ov-ev-mark', 'data-event': r.event, 'aria-hidden': 'true' }),
        h('span', { class: 'ov-row-text' },
          h('span', { class: 'ov-ev-head' }, h('span', { class: 'ov-row-title', text: r.title }), tone(EVENT_TONE[r.event] || 'neutral', r.event),
            r.n > 1 ? h('span', { class: 'ov-ev-n', text: '×' + r.n }) : null),
          r.sub ? h('span', { class: 'ov-row-sub', text: r.sub }) : null),
        h('span', { class: 'ov-ev-time' }, rel(r.time))));
      actList.hidden = !items.length;
      actMsg.hidden = !!items.length;
      if (!items.length) {
        const msg = !recent ? 'The launch log cannot be read.' : 'No launches recorded yet. Every agent-tag run and attach writes a record to ' + ((d.launches && d.launches.path) || 'the launch log') + '.';
        if (actMsg.textContent !== msg) actMsg.replaceChildren(h('p', { class: 'muted', text: msg }));
      }

      // approvals
      const ap = d.approvals;
      const apReqs = ap && ap.requests ? ap.requests : [];
      // Only what waits for a person: the approvals in force are on the Approvals page, and one line here says how many.
      const waiting = apReqs.filter((r) => r.state !== 'approved');
      const inForce = apReqs.length - waiting.length;
      appr.el.hidden = !waiting.length;
      apprR.set([waiting, inForce], () => {
        const shown = waiting.slice(0, APPR_MAX);
        apprList.replaceChildren(...shown.map((r) => AT.approvalRow(r, { compact: true })));
        const more = waiting.length - shown.length;
        apprMore.hidden = more <= 0 && !inForce;
        apprMore.replaceChildren(h('a', { href: '#/approvals', text: [more > 0 ? plural(more, 'more request') + ' waiting' : '', inForce ? plural(inForce, 'approval') + ' in force' : ''].filter(Boolean).join(' · ') + ' · Approvals' }));
      });
      setTitle(appr, ap && ap.pending ? 'Approvals (' + ap.pending + ' waiting)' : 'Approvals');

      // reconcile, gateway, tags
      repR.set(d.report, () => rep.body.replaceChildren(reportBody(d.report)));
      setTitle(rep, d.report && d.report.unconfigured ? 'Reconcile' : 'Last reconcile');
      rep.link.hidden = !!(d.report && d.report.unconfigured);
      gwR.set([d.gateway, !!AT.gatewayAhead(d.gateway)], () => gw.body.replaceChildren(gatewayBody(d.gateway)));
      gw.link.hidden = !!(d.gateway && d.gateway.unconfigured);
      const setup = d.tags && !d.tags.length && !(d.revoked && d.revoked.length);
      tagsR.set({ th, setup }, () => {
        if (!th) tagsCard.body.replaceChildren(h('p', { class: 'muted', text: 'The tags cannot be read.' }));
        else if (setup) tagsCard.body.replaceChildren(setupGuide());
        else tagsCard.body.replaceChildren(tagStats(th));
      });
      setTitle(tagsCard, setup ? 'Set up your first tag' : 'Tags');
      tagsCard.link.hidden = !!setup;

      // scan notes (for example "run as root to see other accounts")
      const ns = [...s.notes, ...(hasAttn ? [] : s.problems)];
      notesR.set(ns, () => notesSlot.replaceChildren(notes(ns) || ''));

      page.removeAttribute('aria-busy');
      tick();
    };

    function drawTrend(tm) {
      if (!tm) {
        trendSum.replaceChildren(h('p', { class: 'muted', text: 'The launch log cannot be read.' }));
        chart.replaceChildren();
        return;
      }
      const stat = (n, label, cls) => h('span', { class: 'ov-ts ' + (cls || '') }, h('strong', { text: n.toLocaleString() }), ' ' + label);
      const peakAt = tm.peak >= 0 ? new Date(tm.from + tm.peak * tm.size) : null;
      const whole = tm.n * tm.size;
      axis.replaceChildren(...[1, 0.75, 0.5, 0.25].map((f, i) => h('span', { text: spanLabel(whole * f, i === 0) })), h('span', { text: 'now' }));
      trendSum.replaceChildren(...[stat(tm.starts, tm.starts === 1 ? 'launch' : 'launches'), stat(tm.refused, 'refused', tm.refused ? 'bad' : ''),
        peakAt ? h('span', { class: 'ov-ts muted', title: window.ATTime.full(peakAt) }, 'busiest from ' + hourFmt.format(peakAt)) : h('span', { class: 'ov-ts muted', text: 'none in the last ' + spanLabel(whole).replace(/^(\d+)h$/, '$1 hours') })]);
      const W = 480, H = 96, gap = tm.n > 36 ? 2 : 4, bw = (W - gap * (tm.n - 1)) / tm.n;
      const max = Math.max(1, ...tm.hours.map((b) => b.starts + b.refused));
      const g = svg('svg', { viewBox: '0 0 ' + W + ' ' + H, preserveAspectRatio: 'none', class: 'ov-bars', role: 'img',
        'aria-label': 'Launches per ' + binName(tm.size) + ' over the last ' + spanLabel(whole).replace(/^(\d+)h$/, '$1 hours') + ': ' + plural(tm.starts, 'launch', 'launches') + ', ' + tm.refused + ' refused' + (peakAt ? ', busiest ' + binName(tm.size) + ' from ' + hourFmt.format(peakAt) : '') + '.' });
      for (let i = 1; i < 4; i++) g.append(svg('line', { x1: 0, x2: W, y1: (H * i) / 4, y2: (H * i) / 4, class: 'ov-grid-line' }));
      tm.hours.forEach((b, i) => {
        const x = i * (bw + gap);
        const total = b.starts + b.refused;
        const hAll = total ? Math.max(3, (total / max) * (H - 4)) : 0;
        const hRef = total ? (hAll * b.refused) / total : 0;
        const from = new Date(tm.from + i * tm.size);
        const grp = svg('g', {});
        const tip = svg('title', {});
        tip.textContent = hourFmt.format(from) + ' ' + window.ATTime.zoneShort(from) + ': ' + plural(b.starts, 'launch', 'launches') + (b.refused ? ', ' + b.refused + ' refused' : '');
        grp.append(tip, svg('rect', { x, y: 0, width: bw, height: H, class: 'ov-bar-hit' }));
        if (!total) grp.append(svg('rect', { x, y: H - 2, width: bw, height: 2, rx: 1, class: 'ov-bar-zero' }));
        if (b.starts) grp.append(svg('rect', { x, y: H - hAll + hRef, width: bw, height: hAll - hRef, rx: 2, class: 'ov-bar' + (i === tm.n - 1 ? ' now' : '') }));
        if (b.refused) grp.append(svg('rect', { x, y: H - hAll, width: bw, height: Math.max(2, hRef), rx: 2, class: 'ov-bar-ref' }));
        g.append(grp);
      });
      chart.replaceChildren(g, h('span', { class: 'ov-ymax', 'aria-hidden': 'true', title: 'The tallest bar: ' + plural(max, 'launch', 'launches') + ' in one ' + binName(tm.size), text: String(max) }));
      trendNote.hidden = !tm.partial;
      if (tm.partial) trendNote.textContent = 'From the newest ' + tm.records.toLocaleString() + ' records, which reach back to ' + AT.clock(new Date(tm.oldest).toISOString()) + '.';
    }
  }

  function attnRow(it) {
    const label = it.kind === 'cat' ? badge(it.cat) : tone(it.tone, it.label);
    const text = h('span', { class: 'ov-row-text' }, h('span', { class: 'ov-row-title', text: it.title }),
      it.sub ? h('span', { class: 'ov-row-sub', text: it.sub }) : null,
      it.detail ? h('span', { class: 'ov-row-sub ov-row-detail', title: it.detail, text: it.detail }) : null);
    const kids = [h('span', { class: 'ov-row-badge' }, label), text, it.href ? h('span', { class: 'ov-row-go' }, icon('chevron', 14)) : null];
    return it.href ? h('a', { class: 'ov-row', href: it.href }, kids) : h('div', { class: 'ov-row' }, kids);
  }

  function miniStats(cells) {
    return h('div', { class: 'ov-stats' }, cells.map(([t, label, n]) => h('div', { class: 'ov-stat', 'data-tone': t, 'data-zero': n ? '0' : '1' },
      h('span', { class: 'ov-stat-n', text: typeof n === 'number' ? n.toLocaleString() : n }), h('span', { class: 'ov-stat-l', text: label }))));
  }

  function teach(text, commandText, what) {
    return h('div', { class: 'ov-teach' }, h('p', { class: 'muted', text }), command(commandText, what));
  }

  function reportBody(r) {
    if (!r) return h('p', { class: 'muted', text: 'The report cannot be read.' });
    if (r.unconfigured) {
      return teach('Join the verdicts with what your EDR saw on every device: write a report with reconcile, then name it when you start the dashboard.',
        'agent-tag reconcile --input edr:export.json --format json > reconcile.json\nagent-tag dashboard --report reconcile.json', 'the commands');
    }
    if (r.failed) return h('p', { class: 'ov-fail' }, icon('x', 14), r.failed);
    const c = r.counts || {};
    const findings = (c.claim_invalid || 0) + (c.untagged || 0);
    return h('div', {},
      h('p', { class: 'ov-src-line' }, h('span', { class: 'ov-src-file', title: r.file }, icon('file', 13), basename(r.file)), h('span', { class: 'muted' }, 'written ', rel(r.modified))),
      miniStats([['neutral', 'Agents', c.agents || 0], ['bad', 'Claim invalid', c.claim_invalid || 0], ['warn', 'Untagged', c.untagged || 0], ['neutral', 'Devices', c.devices || 0]]),
      h('p', { class: 'ov-src-verdict' }, findings ? tone(c.claim_invalid ? 'bad' : 'warn', plural(findings, 'finding')) : tone('good', 'No findings'),
        ' ', h('span', { class: 'muted', text: plural(c.events || 0, 'event') + ' from ' + plural((r.inputs || []).length, 'input') })));
  }

  function gatewayBody(g) {
    if (!g) return h('p', { class: 'muted', text: 'The gateway log cannot be read.' });
    if (g.unconfigured) {
      return teach('Verify every model request at the network: run the gateway with a log, then name the log when you start the dashboard.',
        'agent-tag gateway --upstream anthropic=https://api.anthropic.com --log gateway.jsonl\nagent-tag dashboard --gateway-log gateway.jsonl', 'the commands');
    }
    if (g.failed) return h('p', { class: 'ov-fail' }, icon('x', 14), g.failed);
    const dec = g.decisions || {};
    const ok = (dec.forwarded || 0) + (dec.allowed || 0);
    const ref = (dec.rejected || 0) + (dec.denied || 0);
    const err = Math.max(0, (g.requests || 0) - ok - ref);
    const skew = AT.gatewayAhead(g);
    return h('div', {},
      h('p', { class: 'ov-src-line' }, h('span', { class: 'ov-src-file', title: g.file }, icon('file', 13), basename(g.file)),
        g.last ? h('span', { class: 'muted' }, skew ? 'last request: ' : 'last request ', rel(g.last)) : h('span', { class: 'muted', text: 'no requests yet' })),
      skew ? h('p', { class: 'ov-warn' }, icon('bang', 14), h('span', {}, h('strong', { text: 'Clock ahead (' + AT.span(skew.ms) + '). ' }),
        plural(skew.requests, 'request') + (skew.requests === 1 ? ' is' : ' are') + ' dated ahead of this machine’s clock.')) : null,
      miniStats([['neutral', 'Requests', g.requests || 0], ['through', 'Let through', ok], ['refused', 'Refused', ref], ['error', 'Errors', err]]),
      h('p', { class: 'ov-src-verdict' }, ref ? tone('bad', plural(ref, 'request') + ' refused') : tone('good', 'Nothing refused'), ' ',
        h('span', { class: 'muted', text: plural(g.launch_count || 0, 'launch', 'launches') + ' · ' + bytes((g.request_bytes || 0) + (g.response_bytes || 0)) })));
  }

  function tagStats(th) {
    const cells = [['good', 'Valid', th.valid], ['warn', 'Expiring', th.soon.length], ['neutral', 'Expired', th.expired], ['bad', 'Revoked', th.revoked]];
    const lines = [];
    if (th.soon.length) {
      lines.push(h('p', { class: 'ov-warn' }, icon('bang', 14), h('span', {}, h('strong', { text: th.soon[0].agent }), ' expires ' + th.soon[0].left + (th.soon.length > 1 ? ', and ' + (th.soon.length - 1) + ' more soon' : '') + '.')));
    }
    const who = th.owners.length ? ' (' + th.owners.slice(0, 3).join(', ') + (th.owners.length > 3 ? ', …' : '') + ')' : '';
    lines.push(h('p', { class: 'ov-trust muted' },
      'From ' + plural(th.keys, 'signing key') + who + '. ' + (th.revokedIds ? plural(th.revokedIds, 'revoked tag id') + ' on the lists this machine checks.' : 'No revoked tag ids.')));
    return h('div', {}, miniStats(cells), lines);
  }

  // setupGuide teaches the three commands that take an untagged machine to a tagged one.
  function setupGuide() {
    const steps = [
      ['Create your signing key', 'agent-tag keygen'],
      ['Sign a tag for an agent', 'agent-tag issue --agent release-bot --owner "Platform team" --purpose "release automation"'],
      ['Start the agent under the tag', 'agent-tag run --tag <tag id> -- claude'],
    ];
    return h('div', { class: 'ov-setup' },
      h('p', { class: 'muted', text: 'No tags exist on this machine yet. Three commands take an agent from untagged to accounted for (or run agent-tag init).' }),
      h('ol', { class: 'ov-steps' }, steps.map(([what, cmd]) => h('li', {}, h('span', { class: 'ov-step-t', text: what }), command(cmd, what.toLowerCase())))),
      h('p', { class: 'muted small', text: 'It appears under Mine on this page within a few seconds.' }));
  }

  AT.routes.overview = { title: 'Overview', load: loadOverview, mount: mountOverview };
})();
