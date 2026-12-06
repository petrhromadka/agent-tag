// agent-tag dashboard: Gateway log page.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
'use strict';

(() => {
  const AT = window.AT;
  const { h, icon, CAT, badge, tone, ago, clock, timeEl, shortId, bytes, plural, api, root, app, pageHead, copyButton, searchBox, chipGroup, td } = AT;

  const MAKE_LOG = 'agent-tag gateway --upstream anthropic=https://api.anthropic.com --log gateway.jsonl\nagent-tag dashboard --gateway-log gateway.jsonl';
  const PAGE = 100;
  const NONE = '-'; // filter value for "no launch id" and "no agent"

  // Decisions group into let through, refused and error. The word of the log stays on every row.
  const DECISIONS = {
    forwarded: { group: 'ok', label: 'Forwarded', icon: 'check', tone: 'good' },
    allowed: { group: 'ok', label: 'Allowed', icon: 'check', tone: 'good' },
    rejected: { group: 'refused', label: 'Rejected', icon: 'x', tone: 'bad' },
    denied: { group: 'refused', label: 'Denied', icon: 'x', tone: 'bad' },
    error: { group: 'error', label: 'Error', icon: 'bang', tone: 'warn' },
  };
  const decOf = (r) => DECISIONS[r.decision] || { group: 'error', label: r.decision, icon: 'bang', tone: 'warn' };
  const GROUPS = [{ key: '', label: 'All' }, { key: 'ok', label: 'Let through' }, { key: 'refused', label: 'Refused' }, { key: 'error', label: 'Errors' }];

  // What each reason of a claim-invalid verdict means (docs/gateway.md).
  const REASONS = {
    'malformed': 'The proof fields are incomplete or cannot be read.',
    'digest-mismatch': 'The body does not match the digest the request signed.',
    'stale': 'The signature is older than the gateway allows, or dated in the future.',
    'unknown-tag': 'The tag is unknown, or signed by a key the gateway does not trust.',
    'bad-signature': 'The signature of the tag does not verify.',
    'expired': 'The tag had expired.',
    'not-yet-valid': 'The tag was not valid yet.',
    'revoked': 'The tag is revoked.',
    'binding-mismatch:host': 'The host of the launch is not among the hosts the tag is bound to.',
    'binding-mismatch:launch': 'The tag does not allow the way the launch was started.',
    'binding-mismatch:mode': 'The tag does not allow the permission mode the agent was started in.',
    'revocations-stale': 'The owner revocation list is older than the gateway accepts.',
    'launch-cert-invalid': 'The launch certificate does not verify, or is for another tag.',
    'launch-cert-expired': 'The launch certificate expired, often a long session whose renewal stopped.',
    'delegation-invalid': 'The device delegation does not verify.',
    'delegation-expired': 'The device delegation expired.',
    'delegation-revoked': 'The device delegation is revoked.',
    'undelegated-device': 'A device signed with no delegation that covers this tag and host.',
    'signature-invalid': 'The request signature does not verify with the key of the launch.',
    'replay': 'A captured request was sent again: its nonce was already used.',
    'nonce-cache-full': 'The gateway cannot track nonces right now, so it refuses.',
    'verifier-unavailable': 'The gateway has no usable trust data, so it cannot decide.',
  };

  // Why the gateway answered itself instead of forwarding (the Agent-Tag-Deny-Reason field).
  const DENY = {
    'untagged': 'No proof was presented, and the gateway requires one.',
    'policy-denied': 'A deny rule matched, or no allow rule did.',
    'quota-exceeded': 'A request or token quota was used up (HTTP 429; Retry-After says when to try again).',
    'no-route': 'The path is not one of the routes of the gateway.',
    'body-too-large': 'The request body is larger than --max-body.',
    'body-unreadable': 'The request body could not be read in full.',
    'bad-path': 'The path has a . or .. segment, or cannot be forwarded.',
    'upstream-error': 'The gateway could not reach the model provider (HTTP 502).',
  };
  const denyMean = (k) => DENY[k] || REASONS[k] || '';
  const denyKey = (r) => (r.deny_reason || '') + '|' + (r.deny_rule || '');

  const FIELDS = [
    ['Decision', [['decision', 'Decision'], ['status', 'Status'], ['mode', 'Mode'], ['verdict', 'Verdict'], ['reason', 'Reason'], ['detail', 'Detail'], ['mine', 'Mine'],
      ['policy', 'Policy'], ['policy_rule', 'Policy rule'], ['policy_reason', 'Policy reason'], ['deny_reason', 'Refusal'], ['deny_rule', 'Refusing rule']]],
    ['Request', [['time', 'Time'], ['method', 'Method'], ['path', 'Path'], ['route', 'Route'], ['upstream', 'Upstream'], ['remote', 'From'], ['gateway', 'Gateway'],
      ['request_bytes', 'Sent'], ['response_bytes', 'Received'], ['duration_ms', 'Duration']]],
    ['Agent and launch', [['agent', 'Agent'], ['kind', 'Kind'], ['owner', 'Owner'], ['purpose', 'Purpose'], ['tag_id', 'Tag'], ['kid', 'Key id'], ['launch_id', 'Launch id'], ['launch', 'Launch'],
      ['host', 'Host'], ['device', 'Device key'], ['delegation', 'Delegation'], ['launch_key', 'Launch key'], ['session_id', 'Session']]],
    ['Quota and tokens', [['quota', 'Quota'], ['quota_rule', 'Quota rule'], ['quota_limit', 'Limit hit'], ['retry_after', 'Retry after'], ['quota_use', 'Use of each quota'],
      ['tokens_in', 'Tokens in'], ['tokens_out', 'Tokens out'], ['usage', 'Usage'], ['upstream_identity', 'Identity sent upstream']]],
  ];
  const MONO = new Set(['path', 'route', 'upstream', 'remote', 'tag_id', 'kid', 'launch_id', 'device', 'delegation', 'launch_key', 'session_id', 'time']);

  const dtFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
  const dt = (ms) => dtFmt.format(new Date(ms));

  const VERDICTS = {
    'verified': 'A valid proof for a tag of one of the gateway keys.',
    'other-owner': 'A valid proof for a tag of another trusted owner.',
    'claim-invalid': 'A proof was presented and it fails. The reason says why.',
    'untagged': 'No proof was presented.',
    'none': 'No verdict: the request failed before a proof was checked.',
  };

  const nf = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });
  const whole = new Intl.NumberFormat();
  const tok = (n) => (n < 10000 ? whole.format(n) : nf.format(n));

  // useText says in words what one quota entry of a log record holds.
  function useText(u) {
    const parts = [];
    if (u.rpm) parts.push((u.requests_left === undefined || u.requests_left === null ? '?' : u.requests_left) + ' of ' + u.rpm + ' requests left');
    if (u.tokens_limit) parts.push(whole.format(u.tokens_used || 0) + ' of ' + whole.format(u.tokens_limit) + ' tokens used');
    return u.rule + ': ' + parts.join(', ');
  }

  // meter draws how full a limit is. The numbers are always written beside the bar, so the bar
  // is never the only carrier of the state.
  function meter(frac, label, sub) {
    const f = Math.max(0, Math.min(1, frac));
    const fill = h('span', { class: 'fill' });
    fill.style.width = (f > 0 ? Math.max(3, f * 100) : 0) + '%';
    return h('div', { class: 'gw-meter', 'data-level': f >= 1 ? 'full' : f >= 0.8 ? 'high' : 'ok' },
      h('span', { class: 'num', text: label }), h('span', { class: 'track', 'aria-hidden': 'true' }, fill), sub ? h('span', { class: 'cell-sub', text: sub }) : null);
  }

  function pct(n, total) {
    if (!total) return '0%';
    const p = (n / total) * 100;
    return (p > 0 && p < 1 ? '<1' : Math.round(p)) + '%';
  }

  function decBadge(r) {
    const d = decOf(r);
    return h('span', { class: 'badge gw-dec', 'data-tone': d.tone, 'data-group': d.group }, icon(d.icon, 13), d.label);
  }

  function verdictBadge(v) { return CAT[v] ? badge(v) : tone('', v || 'none'); }

  function mountGateway() {
    const st = app.filters.gateway;
    if (!GROUPS.some((g) => g.key === st.decision)) st.decision = '';
    for (const k of ['verdict', 'reason', 'agent', 'launch', 'deny']) if (typeof st[k] !== 'string') st[k] = '';
    // The requests are the last block of the page: one button goes to them, with the table's header at the top of the window.
    const goRequests = AT.button('Go to the requests', () => {
      if (!shell) return;
      (shell.requests.querySelector('table') || shell.requests).scrollIntoView({ block: 'start' });
      shell.requests.querySelector('#gw-h-req').focus({ preventScroll: true });
    }, { icon: 'chevron', title: 'Scroll to the table of requests' });
    goRequests.hidden = true;
    goRequests.classList.add('gw-go');
    const head = pageHead('Gateway log', '', goRequests);
    const slot = h('div', { class: 'gw' });
    root.append(head.el, slot);

    const wait = h('div', { class: 'card empty', hidden: true },
      h('h2', { text: 'Waiting for the gateway log' }),
      h('p', { text: 'If an error shows above, the file named with --gateway-log could not be read. The gateway writes it as JSON lines:' }),
      h('pre', { class: 'gw-cmd', text: MAKE_LOG }),
      h('p', { class: 'small', text: 'The page reads the file again whenever it changes.' }));
    slot.append(wait);
    const waitTimer = setTimeout(() => { wait.hidden = false; }, 700);

    let data = null;
    let shell = null;
    let limit = PAGE;
    let showAllLaunches = false;
    let showAllReasons = false;
    let showAllDenials = false;
    let showAllQuotas = false;
    const open = new Set();
    const recKey = (r) => [r.time, r.remote, r.launch_id, r.path, r.request_bytes, r.status].join('|');

    // ---------- filtering ----------

    function matches(r, skip) {
      const d = decOf(r);
      if (skip !== 'decision' && st.decision && d.group !== st.decision) return false;
      if (skip !== 'verdict' && st.verdict && (r.verdict || 'none') !== st.verdict) return false;
      if (skip !== 'reason' && st.reason && r.reason !== st.reason) return false;
      if (skip !== 'agent' && st.agent && (st.agent === NONE ? r.agent : r.agent !== st.agent)) return false;
      if (skip !== 'launch' && st.launch && (st.launch === NONE ? r.launch_id : r.launch_id !== st.launch)) return false;
      if (skip !== 'deny' && st.deny && denyKey(r) !== st.deny) return false;
      const q = st.q.trim().toLowerCase();
      if (skip !== 'q' && q && !r._text.includes(q)) return false;
      return true;
    }

    function setFilter(k, v) {
      st[k] = st[k] === v ? '' : v;
      limit = PAGE;
      syncControls();
      draw();
    }

    // ---------- summary ----------

    function tile(cat, ic, n, label, sub, title) {
      return h('div', { class: 'tile gw-tile', 'data-cat': cat }, h('div', { class: 'tile-n', text: n }),
        h('div', { class: 'tile-l' }, ic ? icon(ic, 14) : null, label), h('div', { class: 'cell-sub', title: title || null, text: sub || ' ' }));
    }

    function renderSummary() {
      const g = data;
      const dec = g.decisions || {};
      let ok = 0; let no = 0; let err = 0;
      for (const [k, n] of Object.entries(dec)) {
        const grp = (DECISIONS[k] || { group: 'error' }).group;
        if (grp === 'ok') ok += n; else if (grp === 'refused') no += n; else err += n;
      }
      const span = g.first ? dt(Date.parse(g.first)) + ' to ' + dt(Date.parse(g.last)) : '';
      shell.tiles.replaceChildren(
        tile('', null, g.requests, 'Requests', span, span ? window.ATTime.note() : ''),
        tile('through', 'check', ok, 'Let through', pct(ok, g.requests) + ' of requests'),
        tile('refused', 'x', no, 'Refused', pct(no, g.requests) + ' of requests'),
        tile('error', 'bang', err, 'Errors', 'no route, too large, upstream'),
        tile('', null, bytes(g.request_bytes), 'Sent', bytes(g.response_bytes) + ' received'));
      const sm = g.summary || {};
      const tokens = (sm.tokens_in || 0) + (sm.tokens_out || 0);
      shell.tiles.dataset.n = '5';
      if (tokens || sm.unknown) {
        shell.tiles.append(tile('', null, tok(tokens), 'Tokens', tok(sm.tokens_in || 0) + ' in · ' + tok(sm.tokens_out || 0) + ' out' + (sm.unknown ? ' · ' + sm.unknown + ' unread' : '')));
        shell.tiles.dataset.n = '6';
      }
      if (no) shell.tiles.querySelector('[data-cat="refused"]').classList.add('gw-alarm');
    }

    // ---------- breakdown bars ----------

    function barList(entries, total, kind, meaning) {
      const max = Math.max(1, ...entries.map((e) => e[1]));
      return h('ul', { class: 'gw-bars' }, entries.map(([key, n]) => {
        const cat = CAT[key] ? key : kind === 'reason' ? 'claim-invalid' : '';
        const on = st[kind] === key;
        const fill = h('span', { class: 'fill', 'data-cat': cat || null });
        fill.style.width = Math.max(2, (n / max) * 100) + '%';
        const label = h('button', { type: 'button', class: 'gw-barbtn', 'aria-pressed': String(on), 'data-fk': kind + '-' + key,
          title: 'Show only requests with this ' + kind, onclick: () => { const turnOn = st[kind] !== key; setFilter(kind, key); if (turnOn) shell.requests.scrollIntoView({ block: 'start' }); } }, CAT[key] ? icon(CAT[key].icon, 13) : null, h('span', { text: key }));
        return h('li', {}, label, h('span', { class: 'track' }, fill), h('span', { class: 'v num' }, n, h('span', { class: 'pct', text: ' ' + pct(n, total) })),
          meaning && meaning[key] ? h('div', { class: 'cell-sub gw-mean', text: meaning[key] }) : null);
      }));
    }

    function renderBreakdown() {
      const g = data;
      const vs = Object.entries(g.verdicts || {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
      const rs = Object.entries(g.reasons || {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
      const rtotal = rs.reduce((s, e) => s + e[1], 0);
      const RMAX = 6;
      const shownR = showAllReasons ? rs : rs.slice(0, RMAX);
      shell.breakdown.replaceChildren(
        h('section', { class: 'card', 'aria-labelledby': 'gw-hv' }, h('div', { class: 'card-head' }, h('h2', { id: 'gw-hv', text: 'Verdicts' }), h('span', { class: 'small muted', text: 'Whole log. Press one to filter the requests.' })),
          h('div', { class: 'card-body' }, vs.length ? barList(vs, g.requests, 'verdict', VERDICTS) : h('p', { class: 'muted', text: 'No verdicts.' }))),
        h('section', { class: 'card', 'aria-labelledby': 'gw-hr' }, h('div', { class: 'card-head' }, h('h2', { id: 'gw-hr', text: 'Why proofs failed' }), h('span', { class: 'small muted', text: plural(rtotal, 'request') + ' with a reason' })),
          h('div', { class: 'card-body' }, rs.length ? [barList(shownR, rtotal, 'reason', REASONS),
            rs.length > RMAX ? h('button', { type: 'button', class: 'gw-btn', 'data-fk': 'reasons-more', onclick: () => { showAllReasons = !showAllReasons; renderBreakdown(); refocus('reasons-more'); }, text: showAllReasons ? 'Show fewer reasons' : 'Show all ' + rs.length + ' reasons' }) : null]
            : h('p', { class: 'muted', text: 'No proof failed. Requests without a proof have the verdict untagged, not a reason.' }))));
    }

    // ---------- refusals by rule ----------

    function renderDenials() {
      const list = (data.summary && data.summary.denials) || [];
      if (!list.length) { shell.denials.replaceChildren(); return; }
      const LIM = 6;
      const shown = showAllDenials ? list : list.slice(0, LIM);
      const total = list.reduce((n, d) => n + d.refused, 0);
      const observed = list.reduce((n, d) => n + d.observed, 0);
      const max = Math.max(1, ...list.map((d) => d.refused + d.observed));
      const items = shown.map((d) => {
        const key = d.reason + '|' + (d.rule || '');
        const on = st.deny === key;
        const fill = h('span', { class: 'fill', 'data-cat': d.refused ? 'claim-invalid' : 'untagged' });
        fill.style.width = Math.max(2, ((d.refused + d.observed) / max) * 100) + '%';
        const name = h('span', { class: 'gw-denyname' }, h('span', { text: d.reason }), d.rule ? h('span', { class: 'gw-rule mono', text: d.rule }) : null);
        const label = d.refused
          ? h('button', { type: 'button', class: 'gw-barbtn', 'aria-pressed': String(on), 'data-fk': 'deny-' + key, title: 'Show only these refusals',
            onclick: () => { const turnOn = st.deny !== key; setFilter('deny', key); if (turnOn) shell.requests.scrollIntoView({ block: 'start' }); } }, icon('x', 13), name)
          : h('span', { class: 'gw-barbtn gw-barstatic' }, icon('bang', 13), name);
        const v = h('span', { class: 'v num' }, d.refused ? d.refused + ' refused' : '', d.refused && d.observed ? h('br') : null,
          d.observed ? h('span', { class: 'pct', text: d.observed + ' would be refused' }) : null);
        const mean = denyMean(d.reason) + (d.observed && !d.refused ? ' Observe mode lets these through and only logs them.' : '');
        return h('li', {}, label, h('span', { class: 'track' }, fill), v, mean ? h('div', { class: 'cell-sub gw-mean', text: mean }) : null);
      });
      shell.denials.replaceChildren(h('section', { class: 'card', 'aria-labelledby': 'gw-hd' },
        h('div', { class: 'card-head' }, h('h2', { id: 'gw-hd', text: 'Refusals by rule' }),
          h('span', { class: 'small muted', text: plural(total, 'request') + ' refused' + (observed ? ', ' + observed + ' more would be in require mode' : '') })),
        h('div', { class: 'card-body' }, h('ul', { class: 'gw-bars gw-denials' }, items),
          list.length > LIM ? h('button', { type: 'button', class: 'gw-btn', 'data-fk': 'denials-more', onclick: () => { showAllDenials = !showAllDenials; renderDenials(); refocus('denials-more'); },
            text: showAllDenials ? 'Show fewer' : 'Show all ' + list.length }) : null)));
    }

    // ---------- quotas ----------

    function renderQuotas() {
      const list = (data.summary && data.summary.quotas) || [];
      if (!list.length) { shell.quotas.replaceChildren(); return; }
      const LIM = 8;
      const shown = showAllQuotas ? list : list.slice(0, LIM);
      const none = (what) => h('span', { class: 'muted', text: what });
      shell.quotas.replaceChildren(h('section', { class: 'card', 'aria-labelledby': 'gw-hq' },
        h('div', { class: 'card-head' }, h('h2', { id: 'gw-hq', text: 'Quota use' }),
          h('span', { class: 'small muted', text: 'The newest request of each tag and quota rule in the log' + (data.summary.dropped ? ' (' + data.summary.dropped + ' more left out)' : '') })),
        h('div', { class: 'table-wrap' }, h('table', { class: 'gw-qtable' }, h('caption', { class: 'sr-only', text: 'Use of each quota rule by tag' }),
          h('thead', {}, h('tr', {}, ['Quota', 'Agent', 'Requests', 'Tokens today', 'Refused', 'Last request'].map((x) => h('th', { scope: 'col', text: x })))),
          h('tbody', {}, shown.map((q) => {
            const hasLeft = q.rpm && q.requests_left !== undefined && q.requests_left !== null;
            const over = q.refused + q.observed > 0;
            return h('tr', { class: over ? 'gw-refused' : null },
              td('Quota', [h('div', { class: 'cell-main mono', text: q.rule }), h('div', { class: 'cell-sub', text: plural(q.requests, 'request') + ' in the log' })], 'cell-first'),
              td('Agent', q.tag_id ? [h('div', { class: 'cell-main', text: [q.agent, q.owner].filter(Boolean).join(' · ') || shortId(q.tag_id) }), h('div', { class: 'cell-sub mono', title: q.tag_id, text: shortId(q.tag_id) })] : h('span', { class: 'muted', text: 'no tag' })),
              td('Requests', hasLeft ? meter(1 - q.requests_left / q.rpm, Math.max(0, q.rpm - q.requests_left) + ' of ' + q.rpm + ' used', q.requests_left + ' left, ' + q.rpm + ' a minute') : q.rpm ? h('span', { class: 'num', text: q.rpm + ' a minute' }) : none('no rate limit')),
              td('Tokens today', q.tokens_limit ? meter(q.tokens_used / q.tokens_limit, tok(q.tokens_used) + ' of ' + tok(q.tokens_limit),
                tok(q.tokens_in) + ' in · ' + tok(q.tokens_out) + ' out' + (q.unknown ? ' · ' + q.unknown + ' unread' : '')) : none('no budget')),
              td('Refused', over ? [q.refused ? h('div', { class: 'gw-refused-n' }, icon('x', 11), q.refused + ' refused') : null,
                q.observed ? h('div', { class: 'cell-sub', text: q.observed + ' would be refused' }) : null] : h('span', { class: 'muted', text: 'none' })),
              td('Last request', [timeEl(q.last), AT.subAgo(q.last)]));
          })))),
        list.length > LIM ? h('div', { class: 'card-body gw-more' }, h('button', { type: 'button', class: 'gw-btn', 'data-fk': 'quotas-more',
          onclick: () => { showAllQuotas = !showAllQuotas; renderQuotas(); refocus('quotas-more'); }, text: showAllQuotas ? 'Show fewer' : 'Show all ' + list.length })) : null));
    }

    // ---------- requests over time ----------

    const SIZES = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400].map((s) => s * 1000);
    function sizeLabel(ms) {
      const s = ms / 1000;
      if (s < 60) return s + ' s';
      if (s < 3600) return s / 60 + ' min';
      if (s < 86400) return s / 3600 + ' h';
      return s / 86400 + ' d';
    }

    function renderStrip(rows) {
      const box = shell.strip;
      if (!rows.length) { box.replaceChildren(h('p', { class: 'muted gw-none', text: 'No requests to plot.' })); return; }
      const times = rows.map((r) => Date.parse(r.time)).filter((t) => !isNaN(t));
      const min = Math.min(...times);
      const max = Math.max(...times);
      const span = max - min;
      const size = SIZES.find((s) => span / s <= 59) || Math.ceil(span / 59 / 86400000) * 86400000;
      const start = Math.floor(min / size) * size;
      const n = Math.floor((max - start) / size) + 1;
      const buckets = Array.from({ length: n }, () => ({ ok: 0, refused: 0, error: 0, total: 0 }));
      for (const r of rows) {
        const t = Date.parse(r.time);
        if (isNaN(t)) continue;
        const b = buckets[Math.floor((t - start) / size)];
        b[decOf(r).group]++;
        b.total++;
      }
      const peak = Math.max(...buckets.map((b) => b.total));
      const refused = buckets.reduce((s, b) => s + b.refused, 0);
      const bars = h('div', { class: 'gw-bars-strip', role: 'img',
        'aria-label': 'Requests over time, ' + plural(rows.length, 'request') + ' from ' + dt(min) + ' to ' + dt(max)
          + ', in bars of ' + sizeLabel(size) + '. Busiest bar: ' + plural(peak, 'request') + '. ' + refused + ' refused.' });
      buckets.forEach((b, i) => {
        const col = h('div', { class: 'gw-b', title: dt(start + i * size) + ' ' + window.ATTime.zoneShort(new Date(start + i * size)) + ' for ' + sizeLabel(size) + ': ' + plural(b.total, 'request')
          + (b.total ? ' (' + b.ok + ' let through, ' + b.refused + ' refused, ' + b.error + ' errors)' : '') });
        for (const g of ['ok', 'error', 'refused']) {
          if (!b[g]) continue;
          const seg = h('div', { class: 'gw-seg', 'data-g': g });
          seg.style.height = (b[g] / peak) * 100 + '%';
          col.append(seg);
        }
        bars.append(col);
      });
      const scale = h('div', { class: 'gw-scale' }, AT.zoned(h('span', { text: dt(start) }), start), h('span', { class: 'gw-peak', text: 'busiest bar: ' + plural(peak, 'request') + ' per ' + sizeLabel(size) }),
        AT.zoned(h('span', { text: dt(Math.min(start + n * size, max + 1000)) }), Math.min(start + n * size, max + 1000)));
      const legend = h('ul', { class: 'gw-legend' }, [['ok', 'Let through'], ['refused', 'Refused'], ['error', 'Error']].map(([g, l]) => h('li', {}, h('span', { class: 'gw-sw gw-seg', 'data-g': g }), l)));
      box.replaceChildren(bars, scale, legend);
    }

    // ---------- launches ----------

    function renderLaunches() {
      const list = data.launches || [];
      if (!list.length) { shell.launches.replaceChildren(); return; }
      const LIM = 8;
      const shown = showAllLaunches ? list : list.slice(0, LIM);
      shell.launches.replaceChildren(h('section', { class: 'card', 'aria-labelledby': 'gw-hl' },
        h('div', { class: 'card-head' }, h('h2', { id: 'gw-hl', text: 'By launch' }), h('span', { class: 'small muted', text: plural(list.length, 'launch', 'launches') + ', most recent first' })),
        h('div', { class: 'table-wrap' }, h('table', {}, h('caption', { class: 'sr-only', text: 'Gateway traffic per launch' }),
          h('thead', {}, h('tr', {}, ['Launch', 'Verdicts', 'Requests', 'Sent / received', 'Last request'].map((x) => h('th', { scope: 'col', text: x })), h('th', { scope: 'col' }, h('span', { class: 'sr-only', text: 'Actions' })))),
          h('tbody', {}, shown.map((l) => {
            const key = l.launch_id || NONE;
            return h('tr', {},
              td('Launch', l.launch_id ? [h('div', { class: 'cell-main', text: [l.agent, l.owner].filter(Boolean).join(' · ') || 'launch' }),
                h('div', { class: 'cell-sub mono', title: l.launch_id, text: shortId(l.launch_id) + (l.host ? ' · ' + l.host : '') })]
                : [h('div', { class: 'cell-main', text: 'No launch id' }), h('div', { class: 'cell-sub', text: 'untagged requests and proofs too broken to name a launch' })], 'cell-first'),
              td('Verdicts', Object.entries(l.verdicts || {}).sort((a, b) => b[1] - a[1]).map(([k, n]) => h('span', { class: 'gw-pair' }, verdictBadge(k), ' ', h('span', { class: 'num', text: n })))),
              td('Requests', [h('span', { class: 'num', text: l.requests }), h('div', { class: 'cell-sub', text: l.forwarded + ' through' + (l.errors ? ', ' + l.errors + ' errors' : '') }),
                l.rejected ? h('div', { class: 'gw-refused-n' }, icon('x', 11), l.rejected + ' refused') : null]),
              td('Sent / received', h('span', { class: 'num nowrap', text: bytes(l.request_bytes) + ' / ' + bytes(l.response_bytes) })),
              td('Last request', [timeEl(l.last), AT.subAgo(l.last)]),
              td('', [h('button', { type: 'button', class: 'gw-btn', 'aria-pressed': String(st.launch === key), 'data-fk': 'launch-' + key,
                'aria-label': 'Show requests of ' + (l.launch_id ? shortId(l.launch_id) : 'untagged traffic'), text: 'Show requests', onclick: () => { setFilter('launch', key); shell.requests.scrollIntoView({ block: 'start' }); } }),
                l.launch_id ? h('a', { class: 'gw-btn gw-tl', href: '#/agent/' + encodeURIComponent(l.launch_id), 'aria-label': 'Activity timeline of ' + shortId(l.launch_id), text: 'Timeline' }) : null], 'cell-act2'));
          }))),
        ),
        list.length > LIM ? h('div', { class: 'card-body gw-more' }, h('button', { type: 'button', class: 'gw-btn', 'data-fk': 'launches-more',
          onclick: () => { showAllLaunches = !showAllLaunches; renderLaunches(); refocus('launches-more'); }, text: showAllLaunches ? 'Show fewer launches' : 'Show all ' + list.length + ' launches' })) : null));
    }

    // ---------- filter controls ----------

    function select(label, key) {
      const sel = h('select', { id: 'gw-f-' + key, 'data-fk': 'sel-' + key });
      sel.addEventListener('change', () => { st[key] = sel.value; limit = PAGE; syncControls(); draw(); });
      return { sel, el: h('div', { class: 'gw-sel' }, h('label', { for: 'gw-f-' + key, text: label }), sel) };
    }

    function fillSelect(c, key, counts, any, noneLabel) {
      const items = [...counts].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])));
      const opts = [['', any], ...items.map(([k, n]) => [k, (k === NONE ? noneLabel : k) + ' (' + n + ')'])];
      if (st[key] && !opts.some((o) => o[0] === st[key])) opts.push([st[key], (st[key] === NONE ? noneLabel : st[key]) + ' (0)']);
      const sig = JSON.stringify(opts);
      if (c.sig !== sig) {
        c.sig = sig;
        c.sel.replaceChildren(...opts.map(([v, l]) => h('option', { value: v, text: l })));
      }
      c.sel.value = st[key];
    }

    function syncControls() {
      const recs = data.records;
      const tally = (fn, skip) => {
        const m = new Map();
        for (const r of recs) if (matches(r, skip)) { const k = fn(r); m.set(k, (m.get(k) || 0) + 1); }
        return m;
      };
      fillSelect(shell.selVerdict, 'verdict', tally((r) => r.verdict || 'none', 'verdict'), 'All verdicts');
      fillSelect(shell.selReason, 'reason', new Map([...tally((r) => r.reason || '', 'reason')].filter((e) => e[0])), 'All reasons');
      fillSelect(shell.selAgent, 'agent', tally((r) => r.agent || NONE, 'agent'), 'All agents', 'no agent');
      const counts = { '': 0, ok: 0, refused: 0, error: 0 };
      for (const r of recs) if (matches(r, 'decision')) { counts[''] ++; counts[decOf(r).group]++; }
      shell.chips.update(counts, st.decision);
      for (const b of shell.bar.querySelectorAll('.chip')) b.classList.toggle('gw-chip-refused', b._key === 'refused');
      renderBars();
    }

    // renderBars keeps the pressed state of the breakdown bars in step with the filters.
    function renderBars() {
      for (const b of slot.querySelectorAll('.gw-barbtn[data-fk]')) {
        const [kind, ...rest] = b.dataset.fk.split('-');
        b.setAttribute('aria-pressed', String(st[kind] === rest.join('-')));
      }
      for (const b of slot.querySelectorAll('[data-fk^="launch-"]')) b.setAttribute('aria-pressed', String(st.launch === b.dataset.fk.slice(7)));
    }

    function activePills() {
      const out = [];
      const add = (k, text) => out.push(h('span', { class: 'gw-pill' }, text, h('button', { type: 'button', 'aria-label': 'Remove filter ' + text, 'data-fk': 'pill-' + k, onclick: () => setFilter(k, st[k]) }, icon('x', 12))));
      if (st.verdict) add('verdict', 'verdict ' + st.verdict);
      if (st.reason) add('reason', 'reason ' + st.reason);
      if (st.agent) add('agent', 'agent ' + (st.agent === NONE ? 'none' : st.agent));
      if (st.launch) add('launch', 'launch ' + (st.launch === NONE ? 'none' : shortId(st.launch)));
      if (st.deny) add('deny', 'refused ' + st.deny.replace('|', st.deny.endsWith('|') ? '' : ' · '));
      return out;
    }

    function refocus(fk) {
      const again = [...slot.querySelectorAll('[data-fk]')].find((e) => e.dataset.fk === fk);
      if (again) again.focus({ preventScroll: true });
    }

    // ---------- request table ----------

    function detailId(cols, r) { return 'gw-d-' + (cols + '-' + recKey(r)).replace(/[^a-zA-Z0-9]+/g, '-'); }

    function detail(r, cols) {
      const cells = FIELDS.map(([title, keys]) => {
        const kv = [];
        for (const [k, label] of keys) {
          let v = r[k];
          if (v === undefined || v === null || v === '') continue;
          if (k === 'request_bytes' || k === 'response_bytes') v = bytes(v) + ' (' + v + ' bytes)';
          else if (k === 'duration_ms') v = v + ' ms';
          else if (k === 'mine') v = v ? 'yes, a tag of the gateway keys' : 'no';
          else if (k === 'reason' && REASONS[v]) v = v + ' - ' + REASONS[v];
          else if (k === 'deny_reason' && denyMean(v)) v = v + ' - ' + denyMean(v);
          else if (k === 'retry_after') v = v + ' s';
          else if (k === 'quota_use') v = (v || []).map(useText).join('; ');
          else if (k === 'tokens_in' || k === 'tokens_out') v = Number(v).toLocaleString();
          else if (k === 'status' && v === 0) continue;
          kv.push(h('dt', { text: label }), h('dd', { class: MONO.has(k) ? 'mono' : null }, String(v), k === 'tag_id' || k === 'launch_id' ? copyButton(r[k], label.toLowerCase()) : null));
        }
        return h('div', {}, h('h3', { text: title }), h('dl', { class: 'kv' }, kv));
      });
      return h('tr', { class: 'detail', id: detailId(cols, r) }, h('td', { colspan: cols }, h('div', { class: 'gw-detail' }, cells)));
    }

    // ---------- columns ----------

    // The columns of the request table. A column that no loaded request has anything in (a log without paths, or
    // without tags) is left out instead of reserving its width for a row of dashes; the note above the table says
    // which. The test is on every loaded request, not on the filtered rows, so the columns do not jump about while
    // the person filters. In compact mode the second line of a cell is a hover text (title), so a row is one line.
    const COLS = [
      { key: 'decision', label: 'Decision', always: true,
        cell: (r) => td('Decision', [decBadge(r), r.status ? h('div', { class: 'cell-sub gw-status' }, h('span', { class: 'gw-http', text: 'HTTP ' }), String(r.status)) : null], 'cell-first') },
      { key: 'time', label: 'Time', always: true,
        cell: (r) => td('Time', [timeEl(r.time), AT.subAgo(r.time)], 'nowrap') },
      { key: 'verdict', label: 'Verdict', has: (r) => !!(r.verdict || r.reason),
        cell: (r) => { const c = td('Verdict', [verdictBadge(r.verdict), r.reason ? h('div', { class: 'cell-reason', text: r.reason }) : null]); if (r.reason) c.title = r.reason; return c; } },
      { key: 'agent', label: 'Agent', has: (r) => !!(r.tag_id || r.agent),
        cell: (r) => (r.tag_id || r.agent
          ? td('Agent', [h('div', { class: 'cell-main' }, r.agent || r.owner || shortId(r.tag_id), r.agent && r.owner ? h('span', { class: 'gw-owner', text: ' · ' + r.owner }) : null),
            h('div', { class: 'cell-sub mono', title: r.tag_id, text: shortId(r.tag_id) })], 'gw-c-agent')
          : td('Agent', h('span', { class: 'muted', text: 'no tag' }))) },
      { key: 'request', label: 'Request', has: (r) => !!(r.method || r.path || r.upstream),
        cell: (r) => {
          const line = ((r.method || '') + ' ' + (r.path || '')).trim();
          const c = td('Request', [h('div', { class: 'mono gw-path', text: line }), r.upstream ? h('div', { class: 'cell-sub gw-path', text: 'to ' + r.upstream }) : null], 'gw-c-request');
          c.title = line + (r.upstream ? ' to ' + r.upstream : '');
          return c;
        } },
      { key: 'size', label: 'Size', has: (r) => !!(r.request_bytes || r.response_bytes || r.duration_ms),
        cell: (r) => td('Size', [h('span', { class: 'num nowrap', text: bytes(r.request_bytes) + ' / ' + bytes(r.response_bytes) }), r.duration_ms ? h('div', { class: 'cell-sub gw-dur', text: r.duration_ms + ' ms' }) : null], 'gw-c-size') },
    ];

    let colsOf = null; // the payload the memo below is for
    let colsMemo = null;
    function visibleColumns() {
      if (colsOf !== data) { colsOf = data; colsMemo = COLS.filter((c) => c.always || data.records.some(c.has)); }
      const cols = colsMemo;
      const hidden = COLS.filter((c) => !cols.includes(c)).map((c) => c.label);
      shell.hiddenCols.textContent = hidden.length ? 'Not shown, because no loaded request has anything in it: ' + hidden.join(', ') + '.' : '';
      shell.hiddenCols.hidden = !hidden.length;
      return cols;
    }

    function draw() {
      const prev = document.activeElement;
      const fk = prev && prev.dataset ? prev.dataset.fk : null;
      const rows = data.records.filter((r) => matches(r));
      const total = data.records.length;
      shell.count.textContent = rows.length === total ? plural(total, 'request') + ' loaded' : 'Showing ' + rows.length + ' of ' + total + ' loaded requests';
      const pills = activePills();
      shell.pills.replaceChildren(...(pills.length ? [...pills, h('button', { type: 'button', class: 'gw-btn', 'data-fk': 'pills-clear', text: 'Clear filters',
        onclick: () => { st.verdict = st.reason = st.agent = st.launch = st.deny = st.decision = ''; st.q = ''; shell.search.value = ''; limit = PAGE; syncControls(); draw(); } })] : []));
      shell.pills.hidden = !pills.length;
      shell.folds.setActive([st.decision, st.verdict, st.reason, st.agent, st.launch, st.deny].filter(Boolean).length);
      renderStrip(rows);
      renderBars();

      const note = data.requests > total ? 'The table and the strip show the newest ' + total + ' of ' + data.requests + ' requests. The totals above count the whole log.' : '';
      shell.note.textContent = note;
      shell.note.hidden = !note;

      shell.table.replaceChildren();
      if (!rows.length) {
        shell.table.append(h('div', { class: 'empty' }, h('h2', { text: total ? 'No request matches' : 'The gateway log has no requests' }),
          h('p', { text: total ? 'Change the search or the filters.' : 'Lines that are not gateway log records are skipped. The gateway writes one line per request.' })));
        return;
      }
      const cols = visibleColumns();
      const body = h('tbody');
      for (const r of rows.slice(0, limit)) {
        const k = recKey(r);
        const isOpen = open.has(k);
        const d = decOf(r);
        const btn = h('button', { type: 'button', class: 'expand', 'aria-expanded': String(isOpen), 'aria-label': 'All fields of the request at ' + clock(r.time), 'data-fk': 'row-' + k }, icon('chevron', 16));
        if (isOpen) btn.setAttribute('aria-controls', detailId(cols.length + 1, r));
        btn.addEventListener('click', () => { if (open.has(k)) open.delete(k); else open.add(k); draw(); refocus('row-' + k); });
        body.append(h('tr', { class: [d.group === 'refused' ? 'gw-refused' : '', isOpen ? 'has-detail' : ''].join(' ').trim() || null },
          ...cols.map((c) => c.cell(r)), td('', btn, 'cell-act ta-r')));
        if (isOpen) body.append(detail(r, cols.length + 1));
      }
      shell.table.append(h('div', { class: 'table-wrap' }, h('table', { class: 'gw-table' }, h('caption', { class: 'sr-only', text: 'Gateway requests, newest first' }),
        h('thead', {}, h('tr', {}, cols.map((c) => h('th', { scope: 'col', 'data-col': c.key, text: c.label })), h('th', { scope: 'col', 'data-col': 'more' }, h('span', { class: 'sr-only', text: 'All fields' })))), body)));
      if (rows.length > limit) {
        const more = Math.min(PAGE, rows.length - limit);
        shell.table.append(h('div', { class: 'card-body gw-more' }, h('span', { class: 'small muted', text: 'Showing ' + limit + ' of ' + rows.length + '. ' }),
          h('button', { type: 'button', class: 'gw-btn', 'data-fk': 'more', text: 'Show ' + more + ' more', onclick: () => { limit += PAGE; draw(); refocus('more'); } })));
      }
      if (fk && !prev.isConnected) refocus(fk);
    }

    // renderClock says when requests of the log are dated ahead of this clock: an event cannot be in the future,
    // so the log's clock (or this one) is off, and "5m ago" would mislead.
    function renderClock() {
      const c = AT.gatewayAhead(data);
      shell.clock.replaceChildren();
      shell.clock.hidden = !c;
      if (!c) return;
      shell.clock.append(AT.banner('warn', 'Clock ahead (' + AT.span(c.ms) + '). ',
        plural(c.requests, 'request') + (c.requests === 1 ? ' is' : ' are') + ' dated ahead of this machine’s clock (' + clock(new Date().toISOString()) + '); the newest by '
        + AT.span(c.ms) + '. The gateway’s clock runs ahead, or the log was edited. Rows with such a time say “clock ahead” instead of how long ago they were.'));
    }

    // ---------- build ----------

    function build() {
      const chips = chipGroup('Filter by decision', GROUPS, st.decision, (k) => { st.decision = st.decision === k ? '' : k; limit = PAGE; syncControls(); draw(); });
      const count = h('p', { class: 'count', role: 'status', 'aria-live': 'polite' });
      const sb = searchBox('Search requests', 'Search agent, tag, path, reason, launch...', st.q, (v) => { st.q = v; limit = PAGE; syncControls(); draw(); });
      const selVerdict = select('Verdict', 'verdict');
      const selReason = select('Reason', 'reason');
      const selAgent = select('Agent', 'agent');
      const sels = h('div', { class: 'gw-sels' }, selVerdict.el, selReason.el, selAgent.el);
      const folds = AT.filterToggle([chips.el, sels]);
      const bar = h('div', { class: 'toolbar gw-toolbar' }, sb, folds.el, chips.el, sels, count);
      shell = {
        chips, count, bar, folds, search: sb.querySelector('input'),
        selVerdict, selReason, selAgent,
        clock: h('div', { class: 'gw-clock', hidden: true }),
        tiles: h('div', { class: 'tiles gw-tiles' }),
        breakdown: h('div', { class: 'grid gw-breakdown' }),
        denials: h('div', {}),
        quotas: h('div', {}),
        strip: h('div', { class: 'card-body gw-strip' }),
        launches: h('div', {}),
        pills: h('div', { class: 'gw-pills', hidden: true }),
        note: h('p', { class: 'small muted gw-note', hidden: true }),
        hiddenCols: h('p', { class: 'small muted gw-note', hidden: true }),
        table: h('div', {}),
      };
      shell.requests = h('section', { class: 'gw-requests', 'aria-labelledby': 'gw-h-req' },
        h('div', { class: 'gw-reqhead' }, h('h2', { class: 'gw-h2', id: 'gw-h-req', tabindex: '-1', text: 'Requests' }), AT.densityToggle()), bar, shell.pills, shell.note, shell.hiddenCols, h('div', { class: 'card' }, shell.table));
      slot.replaceChildren(shell.clock, shell.tiles, h('section', { class: 'card', 'aria-labelledby': 'gw-ht' },
        h('div', { class: 'card-head' }, h('h2', { id: 'gw-ht', text: 'Requests over time' })), shell.strip), shell.breakdown, shell.denials, shell.quotas, shell.launches, shell.requests);
    }

    return (g) => {
      clearTimeout(waitTimer);
      if (g && g.unconfigured) {
        head.sub.textContent = 'What the agent-tag gateway let through and what it refused.';
        slot.replaceChildren(h('div', { class: 'card empty' }, h('h2', { text: 'No gateway log given' }),
          h('p', { text: 'The dashboard shows a gateway log file you name when you start it. The gateway writes one as it runs; then start the dashboard with it:' }),
          h('pre', { class: 'gw-cmd', text: MAKE_LOG }), h('p', { class: 'small', text: 'The dashboard reads the file again whenever it changes. Restart it with --gateway-log and reload this page.' })));
        shell = null; data = null;
        goRequests.hidden = true;
        return;
      }
      data = g;
      for (const r of data.records) r._text = [r.decision, r.status, r.verdict, r.reason, r.detail, r.tag_id, r.kid, r.owner, r.agent, r.kind, r.purpose, r.launch_id, r.launch, r.host, r.device, r.session_id, r.path, r.route, r.upstream, r.method, r.remote, r.gateway,
        r.deny_reason, r.deny_rule, r.quota, r.quota_rule, r.policy_rule, r.policy_reason].join(' ').toLowerCase();
      const t = new Date(g.modified);
      head.sub.title = window.ATTime.note();
      head.sub.textContent = g.file + ' · written ' + (isNaN(t) ? 'at an unknown time' : clock(g.modified) + ' (' + ago(g.modified) + ')') + ' · ' + plural(g.requests, 'request')
        + (g.skipped ? ' · ' + plural(g.skipped, 'line') + ' skipped as not records' : '');
      if (!shell) build();
      goRequests.hidden = false;
      renderClock();
      renderSummary();
      renderBreakdown();
      renderDenials();
      renderQuotas();
      renderLaunches();
      syncControls();
      draw();
    };
  }

  // heavy: the page holds the newest thousand requests, so main.js does not prefetch it; it asks for the totals
  // alone (summary) to keep the count in the navigation.
  AT.routes.gateway = { title: 'Gateway log', load: () => api('/api/gateway'), summary: () => api('/api/gateway?summary=1'), heavy: true, mount: mountGateway };
})();
