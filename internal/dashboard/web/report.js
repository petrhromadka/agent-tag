// agent-tag dashboard: Reconcile report page.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
'use strict';

(() => {
  const AT = window.AT;
  const { agentTable, h, icon, CATS, CAT, catOf, badge, tone, ago, clock, timeEl, shortId, bytes, plural, api, root, app, pageHead, td } = AT;

  const DAY = 24 * 3600 * 1000;
  const MAKE_REPORT = 'agent-tag reconcile --input edr:export.json --format json > reconcile.json\nagent-tag dashboard --report reconcile.json';

  // What each claim-invalid reason means, in one line (docs/reconcile.md).
  const REASONS = {
    'launcher-not-genuine': 'The process that claims the tag is not a known agent-tag build: a fake launcher.',
    'unknown-tag': 'The tag is in no registry you read, or it is signed by a key you do not trust.',
    'bad-signature': 'The signed tag is malformed or its signature does not verify.',
    'expired': 'The tag had expired when the process started.',
    'not-yet-valid': 'The tag was not valid yet when the process started.',
    'revoked': 'The tag was revoked before the process started.',
    'binding-mismatch:host': 'The device is not among the hosts the tag is bound to.',
    'binding-mismatch:user': 'The account is not among the users the tag is bound to.',
    'binding-mismatch:exe': 'The program that ran is not the one the tag is bound to: a stolen tag.',
    'binding-mismatch:launch': 'The tag does not allow how it was applied (run, wrap or attach).',
    'binding-mismatch:mode': 'The tag does not allow the permission mode the agent was started in (bypass or auto-approve).',
  };
  const REASON_FALLBACK = 'The claim fails the check this reason names.';

  const LLM_FINDINGS = {
    'unknown-launch': 'The gateway saw a launch id that no launch log or telemetry knows: a valid proof from a process this endpoint never recorded starting.',
    'host-mismatch': 'The host in the launch certificate differs from the device the telemetry saw the launch on.',
    'no-gateway-traffic': 'The launcher said it pointed its agent at a gateway, and no gateway record names the launch. The agent may bypass the gateway.',
  };

  const EGRESS_FINDINGS = {
    'egress-unattributed': 'Something talked to an AI endpoint and no valid tag stands behind it: an untagged process, a claim that fails, or (for a log without processes) a device or account that runs no verified agent.',
    'egress-outside-scope': 'A verified agent reached an AI host that the hosts scope signed into its tag does not allow.',
    'relay-candidate': 'An agent is pointed at an API host that is in no catalog: a relay between the agent and its model provider, or a provider the catalog lacks.',
  };

  function commandBlock(text) { return h('pre', { class: 'rp-cmd', text }); }

  function th(cols) { return h('thead', {}, h('tr', {}, cols.map((x) => h('th', { scope: 'col', text: x })))); }

  function catBadge(v) { return CAT[v] ? badge(v) : tone('', v || 'unknown'); }

  // card makes a titled section; actions go to the right of the title.
  function card(id, title, sub, actions, ...body) {
    return h('section', { class: 'card', 'aria-labelledby': id },
      h('div', { class: 'card-head rp-head' }, h('div', {}, h('h2', { id, tabindex: '-1', text: title }), sub ? h('p', { class: 'rp-sub', text: sub }) : null), actions || null),
      ...body);
  }

  function mountReport() {
    const head = pageHead('Reconcile report', '');
    const slot = h('div', { class: 'rp' });
    root.append(head.el, slot);

    // Shown only when the file has not loaded after a moment: an error box from the loader sits above
    // it, and this says how to get a file that loads.
    const wait = h('div', { class: 'card empty', hidden: true },
      h('h2', { text: 'Waiting for the report' }),
      h('p', { text: 'If an error shows above, the file named with --report could not be read. It must be the JSON that this version of agent-tag reconcile writes:' }),
      commandBlock(MAKE_REPORT),
      h('p', { class: 'small', text: 'The page reads the file again whenever it changes, so you can fix it and wait.' }));
    slot.append(wait);
    const waitTimer = setTimeout(() => { wait.hidden = false; }, 700);

    const sec = {};
    for (const k of ['fresh', 'tiles', 'findings', 'devices', 'agents', 'launchers', 'llm', 'egress', 'inputs', 'problems']) sec[k] = h('div', { class: 'rp-' + k });
    const viewBar = h('div', { class: 'rp-viewbar' });
    let tbl = null;
    let data = null;
    let showAllDevices = false;
    const view = { device: '', cat: '', reason: '', posing: false };

    const viewKey = (v) => [v.cat, v.reason, v.posing].join('|');
    const viewActive = () => Boolean(view.cat || view.reason || view.posing);
    function setView(v) {
      const same = viewKey(v) === viewKey(view);
      Object.assign(view, same ? { cat: '', reason: '', posing: false } : v);
      if (viewActive()) app.filters.report.cat = '';
      render();
    }
    function setDevice(d) { view.device = view.device === d ? '' : d; render(); }
    function jump(el) {
      el.scrollIntoView({ block: 'start' });
      const t = el.querySelector('h2');
      if (t) t.focus({ preventScroll: true });
    }

    // ---------- pieces ----------

    function freshness() {
      const t = new Date(data.modified);
      if (isNaN(t) || Date.now() - t < DAY) return null;
      return h('div', { class: 'notice', role: 'note' }, AT.noticeIcon('warn'),
        h('strong', { text: 'This report is ' + ago(data.modified).replace(' ago', '') + ' old. ' }),
        'It shows what the telemetry recorded when it was written, not what runs now. Write a new one and this page updates by itself:',
        commandBlock(MAKE_REPORT));
    }

    function tiles(list) {
      const counts = { all: list.length };
      for (const a of list) counts[catOf(a)] = (counts[catOf(a)] || 0) + 1;
      const devs = new Set(list.map((a) => a.device)).size;
      const first = h('div', { class: 'tile rp-tile' }, h('div', { class: 'tile-n', text: counts.all }),
        h('div', { class: 'tile-l', text: 'Agents' }), h('div', { class: 'cell-sub', text: plural(devs, 'device') }));
      return h('div', { class: 'tiles rp-tiles' }, first, CATS.map((c) =>
        h('div', { class: 'tile rp-tile', 'data-cat': c.key }, h('div', { class: 'tile-n', text: counts[c.key] || 0 }),
          h('div', { class: 'tile-l' }, icon(c.icon, 14), c.label), h('div', { class: 'cell-sub', text: c.help }))));
    }

    // findings builds the list of what needs a look, worst first.
    function findings(list, launchers, llmFindings, egressFindings) {
      const rows = [];
      const invalid = list.filter((a) => catOf(a) === 'claim-invalid');
      const posing = invalid.filter((a) => a.claims_my_key);
      if (posing.length) {
        rows.push({ alarm: true, key: 'posing', badge: badge('claim-invalid', 'Poses as your agent'), n: posing.length,
          text: plural(posing.length, 'agent') + ' claim a tag of your own key and the claim fails. Someone is posing as your agent, or a tag of yours was copied.',
          show: { cat: 'claim-invalid', reason: '', posing: true } });
      }
      const byReason = new Map();
      for (const a of invalid) {
        const g = byReason.get(a.reason || '') || { n: 0, mine: 0 };
        g.n++;
        if (a.claims_my_key) g.mine++;
        byReason.set(a.reason || '', g);
      }
      for (const [reason, g] of [...byReason].sort((a, b) => b[1].n - a[1].n || a[0].localeCompare(b[0]))) {
        rows.push({ key: 'reason-' + reason, badge: badge('claim-invalid', reason || 'no reason given'), n: g.n,
          text: REASONS[reason] || REASON_FALLBACK, note: g.mine ? plural(g.mine, 'claim') + ' of your own key' : '',
          show: { cat: 'claim-invalid', reason, posing: false } });
      }
      const untagged = list.filter((a) => catOf(a) === 'untagged').length;
      if (untagged) {
        rows.push({ key: 'untagged', badge: badge('untagged'), n: untagged,
          text: 'A known agent product runs with no tag and no agent-tag launcher above it.', show: { cat: 'untagged', reason: '', posing: false } });
      }
      const byKind = new Map();
      for (const f of llmFindings) byKind.set(f.finding, (byKind.get(f.finding) || 0) + 1);
      for (const [kind, n] of byKind) {
        rows.push({ key: 'llm-' + kind, badge: tone('warn', kind), n, text: LLM_FINDINGS[kind] || 'Gateway traffic that does not add up.', to: sec.llm });
      }
      const byEgress = new Map();
      for (const f of egressFindings) byEgress.set(f.finding, (byEgress.get(f.finding) || 0) + 1);
      for (const [kind, n] of byEgress) {
        rows.push({ key: 'egress-' + kind, badge: tone('warn', kind), n, text: EGRESS_FINDINGS[kind] || 'AI traffic that does not add up.', to: sec.egress });
      }
      if (launchers.length) {
        rows.push({ key: 'launchers', badge: tone('', 'launcher without agent'), n: launchers.length,
          text: 'A launcher whose agent process is not in the telemetry: it may have ended before the EDR saw it, or the telemetry has a gap.', to: sec.launchers });
      }
      const problems = (data.problems || []).length;
      if (problems) {
        rows.push({ key: 'problems', badge: tone('warn', 'input problems'), n: problems, text: 'Lines or events of the inputs could not be used, so the report may be incomplete.', to: sec.problems });
      }
      const other = list.filter((a) => catOf(a) === 'other-owner').length;
      if (other) {
        rows.push({ key: 'other', info: true, badge: badge('other-owner'), n: other,
          text: 'A valid tag of another owner you trust. Expected on shared machines; check you know them.', show: { cat: 'other-owner', reason: '', posing: false } });
      }
      return rows;
    }

    function findingsCard(list, launchers, llmFindings, egressFindings) {
      const rows = findings(list, launchers, llmFindings, egressFindings);
      const attention = rows.filter((r) => !r.info).length;
      const body = [];
      if (!attention) {
        body.push(h('div', { class: 'rp-clear' }, icon('check', 18),
          h('div', {}, h('strong', { text: 'Nothing needs attention. ' }), list.length ? 'Every agent in this report is verified or yours.' : 'No agents in this report.')));
      }
      if (rows.length) {
        body.push(h('ul', { class: 'rp-find' }, rows.map((r) => {
          let act = null;
          if (r.show) {
            const on = viewKey(r.show) === viewKey(view);
            act = h('button', { type: 'button', class: 'rp-btn', 'aria-pressed': String(on), 'data-fk': r.key, 'aria-label': 'Show these agents in the table', text: 'Show', onclick: () => setView(r.show) });
          } else if (r.to) {
            act = h('button', { type: 'button', class: 'rp-btn', 'data-fk': r.key, 'aria-label': 'Go to the details', text: 'Details', onclick: () => jump(r.to) });
          }
          return h('li', { class: r.alarm ? 'rp-alarm' : null },
            h('div', { class: 'rp-find-k' }, r.badge),
            h('div', { class: 'rp-find-n num', text: r.n }),
            h('div', { class: 'rp-find-t' }, h('div', { text: r.text }), r.note ? h('div', { class: 'cell-reason rp-posing' }, icon('bang', 13), r.note) : null),
            h('div', { class: 'rp-find-a' }, act));
        })));
      }
      return card('h-find', 'Findings', attention ? plural(attention, 'kind') + ' of finding to look at, worst first' : '', null, ...body);
    }

    function devicesCard() {
      const byDev = new Map();
      for (const a of data.agents) {
        const g = byDev.get(a.device) || { name: a.device, total: 0 };
        g.total++;
        const c = catOf(a);
        g[c] = (g[c] || 0) + 1;
        byDev.set(a.device, g);
      }
      if (byDev.size < 2) return null;
      const rows = [...byDev.values()].sort((a, b) => (b['claim-invalid'] || 0) - (a['claim-invalid'] || 0) || (b.untagged || 0) - (a.untagged || 0) || b.total - a.total || a.name.localeCompare(b.name));
      const LIMIT = 8;
      let shown = rows;
      if (!showAllDevices && rows.length > LIMIT) {
        shown = rows.slice(0, LIMIT);
        const sel = rows.find((r) => r.name === view.device);
        if (sel && !shown.includes(sel)) shown.push(sel);
      }
      const cats = CATS.map((c) => c.key);
      const num = (g, k) => {
        const n = g[k] || 0;
        if (n && (k === 'claim-invalid' || k === 'untagged')) return badge(k, n);
        return h('span', { class: n ? 'num' : 'num muted', text: n });
      };
      const table = h('div', { class: 'table-wrap' }, h('table', { class: 'rp-devs' }, h('caption', { class: 'sr-only', text: 'Agents per device, devices with the most invalid claims first' }),
        h('thead', {}, h('tr', {}, h('th', { scope: 'col', text: 'Device' }), h('th', { scope: 'col', class: 'ta-r', text: 'Agents' }),
          CATS.map((c) => h('th', { scope: 'col', class: 'ta-r', text: c.short })))),
        h('tbody', {}, shown.map((g) => {
          const on = view.device === g.name;
          const b = h('button', { type: 'button', class: 'rp-btn rp-dev', 'aria-pressed': String(on), 'data-fk': 'dev-' + g.name,
            'aria-label': (on ? 'Showing only ' : 'Show only ') + g.name, title: g.name, text: g.name, onclick: () => setDevice(g.name) });
          return h('tr', { class: on ? 'rp-on' : null }, td('Device', b, 'cell-first'), td('Agents', h('span', { class: 'num', text: g.total }), 'ta-r'),
            cats.map((k, i) => td(CATS[i].short, num(g, k), g[k] ? 'ta-r' : 'ta-r is-empty')));
        }))));
      const more = rows.length > LIMIT
        ? h('div', { class: 'card-body rp-more' }, h('button', { type: 'button', class: 'rp-btn', 'data-fk': 'dev-more', onclick: () => { showAllDevices = !showAllDevices; render(); },
          text: showAllDevices ? 'Show fewer devices' : 'Show all ' + rows.length + ' devices' }))
        : null;
      const clear = view.device ? h('button', { type: 'button', class: 'rp-btn', 'data-fk': 'dev-clear', text: 'All devices', onclick: () => setDevice(view.device) }) : null;
      return card('h-dev', 'Devices', plural(rows.length, 'device') + ' in this report. Pick one to look at it alone.', clear, table, more);
    }

    function viewSummary() {
      const bits = [];
      if (view.device) bits.push('device ' + view.device);
      if (view.posing) bits.push('claims your key');
      else if (view.cat) bits.push(CAT[view.cat].label.toLowerCase());
      if (view.reason) bits.push('reason ' + view.reason);
      return bits;
    }

    function launchersCard(launchers) {
      if (!launchers.length) return null;
      return card('h-lw', 'Launchers without an agent process', 'A launcher whose launched process is not in the telemetry. The tag is still checked.', null,
        h('div', { class: 'table-wrap' }, h('table', {}, h('caption', { class: 'sr-only', text: 'Launchers without an agent process' }), th(['Verdict', 'Device', 'Process', 'Tag', 'Started']),
          h('tbody', {}, launchers.map((l) => h('tr', {},
            td('Verdict', [catBadge(catOf(l)), l.reason ? h('div', { class: 'cell-reason', text: l.reason }) : null, l.detail ? h('div', { class: 'cell-sub', text: l.detail }) : null,
              l.claims_my_key && catOf(l) === 'claim-invalid' ? h('div', { class: 'cell-reason rp-posing' }, icon('bang', 13), 'Claims your key') : null], 'cell-first'),
            td('Device', l.device, 'nowrap'),
            td('Process', [h('div', { class: 'cell-main', text: l.name || '?' }), h('div', { class: 'cell-sub', text: 'pid ' + l.pid })]),
            td('Tag', l.tag_id ? h('span', { class: 'tagid', title: l.tag_id, text: shortId(l.tag_id) }) : h('span', { class: 'muted', text: 'none' }), l.tag_id ? null : 'is-empty'),
            td('Started', timeEl(l.start))))))));
    }

    function llmCard(llm, devFilter) {
      if (!llm) {
        return h('section', { class: 'card', 'aria-labelledby': 'h-llm' }, h('div', { class: 'card-head' }, h('h2', { id: 'h-llm', tabindex: '-1', text: 'Model API traffic' })),
          h('div', { class: 'card-body muted', text: 'No gateway log was given to reconcile (--gateway-log), so this report has no model API traffic.' }));
      }
      const launches = llm.launches.filter((l) => !devFilter || l.device === devFilter);
      const finds = (llm.findings || []).filter((f) => !devFilter || !f.device || f.device === devFilter);
      const multi = new Set(llm.launches.map((l) => l.device)).size > 1;
      const parts = [];

      const kinds = [...new Set(finds.map((f) => f.finding))];
      for (const kind of kinds) {
        const items = finds.filter((f) => f.finding === kind);
        parts.push(h('div', { class: 'rp-kind' },
          h('div', { class: 'rp-kind-h' }, tone('warn', kind), h('span', { class: 'num', text: plural(items.length, 'launch', 'launches') })),
          h('p', { class: 'rp-sub', text: LLM_FINDINGS[kind] || 'Gateway traffic that does not add up.' }),
          h('ul', { class: 'rp-items' }, items.slice(0, 50).map((f) => h('li', {},
            h('div', {}, h('span', { class: 'mono', text: f.launch_id }), f.device ? h('span', { class: 'muted', text: ' on ' + f.device }) : null,
              f.requests ? h('span', { class: 'muted', text: ' · ' + plural(f.requests, 'request') }) : null),
            h('div', { class: 'cell-sub', text: f.detail }))),
          items.length > 50 ? h('li', { class: 'muted', text: '... and ' + (items.length - 50) + ' more' }) : null)));
      }

      if (launches.length) {
        const cols = ['Launch', 'Agent verdict', 'Requests', 'Gateway saw', 'Sent / received', 'Last request'];
        parts.push(h('div', { class: 'rp-kind-h rp-kind' }, h('strong', { text: 'Launches the gateways saw' }), h('span', { class: 'num', text: plural(launches.length, 'launch', 'launches') })));
        parts.push(h('div', { class: 'table-wrap' }, h('table', {}, h('caption', { class: 'sr-only', text: 'Gateway traffic per launch' }), th(cols),
          h('tbody', {}, launches.slice(0, 200).map((l) => h('tr', {},
            td('Launch', [h('div', { class: 'cell-main', text: [l.agent, l.owner].filter(Boolean).join(' · ') || shortId(l.launch_id) }),
              h('div', { class: 'cell-sub mono', title: l.launch_id, text: shortId(l.launch_id) }),
              multi || (l.hosts && l.hosts.some((x) => x !== l.device)) ? h('div', { class: 'cell-sub', text: [...new Set([multi ? l.device : '', ...(l.hosts || [])].filter(Boolean))].join(' · ') }) : null,
              l.findings && l.findings.length ? h('div', { class: 'cell-reason' }, l.findings.map((f) => tone('warn', f))) : null], 'cell-first'),
            td('Agent verdict', l.verdict ? [catBadge(l.verdict), l.reason ? h('div', { class: 'cell-reason', text: l.reason }) : null] : h('span', { class: 'muted', text: 'unknown' })),
            td('Requests', [h('span', { class: 'num', text: l.requests }),
              h('div', { class: 'cell-sub' }, l.forwarded + ' through', l.rejected ? [' · ', h('strong', { class: 'rp-refused', text: l.rejected + ' refused' })] : '', l.errors ? ' · ' + l.errors + ' errors' : '')]),
            td('Gateway saw', Object.entries(l.gateway_verdicts || {}).map(([k, n]) => h('span', { class: 'rp-pair nowrap', text: k + ' ' + n }))),
            td('Sent / received', h('span', { class: 'num nowrap', text: bytes(l.request_bytes) + ' / ' + bytes(l.response_bytes) })),
            td('Last request', [timeEl(l.last), AT.subAgo(l.last)])))))));
        if (launches.length > 200) parts.push(h('div', { class: 'card-body small muted', text: 'The first 200 of ' + launches.length + ' launches are shown.' }));
      } else if (!finds.length) {
        parts.push(h('div', { class: 'card-body muted', text: 'The gateway logs name no launch id.' }));
      }

      if (llm.untagged && llm.untagged.length) {
        const total = llm.untagged.reduce((s, u) => s + u.requests, 0);
        parts.push(h('div', { class: 'rp-kind' },
          h('div', { class: 'rp-kind-h' }, h('strong', { text: 'Requests without a launch id' }), h('span', { class: 'num', text: plural(total, 'request') })),
          h('p', { class: 'rp-sub', text: 'Untagged requests, or proofs too broken to name a launch. They are counted per gateway and verdict.' }),
          h('ul', { class: 'rp-items' }, llm.untagged.map((u) => h('li', {}, h('span', { text: u.gateway || 'gateway' }), ' · ', catBadge(u.verdict), ' ', h('span', { class: 'num', text: plural(u.requests, 'request') }))))));
      }
      return card('h-llm', 'Model API traffic', 'What the gateway logs say about each launch the report knows.', null, ...parts);
    }

    // egressCard lists the AI egress findings per host, with the existing finding styles of the page.
    function egressCard(eg, devFilter) {
      if (!eg) return null;
      const finds = (eg.findings || []).filter((f) => !devFilter || !f.device || f.device === devFilter);
      const hosts = [...new Set(finds.map((f) => f.host))];
      const parts = [];
      for (const host of hosts) {
        const items = finds.filter((f) => f.host === host);
        const prov = (eg.hosts || []).find((x) => x.host === host);
        parts.push(h('div', { class: 'rp-kind' },
          h('div', { class: 'rp-kind-h' }, h('span', {}, h('strong', { text: host }), prov && prov.provider ? h('span', { class: 'muted', text: ' · ' + prov.provider }) : null), h('span', { class: 'num', text: plural(items.length, 'finding') })),
          h('ul', { class: 'rp-items rp-egress' }, items.slice(0, 50).map((f) => h('li', {},
            h('div', { class: 'rp-eg-who' }, tone('warn', f.finding), ' ', h('span', { text: f.process ? f.process + (f.pid ? ' (pid ' + f.pid + ')' : '') : (f.via === 'account' ? 'account ' + f.account : f.via === 'device' ? 'a device' : 'client ' + (f.client || '?')) }),
              f.device ? h('span', { class: 'muted', text: ' on ' + f.device }) : null, h('span', { class: 'muted', text: ' · ' + plural(f.events, 'event') })),
            h('div', { class: 'cell-sub', text: f.detail }))),
          items.length > 50 ? h('li', { class: 'muted', text: '... and ' + (items.length - 50) + ' more' }) : null)));
      }
      if (!parts.length) parts.push(h('div', { class: 'card-body muted', text: 'No AI traffic without an accepted verdict behind it' + (devFilter ? ' on ' + devFilter : '') + '.' }));
      const c = eg.counts;
      return card('h-eg', 'Unattributed AI egress', plural(c.matched, 'network event') + ' to AI endpoints, ' + c.attributed + ' with a valid verdict behind them. Shared hosts make no finding.', null, ...parts);
    }

    function inputsCard() {
      if (!data.inputs || !data.inputs.length) return null;
      const total = data.inputs.reduce((s, i) => s + i.events, 0);
      return card('h-in', 'Inputs', plural(data.inputs.length, 'input') + ', ' + plural(total, 'event') + ' in all', null,
        h('div', { class: 'table-wrap' }, h('table', {}, h('caption', { class: 'sr-only', text: 'Inputs of the report' }), th(['Input', 'Format', 'Events']),
          h('tbody', {}, data.inputs.map((i) => h('tr', {}, td('Input', i.file, 'cell-first rp-file'), td('Format', i.format), td('Events', h('span', { class: 'num', text: i.events }))))))));
    }

    function problemsCard() {
      const list = data.problems || [];
      if (!list.length) return null;
      const CAP = 200;
      return card('h-pr', 'Problems', plural(list.length, 'problem') + ' reading the inputs. The verdicts above do not cover what was skipped.', null,
        h('ul', { class: 'list rp-problems' }, list.slice(0, CAP).map((p) => h('li', { class: 'mono', text: p })), list.length > CAP ? h('li', { class: 'muted', text: '... and ' + (list.length - CAP) + ' more' }) : null));
    }

    // ---------- render ----------

    function render() {
      const fk = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.fk : null;
      if (view.device && !data.agents.some((a) => a.device === view.device) && !(data.launchers || []).some((l) => l.device === view.device)) view.device = '';
      const byDev = (x) => !view.device || x.device === view.device;
      const list = data.agents.filter(byDev);
      const launchers = (data.launchers || []).filter(byDev);
      const llmFinds = data.llm ? (data.llm.findings || []).filter((f) => !view.device || !f.device || f.device === view.device) : [];
      const egressFinds = data.egress ? (data.egress.findings || []).filter((f) => !view.device || !f.device || f.device === view.device) : [];

      const t = new Date(data.modified);
      head.sub.title = window.ATTime.note();
      head.sub.textContent = data.file + ' · written ' + (isNaN(t) ? 'at an unknown time' : clock(data.modified) + ' (' + ago(data.modified) + ')') + ' · '
        + plural(data.counts.events, 'event') + ' on ' + plural(data.counts.devices, 'device');

      const set = (k, node) => { sec[k].replaceChildren(...(node ? [node] : [])); };
      set('fresh', freshness());
      set('tiles', tiles(list));
      set('findings', findingsCard(list, launchers, llmFinds, egressFinds));
      set('devices', devicesCard());
      set('launchers', launchersCard(launchers));
      set('llm', llmCard(data.llm, view.device));
      set('egress', egressCard(data.egress, view.device));
      set('inputs', inputsCard());
      set('problems', problemsCard());

      if (!tbl) {
        tbl = agentTable(app.filters.report, { devices: true, empty: h('div', { class: 'empty' }, h('h2', { text: 'No agents in this report' }), h('p', { text: 'The telemetry shows no tagged launch and no known untagged agent.' })) });
        sec.agents.append(h('h2', { class: 'rp-h2', id: 'h-ag', tabindex: '-1', text: 'Agents' }), viewBar, ...tbl.el);
      }
      const shown = list.filter((a) => (!view.cat || catOf(a) === view.cat) && (!view.reason || a.reason === view.reason) && (!view.posing || a.claims_my_key));
      const bits = viewSummary();
      viewBar.replaceChildren(...(bits.length ? [h('div', { class: 'notice rp-view', role: 'status' }, AT.noticeIcon('info'), h('span', {}, h('strong', { text: 'Showing ' + plural(shown.length, 'agent') + ': ' }), bits.join(', ')),
        h('button', { type: 'button', class: 'rp-btn', 'data-fk': 'view-clear', text: 'Show all agents', onclick: () => { view.device = ''; view.cat = ''; view.reason = ''; view.posing = false; render(); } }))] : []));
      tbl.update(shown);

      if (fk) {
        const again = [...slot.querySelectorAll('[data-fk]')].find((e) => e.dataset.fk === fk);
        if (again) again.focus({ preventScroll: true });
      }
    }

    return (r) => {
      clearTimeout(waitTimer);
      if (r && r.unconfigured) {
        head.sub.textContent = 'The verdicts of agent-tag reconcile, from a report file.';
        slot.replaceChildren(h('div', { class: 'card empty' }, h('h2', { text: 'No report given' }),
          h('p', { text: 'The dashboard shows a report file you name when you start it. Write one with reconcile, then start the dashboard with it:' }),
          commandBlock(MAKE_REPORT), h('p', { class: 'small', text: 'The dashboard reads the file again whenever it changes. Restart it with --report and reload this page.' })));
        tbl = null; data = null;
        for (const k of Object.keys(sec)) sec[k].replaceChildren();
        return;
      }
      data = r;
      if (!slot.contains(sec.fresh)) slot.replaceChildren(...Object.values(sec));
      render();
    };
  }

  AT.routes.report = { title: 'Reconcile report', load: () => api('/api/report'), refreshMs: 15000, mount: mountReport };
})();
