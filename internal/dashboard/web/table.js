// agent-tag dashboard: the agent table shared by the Agents and Reconcile pages.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// The table is built to be lived in: search and filters that survive in the URL hash, grouping,
// a refresh that diffs rows by key (so scroll, focus, open rows and text selection stay put),
// a marker on agents that are new or changed verdict, keyboard movement, and a detail view that
// explains the verdict. Rows beyond the first page are added on request, so 2000 agents stay fast.
'use strict';

(() => {
  const AT = window.AT;
  const { h, icon, CATS, CAT, catOf, badge, tone, enforceInfo, ago, timeEl, shortId, plural, app, route, copyButton, sortHeader, compare, td } = AT;

  const PAGE = 100;          // rows shown before "show more"
  const MARK_MS = 45000;     // how long a new or changed row keeps its marker
  const GONE_MS = 90000;     // how long "gone since last scan" stays
  const TREE_ROWS = 60;      // process tree rows shown before "show all"
  const MAX_NEW_MARKS = 40;  // a whole new report is not "new agents"

  // ---------- what a verdict reason means ----------

  // Reason codes of docs/reconcile.md, each with a short title and a plain explanation.
  const REASONS = {
    'launcher-not-genuine': ['The launcher is not a genuine agent-tag build',
      'The process that claims this tag does not run a known agent-tag build: its image hash is not a vouched build and it has no valid signature of an accepted publisher. Anyone can write "run --tag <id>" on a command line, so this is what a fake launcher looks like. Treat it as impersonation until you can explain it.'],
    'unknown-tag': ['The tag is not known here',
      'The tag id is in no registry or store that was read, or it is signed by a key you do not trust. Check that the registry you verify against is the right one, or whether the agent belongs to someone else.'],
    'bad-signature': ['The tag signature does not verify',
      'A signed tag on the command line is malformed or its signature does not check out. The tag was altered or made up.'],
    'expired': ['The tag had expired',
      'The tag was no longer valid when the process started. Issue a new tag, or stop using the old one.'],
    'not-yet-valid': ['The tag was not valid yet',
      'The process started before the tag became valid. Check the clock of the device and the issue time of the tag.'],
    'revoked': ['The tag was revoked',
      'The tag was revoked before this process started, so the owner no longer stands behind it. A revocation after the start is only a note.'],
    'binding-mismatch:host': ['The tag is bound to other devices',
      'The device that ran this process is not among the hosts the tag is bound to. The tag may have been copied to another machine.'],
    'binding-mismatch:user': ['The tag is bound to other accounts',
      'The account that ran this process is not among the users the tag is bound to. Someone else used the tag.'],
    'binding-mismatch:exe': ['The tag is bound to a different program',
      'The image that was launched does not match the program the tag is bound to. This is what a stolen tag looks like when it is put on another binary.'],
    'binding-mismatch:mode': ['The tag does not allow this permission mode',
      'The agent was started with a flag that skips or lowers its permission prompts (bypass or auto-approve), and the tag\'s modes binding does not allow it. Issue the tag with --mode, or stop using the flag.'],
    'binding-mismatch:launch': ['The tag does not allow this way of launching',
      'The tag allows only certain launch modes (run, wrap or attach), and this process was started another way.'],
    'replay': ['A signed request was replayed',
      'The gateway saw the same signed request twice. A genuine launch signs each request only once.'],
  };

  const VERDICT_WHY = {
    'mine': ['Valid tag of your own key', 'A genuine agent-tag launcher started it with a tag that is signed with your key and is in date, not revoked, and bound to this device and account.'],
    'verified': ['Valid tag of a key you trust', 'The tag checks out and its key is one you trust, but it is not your own key.'],
    'other-owner': ['Valid tag of another owner', 'The tag checks out and its owner is one you trust, but it is not you. That is expected for a shared machine and worth a look otherwise.'],
    'claim-invalid': ['The tag claim fails', 'This process claims a tag it has no right to.'],
    'untagged': ['No tag', 'A known agent product is running with no agent-tag launcher among its parent processes. If it is yours, start it with agent-tag run or attach a tag. If it is not, find out who started it: the account and the process tree below help.'],
  };

  // explain returns [title, text] for a row.
  function explain(a, cat) {
    const r = a.reason || '';
    // The claim held when the agent started: the tag was revoked or ran out since.
    if (!r && a.enforce && (cat === 'mine' || cat === 'verified' || cat === 'other-owner')) {
      return ['The tag held at the launch and no longer does',
        'A genuine agent-tag launcher started this agent with a valid tag, and the tag has been revoked or has expired since. The agent keeps running: verification at the launch cannot stop it. "agent-tag watch --enforce=stop" ends such agents.'];
    }
    if (r && REASONS[r]) return REASONS[r];
    if (r.startsWith('binding-mismatch')) return ['The tag does not match how this process runs', 'The tag is bound to something this process does not match (' + r + ').'];
    if (r) return [r, 'The verdict check failed with this reason. See docs/reconcile.md for the list of reasons.'];
    return VERDICT_WHY[cat];
  }

  // ---------- keys, text and sorting ----------

  function agentKey(a) { return [a.device, a.pid, a.start].join('|'); }

  function cssId(s) { return s.replace(/[^a-zA-Z0-9]+/g, '-'); }

  function accountName(a) { return a.account ? (a.account.name || a.account.id || '') : ''; }

  // product is the agent product a row belongs to, for grouping.
  function product(a) { return a.catalog_agent || a.kind || a.name || ''; }

  // searchText is everything a search can match, lower case.
  function searchText(a) {
    const cat = catOf(a);
    return [a.name, a.pid, a.tag_id, a.owner, a.agent, a.kind, a.purpose, a.reason, a.detail, a.catalog_agent, a.image, a.launch, a.device,
      accountName(a), a.account && a.account.upn, a.launcher && a.launcher.name, cat, CAT[cat].label, a.verdict,
      a.enforce ? ['enforce', a.enforce.reason, a.enforce.outcome, a.enforce.action].join(' ') : ''].join(' ').toLowerCase();
  }

  const AGENT_SORT = {
    verdict: (a) => CAT[catOf(a)].rank * 1e9 + a.pid,
    process: (a) => (a.name || '').toLowerCase(),
    pid: (a) => a.pid,
    tag: (a) => a.tag_id || '',
    owner: (a) => (a.owner || '').toLowerCase(),
    account: (a) => accountName(a).toLowerCase(),
    launch: (a) => a.launch || '',
    started: (a) => Date.parse(a.start) || 0,
    device: (a) => a.device || '',
  };
  const DESC_FIRST = { started: true };

  const GROUPS = {
    none: null,
    verdict: { label: 'Verdict', id: (a) => catOf(a), order: (id) => CAT[id].rank, name: (id) => CAT[id].label },
    owner: { label: 'Owner', id: (a) => a.owner || '', name: (id) => id || 'No owner' },
    product: { label: 'Agent product', id: (a) => product(a), name: (id) => id || 'Unknown product' },
    device: { label: 'Device', id: (a) => a.device || '', name: (id) => id || 'Unknown device' },
  };
  const GROUP_OPTIONS = [['none', 'None'], ['verdict', 'Verdict'], ['owner', 'Owner'], ['product', 'Agent product']];

  const HASH_KEYS = { cat: '', q: '', sort: 'verdict', dir: 'asc', group: 'none' };

  // ---------- the process tree and detail view ----------

  function field(list, label, value, o) {
    if (value == null || value === '' || (Array.isArray(value) && !value.length)) return;
    o = o || {};
    list.push(h('dt', { text: label }),
      h('dd', { class: o.mono ? 'mono' : null }, o.mono ? h('span', { class: 'val', text: value }) : value,
        o.copy ? copyButton(o.copy === true ? String(value) : o.copy, o.what || label.toLowerCase()) : null));
  }

  function whyBlock(a, cat) {
    const [title, text] = explain(a, cat);
    return h('section', { class: 'why', 'data-cat': cat, 'aria-label': 'Why this verdict' },
      h('div', { class: 'why-head' }, badge(cat), h('strong', { text: title })),
      h('p', { class: 'why-text', text }),
      a.reason ? h('p', { class: 'why-code' }, 'Reason code ', h('code', { text: a.reason })) : null,
      a.detail ? h('p', { class: 'why-detail', text: a.detail }) : null,
      findingsBlock(a),
      frameworksBlock(a),
      enforceBlock(a),
      a.claims_my_key && !a.mine ? h('p', { class: 'why-warn' }, h('strong', { text: 'Poses as your agent. ' }),
        'It claims a tag of your own key, but the claim does not hold.') : null);
  }

  // findingsBlock lists what the reconciler found besides the verdict: a permission bypass flag, a
  // package lifecycle script as an ancestor (s1ngularity).
  const FINDING_TITLE = { 'unsafe-mode': 'Unsafe launch mode', 'lifecycle-ancestor': 'Started by a package script', 'config-unapproved-at-launch': 'Launched with unapproved configuration',
    'exposed-listener': 'Listens beyond loopback', 'runner-untagged': 'Model runner with no tag', 'detached-agent': 'Daemon with no launch' };
  const FINDING_MARK = { 'config-unapproved-at-launch': 'config', 'exposed-listener': 'exposed', 'runner-untagged': 'runner', 'detached-agent': 'detached' };
  function findingsBlock(a) {
    const fs = a.findings;
    if (!fs || !fs.length) return null;
    return h('div', { class: 'why-findings' }, fs.map((f) => h('p', { class: 'why-finding', 'data-allowed': f.allowed ? 'yes' : 'no' },
      h('span', { class: 'mark', text: f.finding === 'unsafe-mode' ? f.mode : FINDING_MARK[f.finding] || 'lifecycle' }),
      h('strong', { text: ' ' + (FINDING_TITLE[f.finding] || f.finding) + (f.allowed ? ', allowed by the tag' : '') + '. ' }),
      f.detail ? f.detail + '.' : '',
      f.flags && f.flags.length ? [' Flags ', f.flags.map((x, i) => [i ? ', ' : '', h('code', { text: x })])] : null)));
  }

  // frameworksBlock lists the MITRE ATLAS and OWASP ids of the verdict reason and the findings
  // (rules/frameworks.json), each with its name. An id says what the result is evidence of; it does
  // not say that agent-tag covers the item (docs/threat-model.md).
  const FRAMEWORKS = [['atlas', 'ATLAS technique'], ['atlas_mitigations', 'ATLAS mitigation'], ['owasp_agentic', 'OWASP Agentic'], ['owasp_llm', 'OWASP LLM'], ['owasp_nhi', 'OWASP NHI']];
  function frameworkIDs(a) {
    const f = a.frameworks || {};
    return FRAMEWORKS.flatMap(([k]) => f[k] || []);
  }

  // frameworkURL: the page that explains an id. ATLAS has one page per technique, mitigation and tactic
  // (atlas.mitre.org/techniques/AML.T0073, /mitigations/AML.M0026, /tactics/AML.TA0007, all checked on 2026-12-06).
  // The OWASP lists have one page for the whole list (the sources of rules/frameworks.json). An id this pattern does
  // not know has no link. The dashboard itself never loads these: the link is a plain anchor that a person follows.
  const OWASP = {
    ASI: 'https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/',
    LLM: 'https://genai.owasp.org/llm-top-10/',
    NHI: 'https://owasp.org/www-project-non-human-identities-top-10/2025/top-10-2025/',
  };
  function frameworkURL(id) {
    if (/^AML\.TA\d{4}$/.test(id)) return 'https://atlas.mitre.org/tactics/' + id;
    if (/^AML\.T\d{4}(\.\d{3})?$/.test(id)) return 'https://atlas.mitre.org/techniques/' + id;
    if (/^AML\.M\d{4}$/.test(id)) return 'https://atlas.mitre.org/mitigations/' + id;
    if (/^ASI\d{2}$/.test(id)) return OWASP.ASI;
    if (/^LLM\d{2}:\d{4}$/.test(id)) return OWASP.LLM;
    if (/^NHI\d{1,2}:\d{4}$/.test(id)) return OWASP.NHI;
    return null;
  }
  // frameworkLink: the id as a link that opens in another tab without sending the dashboard's address (or its
  // token) along, or as plain code when there is no page for it.
  function frameworkLink(id, names) {
    const url = frameworkURL(id);
    const name = (names || {})[id];
    const code = h('code', { text: id });
    if (!url) return h('span', { class: 'fw-id', title: name || null }, code, name ? ' ' + name : '');
    return h('span', { class: 'fw-id' },
      h('a', { class: 'fw-link', href: url, target: '_blank', rel: 'noopener noreferrer', title: (name ? name + ' - ' : '') + 'open ' + id + ' in a new tab' }, code, name ? ' ' + name : ''));
  }
  function frameworksBlock(a) {
    const f = a.frameworks;
    if (!f || !frameworkIDs(a).length) return null;
    const names = app.frameworks || {};
    return h('div', { class: 'why-frameworks', 'aria-label': 'Threat frameworks' },
      h('p', { class: 'fw-title', text: 'Threat frameworks' }),
      h('dl', { class: 'fw-list' }, FRAMEWORKS.filter(([k]) => (f[k] || []).length).map(([k, label]) => h('div', { class: 'fw-row' },
        h('dt', { text: label }),
        h('dd', {}, f[k].map((id) => frameworkLink(id, names)))))));
  }

  // enforceBlock says what enforcement did about an agent whose tag no longer holds.
  function enforceBlock(a) {
    const e = enforceInfo(a);
    if (!e) return null;
    const said = e.outcome ? [e.detail || e.text] : [e.detail, e.text];
    return h('p', { class: 'why-enforce', 'data-tone': e.tone || null }, h('strong', { text: 'Enforcement: ' + e.label + '. ' }),
      said.filter(Boolean).join(' '),
      e.time ? [' (', timeEl(e.time), e.action ? ', ' + e.action + ' mode' : '', ')'] : null);
  }

  // The identity links of a tag (spiffe_id, entra_agent_id) are claimed until the launch log says that the launcher
  // verified an identity token against one offline (verified) or that the token says another id (mismatch). The
  // launch log is the launcher's own record: an EDR sees a process, not a token.
  const ID_LINKS = { spiffe_id: ['spiffe', 'SPIFFE ID'], entra_agent_id: ['entra', 'Entra agent id'] };
  const LINK_STATE = {
    claimed: 'The tag\'s owner wrote this id; nothing checked it.',
    verified: 'The launcher verified an identity token against this id offline at the launch (its own record in the launch log).',
    mismatch: 'The launcher verified an identity token, and it names another id than the tag does.',
  };
  function linkState(a, name, value) {
    const kind = ID_LINKS[name][0];
    if (a.link === 'verified' && a.link_id && (a.link_id === value || (kind === 'entra' && a.link_id.toLowerCase() === value.toLowerCase()))) return 'verified';
    if (a.link === 'mismatch' && ((a.link_profile === 'jwt-svid' && kind === 'spiffe') || (a.link_profile === 'entra-agent' && kind === 'entra'))) return 'mismatch';
    return 'claimed';
  }

  function tagColumn(a) {
    const kv = [];
    field(kv, 'Tag', a.tag_id, { mono: true, copy: true, what: 'the tag id' });
    field(kv, 'Owner', a.owner);
    field(kv, 'Agent', a.agent ? a.agent + (a.kind ? ' (' + a.kind + ')' : '') : a.kind);
    field(kv, 'Purpose', a.purpose);
    field(kv, 'Launch', a.launch);
    field(kv, 'Tool scope', AT.scopeView(a.tool_scope));
    field(kv, 'Launch id', a.launch_id, { mono: true, copy: true, what: 'the launch id' });
    field(kv, 'Tag found in', a.tag_source);
    if (a.links) {
      for (const [k, v] of Object.entries(a.links)) {
        if (!ID_LINKS[k]) { field(kv, k, v, { mono: true, copy: true }); continue; }
        const st = linkState(a, k, v);
        kv.push(h('dt', { text: 'Linked identity (' + ID_LINKS[k][1] + ')' }),
          h('dd', { class: 'mono' }, h('span', { class: 'val', text: v }), copyButton(v, 'the ' + ID_LINKS[k][1]), ' ',
            h('span', { class: 'id-state', 'data-state': st, title: LINK_STATE[st], text: st }),
            st === 'claimed' && a.link_problem ? h('span', { class: 'muted small', text: ' token not accepted: ' + a.link_problem }) : null));
      }
    }
    return h('div', { class: 'detail-col' }, h('h3', { text: 'Tag and owner' }),
      kv.length ? h('dl', { class: 'kv' }, kv) : h('p', { class: 'muted', text: 'No tag.' }));
  }

  // listenText lists the sockets the process listens on; one that other machines can reach says so.
  function listenText(a) {
    const ls = a.listens || [];
    if (!ls.length) return '';
    return ls.map((l) => (l.addr.includes(':') ? '[' + l.addr + ']' : l.addr) + ':' + l.port + (l.exposed ? ' (not loopback)' : '')).join(', ');
  }

  function processColumn(a, dev) {
    const kv = [];
    field(kv, 'Name', (a.name || '?') + ' (pid ' + a.pid + ')', { copy: String(a.pid), what: 'the pid' });
    if (dev) field(kv, 'Device', a.device);
    const acc = a.account;
    field(kv, 'Account', acc ? [acc.name, acc.id ? ' (' + acc.id + ')' : '', acc.upn ? ', ' + acc.upn : ''].join('') : '');
    field(kv, 'Image', a.image, { mono: true, copy: true, what: 'the image path' });
    field(kv, 'SHA-256', a.sha256, { mono: true, copy: true, what: 'the image hash' });
    field(kv, 'Signer', a.signer);
    field(kv, 'Listens', listenText(a));
    if (a.detached) {
      const d = a.detached;
      field(kv, 'Detached from', 'launch ' + shortId(d.launch_id) + (d.owner ? ' of ' + d.owner : '') + (d.started ? ', started ' + d.started : '')
        + '. Attributed by the launch marker in its environment; the launcher has exited, so nothing verifies it.');
    }
    field(kv, 'Launcher', a.launcher ? (a.launcher.name || '?') + ' (pid ' + a.launcher.pid + ')' : '');
    kv.push(h('dt', { text: 'Started' }), h('dd', {}, timeEl(a.start), ' ', h('span', { class: 'muted', text: '(' + ago(a.start) + ')' })));
    field(kv, 'Seen by', (a.sources || []).join(', '));
    return h('div', { class: 'detail-col' }, h('h3', { text: 'Process' }), h('dl', { class: 'kv' }, kv));
  }

  // treeColumn lists the launcher, the agent and the processes it started, indented by depth.
  function treeColumn(a, all, onAll) {
    const kids = a.children || [];
    const lines = [];
    let base = 0;
    if (a.launcher) { lines.push({ depth: 0, name: a.launcher.name || '?', pid: a.launcher.pid, note: 'launcher' }); base = 1; }
    lines.push({ depth: base, name: a.name || '?', pid: a.pid, note: 'this agent', me: true });
    for (const c of kids) lines.push({ depth: base + 1 + (c.depth || 0), name: c.name || '?', pid: c.pid });
    const cap = all ? lines.length : TREE_ROWS;
    const list = h('ul', { class: 'procs' }, lines.slice(0, cap).map((l) => {
      const li = h('li', { class: l.me ? 'me' : null, 'data-depth': l.depth },
        l.depth ? h('span', { class: 'branch', 'aria-hidden': 'true', text: '└ ' }) : null,
        h('span', { class: 'pname', text: l.name }), ' ', h('span', { class: 'pid', text: 'pid ' + l.pid }),
        l.note ? h('span', { class: 'pnote', text: l.note }) : null);
      li.style.paddingLeft = Math.min(l.depth, 12) * 14 + 'px';
      return li;
    }));
    const col = h('div', { class: 'detail-col detail-tree' }, h('h3', { text: kids.length ? 'Process tree: ' + plural(kids.length, 'process', 'processes') + ' below it' : 'Process tree' }), list);
    if (!kids.length) col.append(h('p', { class: 'muted', text: 'It has started no processes in this snapshot.' }));
    if (lines.length > cap) {
      const more = h('button', { type: 'button', class: 'linkish', text: 'Show all ' + lines.length });
      more.addEventListener('click', onAll);
      col.append(more);
    }
    if (a.notes && a.notes.length) col.append(h('h3', { text: 'Notes' }), h('ul', { class: 'procs plain' }, a.notes.map((n) => h('li', { text: n }))));
    return col;
  }

  function summaryText(a, cat) {
    const lines = [(a.name || '?') + ' (pid ' + a.pid + ') on ' + (a.device || '?'), 'Verdict: ' + CAT[cat].label + (a.reason ? ' (' + a.reason + ')' : '')];
    const add = (k, v) => { if (v) lines.push(k + ': ' + v); };
    add('Detail', a.detail); for (const f of a.findings || []) add('Finding', f.finding + (f.mode ? ' (' + f.mode + (f.allowed ? ', allowed' : '') + ')' : '') + ': ' + f.detail); add('Frameworks', frameworkIDs(a).join(' ')); const enf = enforceInfo(a); if (enf) add('Enforcement', enf.label); add('Tag', a.tag_id); add('Owner', a.owner); add('Agent', a.agent); add('Account', accountName(a)); add('Listens', listenText(a));
    for (const [k, v] of Object.entries(a.links || {})) if (ID_LINKS[k]) add('Linked identity (' + ID_LINKS[k][1] + ')', v + ' [' + linkState(a, k, v) + ']');
    add('Image', a.image); add('SHA-256', a.sha256); add('Started', a.start);
    return lines.join('\n');
  }

  function copySummary(text) {
    const b = h('button', { type: 'button', class: 'copy', 'aria-label': 'Copy a summary of this agent as text', text: 'Copy summary' });
    b.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(text); b.textContent = 'Copied'; } catch (e) { b.textContent = 'Press Ctrl+C'; }
      setTimeout(() => { b.textContent = 'Copy summary'; }, 1600);
    });
    return b;
  }

  // ---------- the table ----------

  // agentTable builds the filter bar and the table for a list of agents. st is
  // app.filters.<page>; it returns {el, update(list)}.
  function agentTable(st, opts) {
    opts = opts || {};
    const routeName = route().name;
    if (!st.collapsed) st.collapsed = new Set();
    if (!st.group) st.group = 'none';
    readHash();
    if (st.group === 'device' && !opts.devices) st.group = 'none';

    let agents = [];
    let view = [];              // filtered and sorted
    let limit = PAGE;
    let prev = null;            // key -> {cat, name, pid} of the previous refresh
    const marks = new Map();    // key -> {kind, from, at}
    let gone = [];              // [{key, name, pid, cat, at}]
    let devMode = false;
    const rows = new Map();     // key -> row record (only the rows on screen)
    const groups = new Map();   // group key -> group record
    const trackChanges = opts.track !== undefined ? opts.track : !opts.devices;   // a report file is not a live scan
    let sweeper = 0;
    let urlTimer = 0;

    // ----- url hash -----

    function readHash() {
      const p = route().params;
      if (!Object.keys(HASH_KEYS).some((k) => p.has(k))) return;
      st.q = p.get('q') || '';
      st.cat = p.has('cat') && (p.get('cat') in CAT) ? p.get('cat') : '';
      st.sort = AGENT_SORT[p.get('sort')] ? p.get('sort') : 'verdict';
      st.dir = p.get('dir') === 'desc' ? 'desc' : 'asc';
      st.group = p.get('group') in GROUPS ? p.get('group') : 'none';
    }

    function syncHash() {
      clearTimeout(urlTimer);
      urlTimer = setTimeout(() => {
        if (route().name !== routeName) return;
        const qs = new URLSearchParams(route().params);   // keep what other code put there
        for (const [k, d] of Object.entries(HASH_KEYS)) { qs.delete(k); if (st[k] && st[k] !== d) qs.set(k, st[k]); }
        const next = '#/' + routeName + (qs.toString() ? '?' + qs : '');
        if (location.hash !== next) history.replaceState(null, '', next);
      }, 200);
    }
    syncHash();

    // ----- toolbar -----

    const input = h('input', { type: 'search', name: 'q', placeholder: 'Name, pid or tag', autocomplete: 'off', spellcheck: 'false',
      'aria-label': 'Search agents', 'aria-keyshortcuts': '/', value: st.q });
    const slash = h('kbd', { class: 'slash', 'aria-hidden': 'true', text: '/' });
    const search = h('div', { class: 'search' }, icon('search', 16), input, slash);

    const chipEls = new Map();
    const chipBox = h('div', { class: 'chips', role: 'group', 'aria-label': 'Filter by verdict' });
    for (const it of [{ key: '', label: 'All' }, ...CATS.map((c) => ({ key: c.key, label: c.short, icon: c.icon }))]) {
      const n = h('span', { class: 'n', text: '0' });
      const b = h('button', { type: 'button', class: 'chip', 'data-cat': it.key || null, 'aria-pressed': 'false' }, it.icon ? icon(it.icon, 13) : null, it.label, ' ', n);
      b.addEventListener('click', () => { st.cat = it.key; limit = PAGE; draw(); syncHash(); });
      chipEls.set(it.key, { b, n });
      chipBox.append(b);
    }

    const groupId = 'group-' + Math.random().toString(36).slice(2, 7);
    const groupSel = h('select', { id: groupId, name: 'group' }, GROUP_OPTIONS.concat(opts.devices ? [['device', 'Device']] : []).map(([v, l]) => h('option', { value: v, text: l })));
    groupSel.value = st.group;
    groupSel.addEventListener('change', () => { st.group = groupSel.value; limit = PAGE; draw(); syncHash(); });
    const groupBox = h('div', { class: 'groupby' }, h('label', { for: groupId, text: 'Group by' }), groupSel);

    const count = h('p', { class: 'count', role: 'status', 'aria-live': 'polite' });

    // The keyboard help (? anywhere, or the keyboard button) lists these under the page's name.
    AT.pageKeys = [[['/'], 'Search the agents'], [['Esc'], 'Clear the search'], [['j', '↓'], 'Next row'], [['k', '↑'], 'Previous row'],
      [['Enter'], 'Open or close the row'], [['o'], 'Open the agent’s own page']];

    // The table head is not shown on a phone (rows are cards), so sorting has a select of its own there.
    const SORT_LABELS = { verdict: 'Verdict', process: 'Process', account: 'Account', tag: 'Tag', owner: 'Owner', launch: 'Launch', started: 'Started' };
    const sortId = 'sort-' + Math.random().toString(36).slice(2, 7);
    const sortSel = h('select', { id: sortId, name: 'sort' }, Object.entries(SORT_LABELS).concat(opts.devices ? [['device', 'Device']] : []).map(([v, l]) => h('option', { value: v, text: l })));
    sortSel.value = st.sort;
    sortSel.addEventListener('change', () => { st.sort = sortSel.value; st.dir = DESC_FIRST[st.sort] ? 'desc' : 'asc'; draw(); syncHash(); });
    const sortBox = h('div', { class: 'groupby sortby' }, h('label', { for: sortId, text: 'Sort by' }), sortSel);

    const folds = AT.filterToggle([groupBox, sortBox, chipBox]);
    const bar = h('div', { class: 'agent-bar' }, h('div', { class: 'bar-row' }, search, folds.el, groupBox, sortBox), h('div', { class: 'bar-row' }, chipBox, count));

    const goneEl = h('div', { class: 'gone', role: 'status', hidden: true });

    input.addEventListener('input', () => { st.q = input.value; limit = PAGE; draw(); syncHash(); });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        if (input.value) { input.value = ''; st.q = ''; limit = PAGE; draw(); syncHash(); } else input.blur();
      } else if (e.key === 'ArrowDown') {
        const t = targets()[0];
        if (t) { e.preventDefault(); t.focus(); }
      }
    });

    // ----- the table -----

    const wrap = h('div', { class: 'card agent-card' });
    const host = h('div', { class: 'agent-host' });
    const table = h('table', {}, h('caption', { class: 'sr-only', text: 'Agents with their verdicts' }));
    const thead = h('thead');
    const tbody = h('tbody');
    table.append(thead, tbody);
    const tableWrap = h('div', { class: 'table-wrap', hidden: true }, opts.heading ? h('h2', { class: 'sr-only', text: opts.heading }) : null, table);
    const noMatch = h('div', { class: 'empty', hidden: true }, h('h2', { text: 'No agent matches' }), h('p', { text: 'Change the search or the verdict filter.' }));
    const clearBtn = h('button', { type: 'button', class: 'btn', text: 'Clear search and filter' });
    clearBtn.addEventListener('click', () => { st.q = ''; st.cat = ''; input.value = ''; limit = PAGE; draw(); syncHash(); input.focus(); });
    noMatch.append(clearBtn);
    const emptyEl = opts.empty || h('div', { class: 'empty' }, h('h2', { text: 'No agents' }));
    emptyEl.hidden = true;
    const moreText = h('span', { class: 'more-text' });
    const moreBtn = h('button', { type: 'button', class: 'btn' });
    const allBtn = h('button', { type: 'button', class: 'btn' });
    const more = h('div', { class: 'more', hidden: true }, moreText, moreBtn, allBtn);
    moreBtn.addEventListener('click', () => { limit += PAGE; draw(); });
    allBtn.addEventListener('click', () => { limit = Infinity; draw(); });
    host.append(tableWrap, noMatch, emptyEl, more);
    wrap.append(host);

    let heads = [];
    let headSig = '';
    function buildHead(dev) {
      const sig = String(dev);
      if (sig === headSig) { for (const th of heads) th._update(); return; }
      headSig = sig;
      const cols = [['verdict', 'Verdict'], ['process', 'Process'], ['account', 'Account'], ['tag', 'Tag'], ['owner', 'Owner'], ['launch', 'Launch'], ['started', 'Started']];
      if (dev) cols.splice(1, 0, ['device', 'Device']);
      table.classList.toggle('with-device', dev);
      heads = cols.map(([c, l]) => sortHeader(c, l, st, onSort));
      thead.replaceChildren(h('tr', {}, heads, h('th', { scope: 'col' }, h('span', { class: 'sr-only', text: 'Details' }))));
    }

    function onSort(col) {
      if (st.sort === col) st.dir = st.dir === 'asc' ? 'desc' : 'asc';
      else { st.sort = col; st.dir = DESC_FIRST[col] ? 'desc' : 'asc'; }
      draw();
      syncHash();
    }

    // ----- rows -----

    function toggleOpen(rec) {
      if (app.expanded.has(rec.key)) app.expanded.delete(rec.key); else app.expanded.add(rec.key);
      draw();
    }

    function newRow(key) {
      const btn = h('button', { type: 'button', class: 'expand', 'aria-expanded': 'false', 'data-nav': 'row' }, icon('chevron', 16));
      const act = td('', btn, 'cell-act ta-r');
      const tr = h('tr', { class: 'agent-row', 'data-key': key }, act);
      const rec = { key, tr, btn, act, sig: '', open: false, detail: null, fsig: '', tsig: '', treeAll: false, agoEl: null };
      btn.addEventListener('click', () => toggleOpen(rec));
      return rec;
    }

    function rowSig(a, cat, mark) {
      return JSON.stringify([devMode, cat, a.reason, a.enforce, a.name, a.pid, a.catalog_agent, accountName(a), a.tag_id, a.owner, a.agent, a.purpose, a.launch, a.start, a.device, mark && [mark.kind, mark.from]]);
    }

    function fillRow(rec, a, cat, mark) {
      const why = explain(a, cat);
      const enf = enforceInfo(a);
      const first = td('Verdict', [
        h('div', { class: 'vline' }, badge(cat), mark ? h('span', { class: 'mark', 'data-kind': mark.kind, text: mark.kind === 'new' ? 'New' : 'Was ' + CAT[mark.from].label }) : null),
        enf ? h('div', { class: 'cell-enf' }, tone(enf.tone, enf.state[0].toUpperCase() + enf.state.slice(1), enf.text)) : null,
        a.reason ? h('div', { class: 'cell-reason', title: why[0], text: a.reason }) : enf ? h('div', { class: 'cell-reason cell-prose', text: enf.why + ' since the launch' }) : null], 'cell-first');
      rec.agoEl = h('div', { class: 'cell-sub', text: ago(a.start) });
      const acc = accountName(a);
      const cells = [first,
        devMode ? td('Device', a.device) : null,
        td('Process', [h('div', { class: 'cell-main', text: a.name || '?' }),
          h('div', { class: 'cell-sub', text: 'pid ' + a.pid + (a.catalog_agent && a.catalog_agent !== a.name ? ' · ' + a.catalog_agent : '') })]),
        td('Account', acc ? h('span', { text: acc, title: acc }) : h('span', { class: 'muted', text: '–' }), acc ? null : 'is-empty'),
        td('Tag', a.tag_id ? h('span', { class: 'tagid', title: a.tag_id, text: a.tag_id.length > 20 ? a.tag_id.slice(0, 10) + '…' + a.tag_id.slice(-6) : a.tag_id }) : h('span', { class: 'muted', text: 'none' }), a.tag_id ? null : 'is-empty'),
        td('Owner', a.owner ? [h('div', { class: 'cell-main', text: a.owner }), h('div', { class: 'cell-sub', text: [a.agent, a.purpose].filter(Boolean).join(' · ') })] : h('span', { class: 'muted', text: '–' }), a.owner ? null : 'is-empty'),
        td('Launch', a.launch ? h('span', { text: a.launch }) : h('span', { class: 'muted', text: '–' }), a.launch ? null : 'is-empty'),
        td('Started', [timeEl(a.start), rec.agoEl])].filter(Boolean);
      for (let n = rec.tr.firstChild; n && n !== rec.act;) { const next = n.nextSibling; n.remove(); n = next; }
      for (const c of cells) rec.tr.insertBefore(c, rec.act);
    }

    function syncDetail(rec, a, cat, cols) {
      const open = app.expanded.has(rec.key);
      rec.btn.setAttribute('aria-expanded', String(open));
      rec.btn.setAttribute('aria-label', (open ? 'Hide' : 'Show') + ' details of ' + (a.name || 'process') + ' pid ' + a.pid);
      rec.tr.classList.toggle('has-detail', open);
      if (open) rec.btn.setAttribute('aria-controls', 'detail-' + cssId(rec.key)); else rec.btn.removeAttribute('aria-controls');
      if (!open) { rec.detail = null; rec.fsig = rec.tsig = ''; return; }
      const fsig = JSON.stringify([{ ...a, children: 0 }, devMode]);
      const tsig = JSON.stringify([a.children, a.launcher, a.notes, rec.treeAll]);
      if (!rec.detail) {
        rec.d = { why: h('div'), a: h('div'), b: h('div'), tree: h('div') };
        const cell = h('td', { colspan: cols }, h('div', { class: 'detail-grid' }, rec.d.why, rec.d.a, rec.d.b, rec.d.tree));
        rec.detail = h('tr', { class: 'detail', id: 'detail-' + cssId(rec.key) }, cell);
        rec.cell = cell;
        rec.fsig = rec.tsig = '';
      }
      if (rec.cell.getAttribute('colspan') !== String(cols)) rec.cell.setAttribute('colspan', cols);
      if (fsig !== rec.fsig) {
        rec.fsig = fsig;
        const copy = h('div', { class: 'why-copy' }, h('a', { class: 'btn btn-sm', href: '#/agent?k=' + encodeURIComponent(rec.key) }, 'Open agent page', icon('forward', 14)),
          copySummary(summaryText(a, cat)));
        const why = whyBlock(a, cat);
        why.append(copy);
        const fresh = { why, a: tagColumn(a), b: processColumn(a, devMode) };
        for (const k of ['why', 'a', 'b']) { rec.d[k].replaceWith(fresh[k]); rec.d[k] = fresh[k]; }
        rec.d.why.classList.add('detail-why');
      }
      if (tsig !== rec.tsig) {
        rec.tsig = tsig;
        const tree = treeColumn(a, rec.treeAll, () => { rec.treeAll = true; rec.tsig = ''; draw(); });
        rec.d.tree.replaceWith(tree);
        rec.d.tree = tree;
      }
    }

    // ----- group headers -----

    function groupRec(gk) {
      let g = groups.get(gk);
      if (g) return g;
      const btn = h('button', { type: 'button', class: 'group-toggle', 'aria-expanded': 'true', 'data-nav': 'group' });
      const cell = h('td', { colspan: 8 }, btn);
      g = { key: gk, btn, cell, tr: h('tr', { class: 'group-row' }, cell), sig: '' };
      btn.addEventListener('click', () => {
        if (st.collapsed.has(gk)) st.collapsed.delete(gk); else st.collapsed.add(gk);
        draw();
      });
      groups.set(gk, g);
      return g;
    }

    function fillGroup(g, spec, id, members, cols) {
      const open = !st.collapsed.has(g.key);
      const per = {};
      for (const a of members) per[catOf(a)] = (per[catOf(a)] || 0) + 1;
      const sig = [open, id, members.length, JSON.stringify(per), st.group].join('|');
      if (g.cell.getAttribute('colspan') !== String(cols)) g.cell.setAttribute('colspan', cols);
      if (sig === g.sig) return;
      g.sig = sig;
      g.btn.setAttribute('aria-expanded', String(open));
      g.btn.replaceChildren(...[h('span', { class: 'gchev' }, icon('chevron', 16)),
        st.group === 'verdict' ? badge(id) : h('span', { class: 'group-name', text: spec.name(id) }),
        h('span', { class: 'group-count', text: plural(members.length, 'agent') }),
        st.group === 'verdict' ? null : h('span', { class: 'group-mix' }, CATS.filter((c) => per[c.key]).map((c) => badge(c.key, per[c.key] + ' ' + c.short.toLowerCase())))].filter(Boolean));
      g.btn.setAttribute('aria-label', (open ? 'Collapse ' : 'Expand ') + spec.label.toLowerCase() + ' ' + spec.name(id) + ', ' + plural(members.length, 'agent'));
    }

    // ----- drawing -----

    function targets() { return Array.from(host.querySelectorAll('button[data-nav]')); }

    function applyView() {
      const terms = st.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
      const texts = terms.length ? new Map() : null;
      const matches = (a) => {
        if (!terms.length) return true;
        let t = texts.get(a);
        if (t === undefined) { t = searchText(a); texts.set(a, t); }
        return terms.every((x) => t.includes(x));
      };
      const counts = { '': 0 };
      const hit = [];
      for (const a of agents) {
        if (!matches(a)) continue;
        const c = catOf(a);
        counts[''] += 1;
        counts[c] = (counts[c] || 0) + 1;
        if (!st.cat || c === st.cat) hit.push(a);
      }
      const key = AGENT_SORT[st.sort] || AGENT_SORT.verdict;
      const sgn = st.dir === 'asc' ? 1 : -1;
      const keyed = hit.map((a) => [key(a), a]);
      keyed.sort((x, y) => sgn * compare(x[0], y[0]) || x[1].pid - y[1].pid || (x[1].device || '').localeCompare(y[1].device || ''));
      view = keyed.map((x) => x[1]);
      return counts;
    }

    // plan turns the view into the list of items to show: group headers and agents.
    function plan() {
      const spec = GROUPS[st.group];
      const items = [];
      let shown = 0;
      const push = (a) => { if (shown < limit) { items.push({ a }); shown++; return true; } return false; };
      if (!spec) { for (const a of view) if (!push(a)) break; return { items, shown, spec, total: view.length }; }
      const byGroup = new Map();
      for (const a of view) {
        const id = spec.id(a);
        if (!byGroup.has(id)) byGroup.set(id, []);
        byGroup.get(id).push(a);
      }
      const ids = Array.from(byGroup.keys()).sort((x, y) => {
        if (spec.order) return spec.order(x) - spec.order(y);
        if (!x !== !y) return x ? -1 : 1;
        return compare(x.toLowerCase(), y.toLowerCase());
      });
      let total = 0;
      for (const id of ids) {
        const members = byGroup.get(id);
        const gk = st.group + ':' + id;
        const collapsed = st.collapsed.has(gk);
        items.push({ g: gk, id, members, spec });
        if (collapsed) continue;
        total += members.length;
        for (const a of members) if (!push(a)) break;
      }
      return { items, shown, spec, total };
    }

    function draw() {
      const counts = applyView();
      for (const [k, c] of chipEls) {
        c.b.setAttribute('aria-pressed', String(k === (st.cat || '')));
        const n = String(counts[k] || 0);
        if (c.n.textContent !== n) c.n.textContent = n;
        c.b.classList.toggle('is-zero', !counts[k]);
      }
      if (groupSel.value !== st.group) groupSel.value = st.group;
      if (sortSel.value !== st.sort) sortSel.value = st.sort;
      folds.setActive((st.cat ? 1 : 0) + (st.group !== 'none' ? 1 : 0));
      const text = view.length === agents.length ? plural(agents.length, 'agent') : 'Showing ' + view.length + ' of ' + agents.length;
      if (count.textContent !== text) count.textContent = text;

      const active = document.activeElement;
      const inHost = active && host.contains(active);
      const before = inHost ? targets() : [];
      const was = inHost ? before.indexOf(active) : -1;
      const wasKey = inHost && active.closest('tr') ? active.closest('tr').dataset.key : null;

      noMatch.hidden = !(agents.length && !view.length);
      emptyEl.hidden = agents.length > 0;
      tableWrap.hidden = !view.length;
      if (!view.length) {
        tbody.replaceChildren();
        rows.clear();
        groups.clear();
        more.hidden = true;
        return;
      }

      devMode = !!opts.devices && new Set(agents.map((a) => a.device)).size > 1;
      buildHead(devMode);
      const cols = heads.length + 1;
      const p = plan();
      const desired = [];
      const live = new Set();
      const liveGroups = new Set();
      for (const it of p.items) {
        if (it.g) {
          const g = groupRec(it.g);
          fillGroup(g, it.spec, it.id, it.members, cols);
          liveGroups.add(it.g);
          desired.push(g.tr);
          continue;
        }
        const a = it.a;
        const key = agentKey(a);
        const cat = catOf(a);
        const mark = marks.get(key);
        let rec = rows.get(key);
        if (!rec) { rec = newRow(key); rows.set(key, rec); }
        live.add(key);
        const sig = rowSig(a, cat, mark);
        if (sig !== rec.sig) { rec.sig = sig; fillRow(rec, a, cat, mark); }
        else if (rec.agoEl) { const t = ago(a.start); if (rec.agoEl.textContent !== t) rec.agoEl.textContent = t; }
        rec.tr.classList.toggle('flash', !!mark);
        syncDetail(rec, a, cat, cols);
        desired.push(rec.tr);
        if (rec.detail) desired.push(rec.detail);
      }
      for (const k of Array.from(rows.keys())) if (!live.has(k)) rows.delete(k);
      for (const k of Array.from(groups.keys())) if (!liveGroups.has(k)) groups.delete(k);
      place(tbody, desired);

      // The pager under the table.
      const left = p.total - p.shown;
      more.hidden = left <= 0;
      if (left > 0) {
        moreText.textContent = 'Showing ' + p.shown.toLocaleString() + ' of ' + p.total.toLocaleString() + ' agents.';
        moreBtn.textContent = 'Show ' + Math.min(PAGE, left).toLocaleString() + ' more';
        allBtn.textContent = 'Show all ' + p.total.toLocaleString();
        allBtn.hidden = left <= PAGE;
      }

      // Keep the keyboard where it was, even if the row it was on went away.
      if (inHost && !active.isConnected) {
        const now = targets();
        let again = wasKey && now.find((b) => b.closest('tr') && b.closest('tr').dataset.key === wasKey && b.dataset.nav === 'row');
        if (!again && was >= 0 && now.length) again = now[Math.min(was, now.length - 1)];
        if (again) again.focus({ preventScroll: true });
      } else if (inHost && document.activeElement !== active && active.isConnected) {
        active.focus({ preventScroll: true });
      }
    }

    // place makes the children of parent equal to desired, moving a node only when it is out
    // of order, so the nodes that stay keep their focus and selection.
    function place(parent, desired) {
      const want = new Set(desired);
      for (let n = parent.firstChild; n;) { const next = n.nextSibling; if (!want.has(n)) parent.removeChild(n); n = next; }
      let ref = parent.firstChild;
      for (const n of desired) {
        if (n === ref) ref = ref.nextSibling;
        else parent.insertBefore(n, ref);
      }
    }

    // ----- what changed since the last refresh -----

    function drawGone() {
      if (!gone.length) { goneEl.hidden = true; goneEl.replaceChildren(); return; }
      const dismiss = h('button', { type: 'button', class: 'linkish', text: 'Dismiss' });
      dismiss.addEventListener('click', () => { gone = []; drawGone(); });
      goneEl.hidden = false;
      goneEl.replaceChildren(h('strong', { text: 'Gone since last scan: ' }),
        gone.slice(0, 6).map((g) => (g.name || '?') + ' pid ' + g.pid + ' (' + CAT[g.cat].label + ')').join(', ') + (gone.length > 6 ? ' and ' + (gone.length - 6) + ' more' : '') + ' ', dismiss);
    }

    function startSweeper() {
      if (sweeper) return;
      sweeper = setInterval(() => {
        if (!wrap.isConnected) { clearInterval(sweeper); sweeper = 0; return; }
        const now = Date.now();
        let changed = false;
        for (const [k, m] of marks) if (now - m.at > MARK_MS) { marks.delete(k); changed = true; }
        const keep = gone.filter((g) => now - g.at < GONE_MS);
        if (keep.length !== gone.length) { gone = keep; drawGone(); }
        if (changed) draw();
        if (!marks.size && !gone.length) { clearInterval(sweeper); sweeper = 0; }
      }, 5000);
    }

    function track(list) {
      const next = new Map();
      for (const a of list) next.set(agentKey(a), { cat: catOf(a), name: a.name, pid: a.pid });
      if (prev) {
        const now = Date.now();
        const fresh = [];
        for (const [k, v] of next) {
          const old = prev.get(k);
          if (!old) fresh.push(k);
          else if (old.cat !== v.cat) marks.set(k, { kind: 'changed', from: old.cat, at: now });
        }
        if (fresh.length <= MAX_NEW_MARKS) for (const k of fresh) marks.set(k, { kind: 'new', at: now });
        for (const [k, v] of prev) if (!next.has(k)) gone.push({ key: k, ...v, at: now });
        gone = gone.filter((g) => !next.has(g.key));
        for (const k of Array.from(marks.keys())) if (!next.has(k)) marks.delete(k);
        if (marks.size || gone.length) startSweeper();
      }
      prev = next;
    }

    // ----- keyboard -----

    function onKey(e) {
      if (!wrap.isConnected) { document.removeEventListener('keydown', onKey); return; }
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const t = e.target;
      if (t && t.closest && t.closest('input, textarea, select, [contenteditable]')) return;
      const list = targets();
      const at = list.indexOf(document.activeElement);
      const go = (i) => { const el = list[Math.max(0, Math.min(list.length - 1, i))]; if (el) { e.preventDefault(); el.focus(); } };
      if (e.key === 'o' && at >= 0) {
        const tr = list[at].closest('tr');
        if (tr && tr.dataset.key) { e.preventDefault(); location.hash = '#/agent?k=' + encodeURIComponent(tr.dataset.key); }
      }
      else if (e.key === 'j' || (e.key === 'ArrowDown' && at >= 0)) {
        if (at === list.length - 1 && limit < Infinity && view.length > limit) { limit += PAGE; draw(); const again = targets(); const el = again[Math.min(at + 1, again.length - 1)]; if (el) { e.preventDefault(); el.focus(); } return; }
        go(at + 1);
      }
      else if (e.key === 'k' || (e.key === 'ArrowUp' && at >= 0)) go(at < 0 ? 0 : at - 1);
      else if (e.key === 'Home' && at >= 0) go(0);
      else if (e.key === 'End' && at >= 0) go(list.length - 1);
    }
    document.addEventListener('keydown', onKey);

    return {
      el: [bar, goneEl, wrap],
      update(list) {
        agents = list || [];
        if (trackChanges) track(agents);
        drawGone();
        draw();
      },
    };
  }

  AT.agentTable = agentTable;
  AT.agentDetail = { whyBlock, tagColumn, processColumn, treeColumn, summaryText, copySummary, accountName };
  AT.frameworkLink = frameworkLink;
  AT.frameworkURL = frameworkURL;
  AT.agentKey = agentKey;
  AT.explainVerdict = explain;
})();
