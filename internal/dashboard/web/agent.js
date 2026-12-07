// agent-tag dashboard: the page of one agent (#/agent?k=<device|pid|start>).
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// Everything the scan knows about one running agent on one page: the verdict and why, the tag and
// its owner, the process and its image, the processes it started, and the launch log records of its
// launch. The key is the device, the pid and the start time, so a reused pid is never mistaken for
// the agent that had it before; when the agent is gone the page says so and offers the way back.
'use strict';

(() => {
  const AT = window.AT;
  const { h, icon, CAT, catOf, badge, tone, enforceInfo, ago, timeEl, shortId, plural, api, root, route, emptyState } = AT;

  async function load() {
    const [scan, launches] = await Promise.all([api('/api/scan'), api('/api/launches?limit=500').catch(() => null)]);
    return { scan, launches };
  }

  function card(title, iconName, body, extra) {
    return h('section', { class: 'card ag-card' }, h('div', { class: 'card-head' }, h('h2', {}, h('span', { class: 'ag-card-icon' }, icon(iconName, 15)), title), extra || null),
      h('div', { class: 'card-body' }, body));
  }

  function launchRows(a, launches) {
    if (!launches || !a.launch_id) return null;
    const recs = launches.records.filter((r) => r.launch_id === a.launch_id);
    if (!recs.length) return null;
    return h('ol', { class: 'ag-timeline' }, recs.slice().reverse().map((r) => h('li', { 'data-event': r.event },
      h('span', { class: 'ag-tl-dot', 'aria-hidden': 'true' }),
      h('span', { class: 'ag-tl-text' }, h('strong', { text: r.event }), ' ',
        h('span', { class: 'muted', text: [r.agent, r.owner, r.reason ? AT.reasonTitle(r.reason) : '', r.exit_code != null ? 'exit code ' + r.exit_code : ''].filter(Boolean).join(' · ') })),
      timeEl(r.time))));
  }

  // sq quotes text for a POSIX shell: inside single quotes, and a single quote as '\''.
  function sq(text) { return "'" + String(text).replace(/'/g, "'\\''") + "'"; }

  // The verdicts 'agent-tag respond' acts on (--verdicts); a tag that is not a valid claim of an owner you know has
  // nothing to revoke: the reasons below say the tag is not in any store, does not verify, or is revoked already.
  const RESPOND_VERDICTS = ['untagged', 'claim-invalid', 'other-owner'];
  const NOTHING_TO_REVOKE = ['unknown-tag', 'bad-signature', 'revoked'];

  // respondCard: the next step after the verdict, as commands to copy (the page only reads: nothing here runs).
  // 'respond' takes the alert as one JSON line on standard input, the way Wazuh's active response gives it, and acts
  // only when this machine has that very process (same id, start time and executable hash) and the catalog knows the
  // program (docs/connectors/wazuh.md#active-response). A pid alone would hit whoever reused it.
  function respondCard(a, cat, device) {
    if (cat === 'mine' || cat === 'verified') return null;
    const items = [];
    const canRespond = RESPOND_VERDICTS.includes(a.verdict) && a.pid > 1 && a.start && a.sha256;
    if (canRespond) {
      const msg = JSON.stringify({ command: 'add', parameters: { alert: { rule: { id: 'dashboard' }, data: {
        event: 'agent-verdict', host: device, verdict: a.verdict, agent_pid: String(a.pid), agent_start: a.start, exe_path: a.image || '', exe_sha256: a.sha256, tag_id: a.tag_id || '',
      } } } });
      const base = 'printf \'%s\\n\' ' + sq(msg) + ' | agent-tag respond --wazuh --verdicts ' + a.verdict;
      items.push({ title: 'Record that it was found', text: 'Prints one line that says the agent was found and touches nothing.', cmd: base + ' --action flag --log -' });
      items.push({ title: 'Stop it', text: 'Sends SIGTERM, and SIGKILL after 5 seconds (Windows: ends the process). It acts only if this machine runs this very process, so a reused pid is safe. Read the risks first: docs/connectors/wazuh.md.', cmd: base + ' --action kill --log -', danger: true });
    }
    if (a.tag_id && !NOTHING_TO_REVOKE.includes(a.reason)) {
      items.push({ title: 'Revoke its tag', text: 'Stops this tag everywhere the revocation list is read, for the owner who issued it. A running agent keeps running until a watch with --enforce=stop (or you) ends it.', cmd: 'agent-tag revoke ' + a.tag_id + ' --reason "..."' });
    }
    if (!items.length) {
      items.push({ title: 'Look again, with more rights', text: 'The scan could not read the executable of this agent, which a response needs to be sure it acts on this process and no other. Run the scan as root or administrator.', cmd: 'sudo agent-tag scan --json' });
    }
    return card('Respond', 'shield', h('div', { class: 'ag-respond' },
      h('p', { class: 'muted', text: 'This page only shows. Run a command in a shell on ' + device + ', as an account that can see the process.' }),
      items.map((i) => h('div', { class: 'ag-resp-item', 'data-danger': i.danger ? '' : null },
        h('h3', { text: i.title }), h('p', { class: 'muted small', text: i.text }), AT.cmdBlock(i.cmd, 'the ' + i.title.toLowerCase() + ' command')))));
  }

  function mount() {
    const key = route().params.get('k') || '';
    const crumb = h('a', { class: 'crumb', href: '#/agents' }, icon('back', 14), 'Agents');
    const title = h('h1', { tabindex: '-1', text: 'Agent' });
    const verdict = h('span', { class: 'ag-verdict' });
    const sub = h('p', { class: 'page-sub' });
    const actions = h('div', { class: 'page-head-actions' });
    const head = h('div', { class: 'page-head ag-head' }, crumb, h('div', { class: 'ag-title' }, title, verdict), actions, sub);
    const body = h('div', { class: 'ag-body' }, AT.skeleton('card'), AT.skeleton('card'));
    root.append(head, body);
    AT.pageKeys = [[['Backspace'], 'Back to the agent list']];
    const onKey = (e) => {
      if (!head.isConnected) { document.removeEventListener('keydown', onKey); return; }
      if (e.key !== 'Backspace' || e.ctrlKey || e.metaKey || e.altKey || document.querySelector('dialog[open]')) return;
      if (e.target && e.target.closest && e.target.closest('input, textarea, select')) return;
      e.preventDefault();
      location.hash = '#/agents';
    };
    document.addEventListener('keydown', onKey);

    let sig = '';
    return (d) => {
      const a = (d.scan.agents || []).find((x) => AT.agentKey(x) === key);
      if (!a) {
        title.textContent = 'This agent is not running';
        verdict.replaceChildren();
        actions.replaceChildren();
        sub.textContent = 'The latest scan of ' + d.scan.device + ' (' + ago(d.scan.time) + ') has no agent with this pid and start time. It has stopped, or the link is from another machine.';
        document.title = 'Agent not found · agent-tag dashboard';
        if (sig !== 'gone') {
          sig = 'gone';
          body.replaceChildren(emptyState('No such agent right now', 'Agents come and go: open the list to see what runs now, or the launch log for what ran before.', null,
            { icon: 'agents', action: { label: 'Show running agents', href: '#/agents' } }));
        }
        return;
      }
      const cat = catOf(a);
      const next = JSON.stringify([a, d.launches && a.launch_id ? d.launches.records.filter((r) => r.launch_id === a.launch_id) : null]);
      const label = (a.name || 'agent') + ' · pid ' + a.pid;
      document.title = label + ' · agent-tag dashboard';
      if (next === sig) return;
      sig = next;
      title.textContent = a.name || 'agent';
      const enf = enforceInfo(a);
      verdict.replaceChildren(badge(cat), enf ? tone(enf.tone, enf.label, enf.text) : '');
      sub.replaceChildren(...[
        h('span', { text: 'pid ' + a.pid }),
        a.catalog_agent ? h('span', { text: a.catalog_agent }) : null,
        h('span', {}, 'started ', timeEl(a.start, ago(a.start))),
        AT.agentDetail.accountName(a) ? h('span', { text: 'as ' + AT.agentDetail.accountName(a) }) : null,
        h('span', { text: 'on ' + (a.device || d.scan.device) }),
      ].filter(Boolean).flatMap((x, i) => (i ? [h('span', { class: 'dot', 'aria-hidden': 'true', text: '·' }), x] : [x])));
      const copy = AT.agentDetail.copySummary(AT.agentDetail.summaryText(a, cat));
      copy.className = 'btn';
      actions.replaceChildren(...[copy,
        a.launch_id ? h('a', { class: 'btn btn-primary', href: '#/agent/' + encodeURIComponent(a.launch_id) }, icon('pulse', 14), 'Activity timeline') : null,
        h('a', { class: 'btn', href: '#/agents?q=' + encodeURIComponent(String(a.pid)) }, 'Show in the list')].filter(Boolean));

      const why = AT.agentDetail.whyBlock(a, cat);
      why.classList.add('ag-why');
      const tag = AT.agentDetail.tagColumn(a);
      const proc = AT.agentDetail.processColumn(a, false);
      const tree = AT.agentDetail.treeColumn(a, true, () => {});
      for (const col of [tag, proc, tree]) { const h3 = col.querySelector('h3'); if (h3) h3.remove(); }
      const timeline = launchRows(a, d.launches);
      const kids = a.children || [];
      body.replaceChildren(why, respondCard(a, cat, a.device || d.scan.device),
        h('div', { class: 'ag-grid' },
          card('Tag and owner', 'tag', tag, a.tag_id ? h('a', { href: '#/tags?id=' + encodeURIComponent(a.tag_id), text: 'Open in Tags' }) : null),
          card('Process', 'terminal', proc),
          card(kids.length ? 'Process tree, ' + plural(kids.length, 'process', 'processes') + ' below it' : 'Process tree', 'tree', tree),
          timeline ? card('Launch log of this launch', 'pulse', timeline, h('a', { href: '#/launches?q=' + encodeURIComponent(a.launch_id), text: 'Open in the log' }))
            : card('Launch log', 'pulse', h('p', { class: 'muted', text: a.launch_id ? 'The launch log has no record of launch ' + shortId(a.launch_id) + ' in its newest 500 records.'
              : cat === 'untagged' ? 'This agent was not started by agent-tag, so the launch log has no record of it. Start it with agent-tag run --tag <tag id> -- ' + (a.name || '<command>') + ' to bring it under a tag.'
                : 'No launch id is known for this agent.' }))));
    };
  }

  AT.routes.agent = { title: 'Agent', load, mount, nav: 'agents', hidden: true };
})();
