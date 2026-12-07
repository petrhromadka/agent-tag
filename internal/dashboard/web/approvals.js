// agent-tag dashboard: Approvals page.
// Plain JavaScript, no dependencies, nothing loaded from another origin. All text reaches the
// page through textContent, never as markup.
//
// The page answers: which tool calls and gateway routes are held until a person approves them, and
// which approvals are in force. It only reads: each request shows the command that approves it, as
// text with a copy button, the way the Tags page shows the command that revokes a tag. Approving
// happens in a shell with an approver key (agent-tag approve), never here.
'use strict';

(() => {
  const AT = window.AT;
  const { h, icon, tone, parse, ago, timeEl, shortId, plural, api, root, pageHead, emptyState, copyButton } = AT;

  const SURFACE = { hook: 'Tool call', gateway: 'Gateway route' };

  // An approval that ends within this time is flagged: the agent's next retry will be refused.
  const ENDING_MS = 2 * 60 * 1000;

  function leftText(iso, now) {
    const t = parse(iso);
    if (!t) return '';
    const ms = t - now;
    if (ms <= 0) return 'ended';
    const s = Math.round(ms / 1000);
    if (s < 90) return s + ' s left';
    const m = Math.round(s / 60);
    if (m < 90) return m + ' min left';
    return Math.round(m / 60) + ' h left';
  }

  // The request the link asked for (#/approvals?r=apr_...), if any.
  function targetId() {
    const id = AT.route().params.get('r') || '';
    return /^apr_[0-9a-f]{16}$/.test(id) ? id : '';
  }

  // what is the line that says what is held: the tool and what it was asked to do.
  function what(r) {
    return r.detail ? r.tool + ': ' + r.detail : r.tool;
  }

  // A request row. Pending rows end with the approve command; approved rows say until when.
  function requestRow(r, opts) {
    const compact = !!(opts && opts.compact);
    const approved = r.state === 'approved';
    const now = Date.now();
    const meta = [];
    if (r.rule) meta.push('rule ' + r.rule);
    if (r.tag_id) meta.push('tag ' + shortId(r.tag_id));
    if (r.kind && r.kind !== r.agent) meta.push(r.kind);
    if (r.host) meta.push(r.host);
    // Whose request it is: the agent and the owner of its tag, as the Tags page names them, not the id alone.
    const whose = [r.agent, r.owner ? (r.agent ? 'of ' : '') + r.owner : ''].filter(Boolean).join(' ');
    const asked = h('span', { class: 'ap-asked muted' }, 'asked ' + plural(r.count || 1, 'time') + ', last ', timeEl(r.last, ago(r.last)));
    const state = approved
      ? tone('good', 'Approved', 'A person approved it; the retry passes while the approval lasts.')
      : tone('warn', 'Waiting', 'Refused until a person approves it.');
    state.setAttribute('data-state', approved ? 'approved' : 'waiting');
    const lines = [
      h('span', { class: 'ap-what', title: what(r), text: what(r) }),
      whose ? h('span', { class: 'ap-whose' }, h('strong', { text: whose }), r.launch_id ? [' · ', h('a', { class: 'ap-link', href: '#/agent/' + encodeURIComponent(r.launch_id) }, 'Activity timeline of its launch →')] : null) : null,
      h('span', { class: 'ap-meta muted', text: meta.join(' · ') }),
    ];
    // An agent whose tag the store does not hold has no names to show; the launch still has its timeline.
    if (!whose && r.launch_id) lines.splice(1, 0, h('span', { class: 'ap-whose' }, h('a', { class: 'ap-link', href: '#/agent/' + encodeURIComponent(r.launch_id) }, 'Activity timeline of its launch →')));
    if (r.message) lines.push(h('span', { class: 'ap-note', text: r.message }));
    if (approved) {
      const ends = parse(r.expires);
      const soon = ends && ends - now < ENDING_MS;
      lines.push(h('span', { class: 'ap-until' + (soon ? ' ending' : '') },
        icon('clock', 13), ' until ', timeEl(r.expires, AT.clock(r.expires)), ' (' + leftText(r.expires, now) + ')',
        r.once ? ' · one use' : '', r.approved_by ? ' · approver key ' + r.approved_by : ''));
    } else {
      if (r.previous) lines.push(h('span', { class: 'ap-prev muted', text: 'An earlier approval no longer counts: ' + r.previous + '.' }));
      // The Overview lists a waiting request in two lines and a button; the Approvals page shows the command itself.
      if (compact) lines.push(h('span', { class: 'ap-copyline' }, copyButton(r.command + ' --ttl 10m', 'the approve command'), h('span', { class: 'muted small', text: 'agent-tag approve ' + shortId(r.request) })));
      else lines.push(AT.cmdBlock(r.command + ' --ttl 10m', 'the approve command'));
    }
    // #/approvals?r=<request id> (a link from the timeline) lands on this row.
    return h('li', { class: 'ap-row' + (compact ? ' ap-compact' : ''), id: compact ? null : 'ap-' + r.request, tabindex: '-1', 'data-state': r.state, 'data-surface': r.surface, 'data-target': r.request === targetId() ? '' : null },
      h('div', { class: 'ap-badges' }, state, h('span', { class: 'ap-surface muted', text: SURFACE[r.surface] || r.surface })),
      h('div', { class: 'ap-text' }, lines, compact ? null : asked));
  }

  function howTo(dir) {
    return h('div', { class: 'ap-how' },
      h('p', { class: 'muted', text: 'A require_approval rule holds a tool call (hook-policy.json, in enforce mode) or a gateway route (the gateway policy) until a person with an approver key approves it. Create the key once, then approve what is waiting:' }),
      AT.cmdBlock('agent-tag keygen --approver\nagent-tag approve --list', 'the commands'),
      h('p', { class: 'muted small', text: 'Reading ' + dir + '. Details: docs/approvals.md.' }));
  }

  function mountApprovals() {
    const head = pageHead('Approvals', '');
    const noteSlot = h('div', {});
    const waitList = h('ul', { class: 'ap-list' });
    const okList = h('ul', { class: 'ap-list' });
    const waitSub = h('p', { class: 'ap-sub muted' });
    const okSub = h('p', { class: 'ap-sub muted' });
    const waitCard = h('section', { class: 'card ap-card', 'aria-labelledby': 'ap-h-wait' },
      h('div', { class: 'card-head' }, h('h2', { id: 'ap-h-wait', text: 'Waiting for a person' }), waitSub), waitList);
    const okCard = h('section', { class: 'card ap-card', 'aria-labelledby': 'ap-h-ok' },
      h('div', { class: 'card-head' }, h('h2', { id: 'ap-h-ok', text: 'Approved' }), okSub), okList);
    const empty = h('div', {});
    root.append(head.el, noteSlot, waitCard, okCard, empty);

    // Relative times move on their own between refreshes.
    const tickId = setInterval(() => {
      if (!waitCard.isConnected) { clearInterval(tickId); return; }
      for (const t of root.querySelectorAll('time[datetime]')) {
        if (t.closest('.ap-asked')) { const v = ago(t.getAttribute('datetime')); if (t.textContent !== v) t.textContent = v; }
      }
    }, 15000);

    let landed = false;
    return (d) => {
      const reqs = d.requests || [];
      const wait = reqs.filter((r) => r.state !== 'approved');
      const ok = reqs.filter((r) => r.state === 'approved');
      head.sub.textContent = reqs.length
        ? plural(wait.length, 'request') + ' waiting for a person, ' + plural(ok.length, 'approval') + ' in force. This page only shows them: approve in a shell with an approver key.'
        : 'Tool calls and gateway routes that a rule holds until a person approves them. This page only shows them: approve in a shell with an approver key.';
      noteSlot.replaceChildren(AT.notes(d.notes) || '');
      waitList.replaceChildren(...wait.map(requestRow));
      okList.replaceChildren(...ok.map(requestRow));
      waitCard.hidden = !wait.length;
      okCard.hidden = !ok.length;
      waitSub.textContent = 'Each is refused again on every retry until it is approved. Newest first.';
      okSub.textContent = 'The agent’s retry passes while an approval lasts.';
      // Arrived from a link to one request: focus its row once (a refresh every few seconds must not pull the page
      // back), or say that the directory no longer lists it.
      const want = targetId();
      if (want && !landed) {
        const row = root.querySelector('#ap-' + want);
        if (row) {
          landed = true;
          row.scrollIntoView({ block: 'center' });
          row.focus({ preventScroll: true });
        } else {
          noteSlot.append(AT.banner('info', 'Request ' + want + ' is not listed', 'The approvals directory has no request with this id. A request nobody answered leaves the list after a day, and an approval that ended or was used up stays only while its request does.'));
        }
      }
      if (reqs.length) {
        empty.replaceChildren();
      } else {
        const card = emptyState('Nothing waits for an approval', 'No tool call or gateway route is held right now.');
        card.append(howTo(d.dir || 'the approvals directory'));
        empty.replaceChildren(card);
      }
    };
  }

  AT.approvalRow = requestRow;
  AT.routes.approvals = { title: 'Approvals', load: () => api('/api/approvals'), mount: mountApprovals };
})();
